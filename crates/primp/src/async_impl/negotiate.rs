use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::task::{Context, Poll};

use http_body_util::BodyExt;
use pin_project_lite::pin_project;
use tower_service::Service;

use crate::async_impl::body::Body;
use crate::async_impl::client::HttpVersionPref;
use crate::async_impl::h1_client::{Http1Pool, LegacyHttp1Client};
use crate::async_impl::h2_client::connect::H2Connector;
use crate::async_impl::h2_client::pool::{pool_key, ConnectOutcome, Pool, PoolClient};
#[cfg(test)]
use crate::async_impl::h2_client::H2NegotiationFailed;
use crate::async_impl::BoxBody;
use crate::header::PROXY_AUTHORIZATION;
use crate::proxy::{Intercepted, Matcher};

struct ProxyPool {
    key_suffix: String,
    proxy: Arc<Intercepted>,
    legacy: LegacyHttp1Client,
    h2: Pool,
    http1: Http1Pool,
}

impl Drop for ProxyPool {
    fn drop(&mut self) {
        // An evicted route can still be in use by a request. Retire its keys
        // once the last dispatcher is done so they cannot be inserted again.
        self.h2.retire_proxy_route(&self.key_suffix);
        self.http1.retire_proxy_route(&self.key_suffix);
    }
}

pub(crate) struct ConnectionPools {
    pub(crate) proxies: Vec<Matcher>,
    h2: Pool,
    http1: Http1Pool,
    legacy: LegacyHttp1Client,
    proxied: Mutex<VecDeque<Arc<ProxyPool>>>,
    next_route_id: AtomicU64,
}

type ResolvedRoute = (Arc<ConnectionPools>, Option<Arc<ProxyPool>>);

#[derive(Clone, Default)]
pub(crate) struct ExplicitProxyAuth(Arc<Mutex<ExplicitProxyRoute>>);

#[derive(Default)]
enum ExplicitProxyRoute {
    #[default]
    Initial,
    Forward(Arc<Intercepted>),
    Stripped,
}

impl ExplicitProxyAuth {
    fn allows(&self, proxy: Option<&Arc<Intercepted>>) -> bool {
        let mut original = crate::util::recover_lock(&self.0);
        if let Some(proxy) =
            proxy.filter(|proxy| matches!(proxy.uri().scheme_str(), Some("http" | "https")))
        {
            match &*original {
                ExplicitProxyRoute::Initial => {
                    *original = ExplicitProxyRoute::Forward(proxy.clone());
                    return true;
                }
                ExplicitProxyRoute::Forward(bound) if bound.same_auth_scope(proxy) => {
                    return true;
                }
                _ => {}
            }
        }
        *original = ExplicitProxyRoute::Stripped;
        false
    }
}

impl ConnectionPools {
    pub(crate) fn new(
        proxies: Vec<Matcher>,
        h2: Pool,
        http1: Http1Pool,
        legacy: LegacyHttp1Client,
    ) -> Self {
        Self {
            proxies,
            h2,
            http1,
            legacy,
            proxied: Mutex::new(VecDeque::new()),
            next_route_id: AtomicU64::new(0),
        }
    }

    pub(crate) fn with_proxies(&self, proxies: Vec<Matcher>) -> Self {
        Self::new(
            proxies,
            self.h2.empty_like(),
            self.http1.empty_like(),
            self.legacy.empty_like(),
        )
    }

    fn resolve(
        &self,
        uri: &http::Uri,
        local_transport: bool,
    ) -> crate::Result<Option<Intercepted>> {
        if !local_transport {
            for matcher in &self.proxies {
                if let Some(proxy) = matcher.intercept(uri)? {
                    return Ok(Some(proxy));
                }
            }
        }
        Ok(None)
    }

    fn proxy_pool(&self, proxy: Intercepted) -> Arc<ProxyPool> {
        // shortcut: legacy Hyper pools key by origin only. Bound the number of
        // route partitions until the legacy connector supports custom pool keys.
        const MAX_PROXY_ROUTES: usize = 32;
        let mut routes = self.proxied.lock().unwrap_or_else(|e| e.into_inner());
        let entry = if let Some(index) = routes
            .iter()
            .position(|route| route.proxy.same_route(&proxy))
        {
            routes
                .remove(index)
                .expect("route index came from this queue")
        } else {
            let proxy = Arc::new(proxy);
            let id = self.next_route_id.fetch_add(1, Ordering::Relaxed);
            Arc::new(ProxyPool {
                // An origin key never contains a fragment delimiter.
                key_suffix: format!("#{id}"),
                legacy: self.legacy.for_proxy(proxy.clone()),
                proxy,
                h2: self.h2.clone(),
                http1: self.http1.clone(),
            })
        };
        routes.push_front(entry.clone());
        let retired = if routes.len() > MAX_PROXY_ROUTES {
            routes.pop_back()
        } else {
            None
        };
        drop(routes);
        drop(retired);
        entry
    }
}

fn apply_proxy_headers(req: &mut http::Request<Body>, proxy: Option<&Intercepted>) {
    if let Some(proxy) = proxy.filter(|proxy| {
        req.uri().scheme_str() == Some("http")
            && matches!(proxy.uri().scheme_str(), Some("http" | "https"))
    }) {
        let headers = req.headers_mut();
        let explicit_auth = headers.contains_key(PROXY_AUTHORIZATION);
        if let Some(custom) = proxy.custom_headers() {
            for (name, value) in custom {
                if !explicit_auth || *name != PROXY_AUTHORIZATION {
                    headers.insert(name, value.clone());
                }
            }
        }
        if let http::header::Entry::Vacant(entry) = headers.entry(PROXY_AUTHORIZATION) {
            if let Some(auth) = proxy.basic_auth() {
                entry.insert(auth.clone());
            }
        }
    } else {
        req.headers_mut().remove(PROXY_AUTHORIZATION);
    }
}

/// Selects a route after redirect processing and before request headers are
/// normalized. Retry clones the selected route together with the request.
#[derive(Clone)]
pub(crate) struct ProxyRouting<S> {
    pub(crate) inner: S,
    pub(crate) pools: Arc<RwLock<Arc<ConnectionPools>>>,
    pub(crate) local_transport: bool,
}

pin_project! {
    #[project = ProxyRoutingFutureProj]
    pub(crate) enum ProxyRoutingFuture<F> {
        Routed { #[pin] future: F },
        Failed { error: Option<crate::Error> },
    }
}

impl<F, R> Future for ProxyRoutingFuture<F>
where
    F: Future<Output = Result<R, crate::Error>>,
{
    type Output = Result<R, crate::Error>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            ProxyRoutingFutureProj::Routed { future } => future.poll(cx),
            ProxyRoutingFutureProj::Failed { error } => {
                Poll::Ready(Err(error.take().expect("polled after completion")))
            }
        }
    }
}

impl<S> Service<http::Request<Body>> for ProxyRouting<S>
where
    S: Service<http::Request<Body>, Error = crate::Error>,
{
    type Response = S::Response;
    type Error = crate::Error;
    type Future = ProxyRoutingFuture<S::Future>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut req: http::Request<Body>) -> Self::Future {
        let pools = self.pools.read().unwrap_or_else(|e| e.into_inner()).clone();
        let proxy = match pools.resolve(req.uri(), self.local_transport) {
            Ok(proxy) => proxy,
            Err(error) => return ProxyRoutingFuture::Failed { error: Some(error) },
        };
        #[cfg(feature = "http3")]
        if req.version() == http::Version::HTTP_3 {
            let incompatible = if self.local_transport {
                Some("HTTP/3 is incompatible with a local transport")
            } else if proxy.is_some() {
                Some("HTTP/3 is incompatible with the selected proxy")
            } else {
                None
            };
            return match incompatible {
                Some(message) => ProxyRoutingFuture::Failed {
                    error: Some(crate::error::builder(message)),
                },
                None => {
                    apply_proxy_headers(&mut req, None);
                    ProxyRoutingFuture::Routed {
                        future: self.inner.call(req),
                    }
                }
            };
        }

        let proxy_pool = proxy.map(|proxy| pools.proxy_pool(proxy));
        let proxy = proxy_pool.as_ref().map(|pool| &pool.proxy);
        if let Some(auth) = req.extensions().get::<ExplicitProxyAuth>() {
            if req.headers().contains_key(PROXY_AUTHORIZATION) && !auth.allows(proxy) {
                req.headers_mut().remove(PROXY_AUTHORIZATION);
            }
        }
        apply_proxy_headers(&mut req, proxy.map(Arc::as_ref));
        req.extensions_mut().insert((pools, proxy_pool));
        ProxyRoutingFuture::Routed {
            future: self.inner.call(req),
        }
    }
}

/// ALPN-negotiating connection used by the `HttpVersionPref::All` path.
///
/// Reuses a pooled HTTP/1.1 connection when idle, otherwise probes h2 via
/// ALPN. On h2 the pooled connection is used; on http/1.1 the same TLS stream
/// is reused (falling back to the legacy client if it dies).
#[derive(Clone)]
pub(crate) struct NegotiatingConnection {
    pub(crate) h2_connector: Arc<H2Connector>,
    pub(crate) http_version_pref: HttpVersionPref,
    pub(crate) local_transport: bool,
}

impl NegotiatingConnection {
    /// Force the request version to HTTP/2 so the h2 encoder emits proper h2
    /// framing (`:authority`/`:scheme` pseudo-headers) instead of h1-to-h2
    /// translation.
    fn set_h2_version(req: http::Request<Body>) -> http::Request<Body> {
        let (mut parts, body) = req.into_parts();
        parts.version = http::Version::HTTP_2;
        http::Request::from_parts(parts, body)
    }

    /// Whether the method is safe to replay after a mid-write failure.
    /// GET, HEAD, OPTIONS, TRACE, PUT, and DELETE are idempotent, so a
    /// pooled/sent request that failed can be retried on a fresh connection;
    /// POST/PATCH are not, since a server may have already acted (per
    /// urllib3/requests connection-error policy).
    fn method_is_idempotent(method: &http::Method) -> bool {
        matches!(
            method,
            &http::Method::GET
                | &http::Method::HEAD
                | &http::Method::OPTIONS
                | &http::Method::TRACE
                | &http::Method::PUT
                | &http::Method::DELETE
        )
    }

    fn call_inner(
        &mut self,
        mut req: http::Request<Body>,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<BoxBody>, crate::Error>> + Send>> {
        let h2_connector = self.h2_connector.clone();
        let local_transport = self.local_transport;
        let version_pref = self.http_version_pref;
        let uri = req.uri().clone();

        Box::pin(async move {
            let (pools, proxy_pool) = req
                .extensions_mut()
                .remove::<ResolvedRoute>()
                .ok_or_else(|| crate::error::request("request route was not selected"))?;
            let proxy = proxy_pool.as_ref().map(|pool| pool.proxy.as_ref());
            let h2_pool = &pools.h2;
            let http1_pool = &pools.http1;
            let http1_client = &proxy_pool
                .as_ref()
                .map_or(&pools.legacy, |pool| &pool.legacy)
                .client;
            let mut key = pool_key(&uri);
            if let Some(pool) = &proxy_pool {
                key.push_str(&pool.key_suffix);
            }
            match version_pref {
                HttpVersionPref::Http2 => {
                    let result = h2_pool
                        .get_or_connect(&h2_connector, &uri, key, proxy)
                        .await
                        .map_err(crate::error::request)?;
                    match result {
                        ConnectOutcome::H2(result) => {
                            let mut resp = PoolClient::send_request(
                                result.pooled,
                                Self::set_h2_version(req),
                                h2_pool,
                            )
                            .await?;
                            if let Some(tls_info) = result.tls_info {
                                resp.extensions_mut().insert(tls_info);
                            }
                            Ok(resp.map(|body| body.boxed()))
                        }
                        ConnectOutcome::Http1 { .. } => Err(crate::error::request(
                            "server negotiated http/1.1 over TLS but http/2 was explicitly required",
                        )),
                    }
                }
                HttpVersionPref::Http1 => {
                    // http/1.1 only
                    let resp = http1_client
                        .request(req)
                        .await
                        .map_err(crate::error::request)?;
                    Ok(resp.map(|body| body.map_err(crate::error::request).boxed()))
                }
                HttpVersionPref::All => {
                    // Probe h2 ALPN on HTTPS; h2c (prior knowledge) requires
                    // explicit opt-in via Http2, so skip h2 for plain HTTP.
                    if uri.scheme_str() != Some("https") || local_transport {
                        let resp = http1_client
                            .request(req)
                            .await
                            .map_err(crate::error::request)?;
                        return Ok(resp.map(|body| body.map_err(crate::error::request).boxed()));
                    }
                    // Requests that can only work over HTTP/1.1 (WebSocket
                    // handshakes) must not probe h2: a 101 upgrade does not
                    // exist on an h2 stream.
                    if req
                        .extensions()
                        .get::<crate::config::ForceHttp1>()
                        .is_some()
                    {
                        let resp = http1_client
                            .request(req)
                            .await
                            .map_err(crate::error::request)?;
                        return Ok(resp.map(|body| body.map_err(crate::error::request).boxed()));
                    }
                    // Reuse a previously negotiated HTTP/1.1 connection for
                    // this host instead of performing another TLS handshake.
                    if let Some(mut guard) = http1_pool.get(&key) {
                        // The readiness probe in `get` filters out already-dead
                        // pooled connections, but a keep-alive connection can
                        // still be closed by the server in the tiny window
                        // between that probe and the send (half-open socket).
                        // Mirror the ALPN-negotiation path below: on a reuse
                        // failure, fall back to the legacy client rather than
                        // surfacing a hard error. The body has not been consumed
                        // yet, so retrying is safe when the body is replayable
                        // AND the method is idempotent (a server that processed
                        // a non-idempotent request and then closed before
                        // responding would otherwise execute it twice — urllib3/
                        // requests likewise only retry idempotent methods); a
                        // non-replayable (streaming) body or a non-idempotent
                        // method surfaces the original error.
                        let method = req.method().clone();
                        let (parts, body) = req.into_parts();
                        let fallback_body = body.try_clone();
                        let fallback_parts = parts.clone();
                        let reuse_req = http::Request::from_parts(parts, body);
                        match guard.send_request(reuse_req).await {
                            Ok(resp) => return Ok(resp),
                            Err(e) => match fallback_body {
                                Some(body) if Self::method_is_idempotent(&method) => {
                                    match http1_client
                                        .request(http::Request::from_parts(fallback_parts, body))
                                        .await
                                    {
                                        Ok(resp) => {
                                            return Ok(resp.map(|body| {
                                                body.map_err(crate::error::request).boxed()
                                            }));
                                        }
                                        // Both the pooled reuse and the legacy
                                        // fallback failed: keep the original
                                        // failure in the chain instead of
                                        // silently replacing it.
                                        Err(fb) => {
                                            return Err(crate::error::request_with_previous(fb, e));
                                        }
                                    }
                                }
                                _ => return Err(e),
                            },
                        }
                    }
                    match h2_pool
                        .get_or_connect(&h2_connector, &uri, key, proxy)
                        .await
                    {
                        Ok(ConnectOutcome::H2(result)) => {
                            let first_req = Self::set_h2_version(req);
                            let mut resp =
                                PoolClient::send_request(result.pooled, first_req, h2_pool).await?;
                            if let Some(tls_info) = result.tls_info {
                                resp.extensions_mut().insert(tls_info);
                            }
                            Ok(resp.map(|body| body.boxed()))
                        }
                        Ok(ConnectOutcome::Http1 {
                            key,
                            stream,
                            tls_info,
                        }) => {
                            // Server picked http/1.1 during the SAME TLS
                            // handshake — reuse that stream instead of doing a
                            // second handshake through the legacy client.
                            // If the reuse fails (e.g. the keep-alive
                            // connection was silently closed by the server and
                            // slipped the readiness probe), fall back to the
                            // legacy client rather than surfacing a hard error.
                            // The request body has not been consumed at this
                            // point, so retrying via the legacy client is safe
                            // when the body is replayable AND the method is
                            // idempotent (see above); otherwise we surface the
                            // original error.
                            let method = req.method().clone();
                            let (parts, body) = req.into_parts();
                            let fallback_body = body.try_clone();
                            let fallback_parts = parts.clone();
                            let reuse_req = http::Request::from_parts(parts, body);
                            match http1_pool.request(&key, stream, tls_info, reuse_req).await {
                                Ok(resp) => Ok(resp),
                                Err(e) => match fallback_body {
                                    Some(body) if Self::method_is_idempotent(&method) => {
                                        match http1_client
                                            .request(http::Request::from_parts(
                                                fallback_parts,
                                                body,
                                            ))
                                            .await
                                        {
                                            Ok(resp) => Ok(resp.map(|body| {
                                                body.map_err(crate::error::request).boxed()
                                            })),
                                            // Keep the original failure in the
                                            // chain when the fallback also fails.
                                            Err(fb) => {
                                                Err(crate::error::request_with_previous(fb, e))
                                            }
                                        }
                                    }
                                    _ => Err(e),
                                },
                            }
                        }
                        Err(e) => Err(crate::error::request(e)),
                    }
                }
                #[cfg(feature = "http3")]
                HttpVersionPref::Http3 => Err(crate::error::request(
                    "h3 is not handled by NegotiatingConnection; use the h3_client path instead",
                )),
            }
        })
    }
}

impl Service<http::Request<Body>> for NegotiatingConnection {
    type Response = http::Response<BoxBody>;
    type Error = crate::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: http::Request<Body>) -> Self::Future {
        self.call_inner(req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::async_impl::h2_client::pool::{poll_ping, PingFuture};
    use log::warn;
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use hyper::service::service_fn;
    use hyper_util::rt::{TokioExecutor, TokioIo};
    use tokio::net::TcpListener;
    use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
    use tokio_rustls::rustls::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    use crate::async_impl::body::Body;
    use crate::Client;

    #[test]
    fn test_h2_negotiation_failed_display() {
        let err = H2NegotiationFailed;
        assert_eq!(err.to_string(), "server did not negotiate h2 via ALPN");
    }

    #[test]
    fn test_h2_negotiation_failed_is_error() {
        let err = H2NegotiationFailed;
        let _: &dyn std::error::Error = &err;
    }

    #[test]
    fn test_h2_negotiation_failed_source_is_none() {
        use std::error::Error;
        let err = H2NegotiationFailed;
        assert!(err.source().is_none());
    }

    #[test]
    fn test_h2_negotiation_failed_downcastable() {
        let err: Box<dyn std::error::Error + Send + Sync> = Box::new(H2NegotiationFailed);
        assert!(err.downcast_ref::<H2NegotiationFailed>().is_some());
    }

    #[test]
    fn test_is_neg_fail_direct_downcast() {
        let err: crate::error::BoxError = Box::new(H2NegotiationFailed);
        let is_neg_fail = err.downcast_ref::<H2NegotiationFailed>().is_some();
        assert!(is_neg_fail);
    }

    #[test]
    fn test_non_neg_fail_error_not_detected() {
        let err: crate::error::BoxError = Box::new(std::io::Error::new(
            std::io::ErrorKind::ConnectionRefused,
            "connection refused",
        ));
        let is_neg_fail = err.downcast_ref::<H2NegotiationFailed>().is_some();
        assert!(!is_neg_fail);
    }

    #[test]
    fn test_method_is_idempotent() {
        use http::Method;
        for m in [
            Method::GET,
            Method::HEAD,
            Method::OPTIONS,
            Method::TRACE,
            Method::PUT,
            Method::DELETE,
        ] {
            assert!(
                NegotiatingConnection::method_is_idempotent(&m),
                "{m:?} must be idempotent"
            );
        }
        for m in [Method::POST, Method::PATCH, Method::CONNECT] {
            assert!(
                !NegotiatingConnection::method_is_idempotent(&m),
                "{m:?} must NOT be replayed on a fallback connection"
            );
        }
    }

    #[test]
    fn test_wrapped_neg_fail_not_directly_detected() {
        let err: crate::error::BoxError = Box::new(crate::error::request(H2NegotiationFailed));
        let is_neg_fail = err.downcast_ref::<H2NegotiationFailed>().is_some();
        assert!(!is_neg_fail);
    }

    /// Spawns a TLS server advertising `alpn_protocols` that returns `body` on
    /// every request. Returns the bound address and a counter of accepted TLS
    /// connections (i.e. client handshakes performed).
    async fn spawn_server(
        alpn_protocols: Vec<Vec<u8>>,
        body: Vec<u8>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        spawn_server_with_tls_gate(alpn_protocols, body, None).await
    }

    async fn spawn_server_with_tls_gate(
        alpn_protocols: Vec<Vec<u8>>,
        body: Vec<u8>,
        mut first_connect: Option<(
            tokio::sync::oneshot::Sender<()>,
            tokio::sync::oneshot::Receiver<()>,
        )>,
    ) -> (SocketAddr, Arc<AtomicUsize>) {
        let acceptor = tls_acceptor(alpn_protocols);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts2 = accepts.clone();

        tokio::spawn(async move {
            loop {
                let (sock, _) = match listener.accept().await {
                    Ok(x) => x,
                    Err(_) => break,
                };
                accepts2.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let body = body.clone();
                let gate = first_connect.take();
                tokio::spawn(async move {
                    if let Some((accepted, resume)) = gate {
                        let _ = accepted.send(());
                        let _ = resume.await;
                    }
                    let tls = match acceptor.accept(sock).await {
                        Ok(t) => t,
                        Err(_) => return,
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(move |_req| {
                        let body = body.clone();
                        async move {
                            Ok::<_, std::convert::Infallible>(hyper::Response::new(Body::from(
                                body,
                            )))
                        }
                    });
                    let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new())
                        .serve_connection_with_upgrades(io, svc)
                        .await;
                });
            }
        });

        (addr, accepts)
    }

    fn tls_acceptor(alpn_protocols: Vec<Vec<u8>>) -> TlsAcceptor {
        let cert = CertificateDer::from(std::fs::read("tests/support/server.cert").unwrap());
        let key =
            PrivateKeyDer::try_from(std::fs::read("tests/support/server.key").unwrap()).unwrap();
        let mut tls = ServerConfig::builder_with_provider(std::sync::Arc::new(
            tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)
        .unwrap();
        tls.alpn_protocols = alpn_protocols;
        TlsAcceptor::from(Arc::new(tls))
    }

    #[tokio::test]
    async fn h2_connect_waiter_takes_over_after_failed_tls_handshake() {
        use std::future::{poll_fn, Future};
        use std::task::Poll;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("https://{}/", listener.local_addr().unwrap());
        let client = Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let leader = tokio::spawn(client.get(&url).send());
        let (failed_socket, _) = listener.accept().await.unwrap();
        let mut waiter = Box::pin(client.get(url).send());
        poll_fn(|cx| {
            assert!(waiter.as_mut().poll(cx).is_pending());
            assert!(listener.poll_accept(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        drop(failed_socket);
        assert!(leader.await.unwrap().is_err());

        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor(vec![b"h2".to_vec()])
                .accept(socket)
                .await
                .unwrap();
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(tls),
                    service_fn(|_| async {
                        Ok::<_, std::convert::Infallible>(http::Response::new(Body::from(
                            "recovered",
                        )))
                    }),
                )
                .await
                .unwrap();
        });
        assert_eq!(waiter.await.unwrap().text().await.unwrap(), "recovered");
        server.abort();
    }

    /// Issues `n` sequential requests to `addr` and asserts each returns `"hello"`.
    async fn client_requests(addr: SocketAddr, n: usize) {
        let client = Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .unwrap();
        for _ in 0..n {
            let resp = client
                .get(format!("https://{addr}/"))
                .send()
                .await
                .expect("request failed");
            assert!(resp.status().is_success());
            assert_eq!(resp.text().await.unwrap(), "hello");
        }
    }

    /// Server advertises only `http/1.1`; the client must negotiate HTTP/1.1 over a single TLS handshake and reuse it (exactly one handshake).
    #[tokio::test]
    async fn all_pref_http1_only_single_handshake() {
        let (addr, accepts) = spawn_server(vec![b"http/1.1".into()], b"hello".to_vec()).await;
        client_requests(addr, 5).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "http/1.1-only server: expected exactly one TLS handshake across many requests"
        );
    }

    /// Server advertises only `h2`; requests must multiplex over a single TLS handshake (exactly one handshake).
    #[tokio::test]
    async fn all_pref_h2_only_single_handshake() {
        let (addr, accepts) = spawn_server(vec![b"h2".into()], b"hello".to_vec()).await;
        client_requests(addr, 5).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "h2-only server: expected exactly one TLS handshake across many requests"
        );
    }

    #[tokio::test]
    async fn tcp_idle_limit_is_per_origin_and_zero_disables_idle_reuse() {
        for protocol in ["http/1.1", "h2"] {
            for limit in [0, 1] {
                let (first, accepts) =
                    spawn_server(vec![protocol.as_bytes().into()], b"hello".to_vec()).await;
                let (second, _) =
                    spawn_server(vec![protocol.as_bytes().into()], b"hello".to_vec()).await;
                let client = Client::builder()
                    .no_proxy()
                    .danger_accept_invalid_certs(true)
                    .pool_max_idle_per_host(limit)
                    .build()
                    .unwrap();
                for addr in [first, second, first] {
                    let response = client.get(format!("https://{addr}/")).send().await.unwrap();
                    assert_eq!(response.text().await.unwrap(), "hello");
                }
                assert_eq!(accepts.load(Ordering::SeqCst), 2 - limit, "{protocol}");
            }
        }
    }

    #[tokio::test]
    async fn h2_receive_stream_limit_does_not_serialize_outgoing_requests() {
        let (addr, accepts) = spawn_server(vec![b"h2".into()], b"hello".to_vec()).await;
        let client = Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .http2_max_concurrent_streams(1)
            .pool_max_idle_per_host(0)
            .timeout(Duration::from_secs(2))
            .build()
            .unwrap();
        let url = format!("https://{addr}/");
        let first = client.get(&url).send().await.unwrap();
        let second = client.get(&url).send().await.unwrap();
        assert_eq!(first.text().await.unwrap(), "hello");
        assert_eq!(second.text().await.unwrap(), "hello");
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    /// Server advertises both but ALPN-selects `http/1.1` first; the client must take HTTP/1.1 fallback on the *same* handshake and reuse it (exactly one handshake).
    #[tokio::test]
    async fn all_pref_http2_to_http1_single_handshake() {
        let (addr, accepts) =
            spawn_server(vec![b"http/1.1".into(), b"h2".into()], b"hello".to_vec()).await;
        client_requests(addr, 5).await;
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "http2->http1 server: expected exactly one TLS handshake across many requests"
        );
    }

    /// Regression: with `HttpVersionPref::All` against an h1-only server, a pooled
    /// connection whose 1 MB response body is still streaming must not be reused by
    /// the next request. The first request performs the handshake, drops its
    /// `Http1SendGuard` (returning the `SendRequest` to the pool), and leaves its
    /// 1 MB body in flight; reusing it would interleave/corrupt the two responses.
    #[tokio::test]
    async fn all_pref_http1_only_reuse_while_streaming() {
        let body = vec![b'x'; 1_000_000];
        let (addr, _accepts) = spawn_server(vec![b"http/1.1".into()], body.clone()).await;

        let client = Client::builder()
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .danger_accept_invalid_hostnames(true)
            .build()
            .unwrap();

        for _ in 0..16 {
            // Request 1: response returned, guard dropped (sender pooled), but
            // the 1 MB body is still held in `resp1` and in flight.
            let resp1 = client
                .get(format!("https://{addr}/"))
                .send()
                .await
                .expect("request 1 failed");

            // Request 2: must reuse the pooled connection from request 1 while
            // `resp1`'s body is still streaming.
            let resp2 = client
                .get(format!("https://{addr}/"))
                .send()
                .await
                .expect("request 2 failed: pool reused a connection mid-stream");

            // Drain both bodies; both must be complete and uncorrupted.
            let (b1, b2) = tokio::join!(resp1.text(), resp2.text());
            assert_eq!(
                b1.unwrap().len(),
                1_000_000,
                "response 1 body truncated/corrupted"
            );
            assert_eq!(
                b2.unwrap().len(),
                1_000_000,
                "response 2 body truncated/corrupted"
            );
        }
    }

    #[tokio::test]
    async fn custom_proxy_routes_each_tls_path() {
        for (alpn, http1_only) in [("http/1.1", true), ("http/1.1", false), ("h2", false)] {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};

            let (addr, _) = spawn_server(vec![alpn.as_bytes().to_vec()], b"direct".to_vec()).await;
            let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
            let connect = tokio::spawn(async move {
                let (mut stream, _) = proxy.accept().await.unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(stream.read_u8().await.unwrap());
                }
                assert!(request.starts_with(format!("CONNECT {addr} HTTP/1.1\r\n").as_bytes()));
                stream
                    .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                    .await
                    .unwrap();
            });
            let mut builder = Client::builder()
                .proxy(crate::Proxy::custom(move |url| {
                    (url.path() == "/via-proxy").then(|| proxy_url.clone())
                }))
                .danger_accept_invalid_certs(true)
                .timeout(Duration::from_secs(3));
            if http1_only {
                builder = builder.http1_only();
            }
            let client = builder.build().unwrap();
            let url = format!("https://{addr}");
            assert_eq!(
                client.get(&url).send().await.unwrap().text().await.unwrap(),
                "direct"
            );
            client
                .get(format!("{url}/via-proxy"))
                .send()
                .await
                .unwrap_err();
            tokio::time::timeout(Duration::from_secs(3), connect)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[tokio::test]
    async fn negotiated_http1_reuses_only_the_selected_proxy_route() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (addr, accepts) = spawn_server(vec![b"http/1.1".into()], b"hello".to_vec()).await;
        let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_url = format!("http://{}", proxy.local_addr().unwrap());
        let proxy_task = tokio::spawn(async move {
            let mut tunnels = tokio::task::JoinSet::new();
            loop {
                let (mut downstream, _) = proxy.accept().await.unwrap();
                tunnels.spawn(async move {
                    let mut request = Vec::new();
                    while !request.ends_with(b"\r\n\r\n") {
                        request.push(downstream.read_u8().await.unwrap());
                    }
                    assert!(request.starts_with(format!("CONNECT {addr} HTTP/1.1\r\n").as_bytes()));
                    let mut upstream = tokio::net::TcpStream::connect(addr).await.unwrap();
                    downstream
                        .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                        .await
                        .unwrap();
                    let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
                });
            }
        });
        let route = crate::Proxy::custom(move |url| {
            url.path()
                .starts_with("/via-proxy")
                .then(|| proxy_url.clone())
        });
        let mut client = Client::builder()
            .proxy(route.clone())
            .danger_accept_invalid_certs(true)
            .pool_idle_timeout(None)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();

        for (path, connections) in [("/via-proxy-a", 1), ("/direct", 2), ("/via-proxy-b", 2)] {
            let response = client
                .get(format!("https://{addr}{path}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.text().await.unwrap(), "hello");
            assert_eq!(accepts.load(Ordering::SeqCst), connections, "on {path}");
        }
        // A cold route must release waiters even when ALPN chooses HTTP/1.1.
        client.set_proxies(vec![route]);
        let url = format!("https://{addr}/via-proxy-concurrent");
        let (first, second) = tokio::join!(client.get(&url).send(), client.get(&url).send());
        for response in [first, second] {
            assert_eq!(response.unwrap().text().await.unwrap(), "hello");
        }
        proxy_task.abort();
    }

    /// Regression: an in-flight keep-alive PING must survive `select!` re-entries
    /// (a tick firing while a PING is outstanding). Mirrors `ensure_driver_spawned`'s
    /// loop with the real `poll_ping` helper; the old `take()`-based code dropped
    /// the future on re-entry, so the ping never resolved.
    #[tokio::test]
    async fn keepalive_in_flight_ping_survives_select_reentry() {
        use std::time::Duration;

        // A mock ping that resolves Ok(()) after 50ms (simulating a PONG).
        let fut: PingFuture = Box::pin(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(())
        });
        let mut ping_fut: Option<PingFuture> = Some(fut);

        // Tick faster (10ms) than the ping latency (50ms) so re-entries happen
        // while the ping is still in flight — the exact condition that used to
        // drop the future.
        let mut interval = tokio::time::interval(Duration::from_millis(10));
        interval.tick().await; // skip first immediate tick

        let result = 'outer: loop {
            tokio::select! {
                _ = interval.tick() => {
                    // Mimics the driver: on a tick, fall through and re-enter
                    // the `select!` (which re-evaluates the `poll_ping` branch,
                    // i.e. re-creates the branch future).
                }
                r = poll_ping(&mut ping_fut), if ping_fut.is_some() => {
                    break 'outer r;
                }
            }
        };

        assert!(
            result.is_ok(),
            "in-flight keep-alive ping was dropped on select! re-entry \
             instead of being driven to completion"
        );
    }

    /// End-to-end: runs `ensure_driver_spawned`'s real driver loop against a live
    /// duplex h2 server (interval 10 ms). If the in-flight PING were dropped on
    /// re-entry, the connection tears down and the trailing request fails.
    #[tokio::test]
    async fn keepalive_real_driver_ping_keeps_connection_alive() {
        use std::time::Duration;
        use tokio::sync::Mutex;

        let (io_client, io_server) = tokio::io::duplex(64 * 1024);

        // H2 server: establish and KEEP the connection alive. In this fork the
        // server `Connection` is driven by repeatedly calling `accept()`, which
        // also processes connection-level frames (PING/PONG). Looping on accept
        // keeps the connection up so it pongs our keep-alive pings.
        let server_task = tokio::spawn(async move {
            let mut conn = match h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await
            {
                Ok(c) => c,
                Err(_) => return,
            };
            while let Some(Ok((_req, mut send))) = conn.accept().await {
                let rsp = http::Response::new(());
                let _ = send.send_response(rsp, false);
            }
        });

        let (mut send_request, mut conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();

        let ping_pong = conn.ping_pong();
        let conn: crate::async_impl::h2_client::pool::H2Connection = Box::pin(conn);

        let keep_alive = crate::async_impl::h2_client::pool::KeepAliveConfig {
            interval: Some(Duration::from_millis(10)),
            timeout: Some(Duration::from_millis(500)),
            while_idle: true,
        };
        let identity = Arc::new(AtomicUsize::new(1));
        // Faithful copy of ensure_driver_spawned's spawned task (no Pool needed).
        let ping_pong: Option<Arc<Mutex<h2::PingPong>>> =
            ping_pong.map(|p| Arc::new(Mutex::new(p)));
        let mut conn = conn;
        tokio::spawn(async move {
            if let Some(interval) = keep_alive.interval.filter(|i| !i.is_zero()) {
                let mut interval = tokio::time::interval(interval);
                interval.tick().await;
                let timeout = keep_alive.timeout.unwrap_or(Duration::from_secs(10));
                let mut ping_fut: Option<PingFuture> = None;
                let result = loop {
                    tokio::select! {
                        result = &mut conn => { break result; }
                        _ = interval.tick() => {
                            if !keep_alive.while_idle
                                && identity.load(Ordering::Acquire) == 0
                            { continue; }
                            if ping_fut.is_none() {
                                if let Some(pp) = &ping_pong {
                                    let pp = Arc::clone(pp);
                                    ping_fut = Some(Box::pin(async move {
                                        let mut guard = pp.lock().await;
                                        match tokio::time::timeout(
                                            timeout, guard.ping(h2::Ping::opaque()),
                                        ).await {
                                            Ok(Ok(_)) => Ok(()),
                                            Ok(Err(e)) => Err(e),
                                            Err(_) => Err(h2::Reason::NO_ERROR.into()),
                                        }
                                    }));
                                }
                            }
                        }
                        ping_result = poll_ping(&mut ping_fut), if ping_fut.is_some() => {
                            if let Err(e) = ping_result {
                                if e.reason() == Some(h2::Reason::NO_ERROR) {
                                    warn!("h2 keep-alive timeout, closing connection");
                                } else {
                                    warn!("h2 keep-alive ping error: {}", e);
                                }
                                break Err(e);
                            }
                        }
                    }
                };
                if let Err(e) = result {
                    warn!("h2 connection driver error: {}", e);
                }
            } else {
                if let Err(e) = conn.await {
                    warn!("h2 connection driver error: {}", e);
                }
            }
        });

        // Let many keep-alive intervals tick and pings fly (the in-flight ping
        // future is re-entered on every tick — the condition that used to drop
        // it).
        tokio::time::sleep(Duration::from_millis(200)).await;

        // The connection must still be alive: poll_ready must succeed. If the
        // in-flight PING had been dropped on select! re-entry, the PONG would
        // never be observed, the driver would tear the connection down during
        // the storm, and poll_ready would return Err (GOAWAY/FIN/transport).
        let ready = std::future::poll_fn(|cx| send_request.poll_ready(cx)).await;
        assert!(
            ready.is_ok(),
            "connection was torn down by keep-alive: in-flight ping not driven to completion"
        );

        drop(server_task);
    }

    #[tokio::test]
    async fn proxy_update_retires_alpn_connections_after_bodies_drain() {
        for alpn in ["http/1.1", "h2"] {
            let body = vec![b'x'; 1_000_000];
            let (addr, accepts) = spawn_server(vec![alpn.as_bytes().to_vec()], body.clone()).await;
            let mut client = Client::builder()
                .no_proxy()
                .danger_accept_invalid_certs(true)
                .timeout(Duration::from_secs(3))
                .build()
                .unwrap();
            let url = format!("https://{addr}/");
            let response = client.get(&url).send().await.unwrap();
            client.set_proxies(Vec::new());
            assert_eq!(response.bytes().await.unwrap().as_ref(), body);
            let next = client.get(&url).send().await.unwrap();
            assert_eq!(next.bytes().await.unwrap().as_ref(), body);
            assert_eq!(accepts.load(Ordering::SeqCst), 2, "{alpn}");
        }
    }

    #[tokio::test]
    async fn proxy_update_retires_pending_http2_connection() {
        let (accepted, wait_for_accept) = tokio::sync::oneshot::channel();
        let (resume, wait_for_resume) = tokio::sync::oneshot::channel();
        let (addr, accepts) = spawn_server_with_tls_gate(
            vec![b"h2".into()],
            b"hello".to_vec(),
            Some((accepted, wait_for_resume)),
        )
        .await;
        let mut client = Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .danger_accept_invalid_certs(true)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let url = format!("https://{addr}/");
        let clone = client.clone();
        let first = tokio::spawn(clone.get(&url).send());
        tokio::time::timeout(Duration::from_secs(3), wait_for_accept)
            .await
            .unwrap()
            .unwrap();
        client.set_proxies(Vec::new());
        resume.send(()).unwrap();
        assert_eq!(first.await.unwrap().unwrap().text().await.unwrap(), "hello");
        assert_eq!(
            clone.get(&url).send().await.unwrap().text().await.unwrap(),
            "hello"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn impersonated_legacy_fallback_can_negotiate_http2() {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = tls_acceptor(vec![b"http/1.1".to_vec()])
                .accept(socket)
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor(vec![b"h2".to_vec()])
                .accept(socket)
                .await
                .unwrap();
            hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(
                    TokioIo::new(tls),
                    service_fn(|_| async {
                        Ok::<_, std::convert::Infallible>(http::Response::new(Body::from(
                            "fallback",
                        )))
                    }),
                )
                .await
                .unwrap();
        });
        let client = Client::builder()
            .impersonate(crate::Impersonate::Chrome)
            .no_proxy()
            .danger_accept_invalid_certs(true)
            .tls_info(true)
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();
        let response = client.get(format!("https://{addr}/")).send().await.unwrap();
        assert_eq!(response.version(), http::Version::HTTP_2);
        let info = response.extensions().get::<crate::tls::TlsInfo>().unwrap();
        assert_eq!(info.version(), Some(crate::tls::Version::TLS_1_3));
        assert_eq!(response.text().await.unwrap(), "fallback");
        server.abort();
    }

    #[tokio::test]
    async fn mixed_mode_rejects_unexpected_negotiated_alpn() {
        let (addr, accepts) = spawn_server(vec![b"unknown".to_vec()], Vec::new()).await;
        let settings = crate::imp::get_browser_settings(crate::Impersonate::Chrome, None);
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::tls::NoVerifier))
        .with_no_client_auth();
        tls.browser_emulation = Some((*settings.browser_emulator).clone());
        tls.alpn_protocols = vec![b"unknown".to_vec()];
        let error = Client::builder()
            .use_preconfigured_tls(tls)
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
            .get(format!("https://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(
            format!("{error:?}").contains("unexpected ALPN protocol"),
            "{error:?}"
        );
        assert_eq!(accepts.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn legacy_fallback_rejects_unexpected_negotiated_alpn() {
        use tokio::io::AsyncWriteExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut tls = tls_acceptor(vec![b"http/1.1".to_vec()])
                .accept(socket)
                .await
                .unwrap();
            tls.shutdown().await.unwrap();
            let (socket, _) = listener.accept().await.unwrap();
            let tls = tls_acceptor(vec![b"unknown".to_vec()])
                .accept(socket)
                .await
                .unwrap();
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(
                    TokioIo::new(tls),
                    service_fn(|_| async {
                        Ok::<_, std::convert::Infallible>(http::Response::new(Body::empty()))
                    }),
                )
                .await;
        });
        let settings = crate::imp::get_browser_settings(crate::Impersonate::Chrome, None);
        let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(crate::tls::NoVerifier))
        .with_no_client_auth();
        tls.browser_emulation = Some((*settings.browser_emulator).clone());
        tls.alpn_protocols = vec![b"http/1.1".to_vec(), b"unknown".to_vec()];
        let error = Client::builder()
            .use_preconfigured_tls(tls)
            .no_proxy()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap()
            .get(format!("https://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(
            format!("{error:?}").contains("unexpected ALPN protocol"),
            "{error:?}"
        );
        server.await.unwrap();
    }
}
