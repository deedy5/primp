//! Minimal HTTP/1.1 connection pool for the ALPN `http/1.1` fallback.
//!
//! When `http_version_pref == All`, the h2 pool may return a TLS stream on
//! which the server picked `http/1.1` (`ConnectOutcome::Http1`). We run
//! HTTP/1.1 over it and keep it alive for reuse, keyed by the same
//! `scheme:host:port` as the h2 pool.
//!
//! HTTP/1.1 is serial: a connection is loaned to one request at a time and
//! returned (for reuse) once its response body is dropped.

use std::pin::Pin;
use std::sync::{Arc, Mutex};

use foldhash::{HashMap, HashMapExt};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use http::{Request, Uri};
use http_body::Frame;
use http_body_util::BodyExt;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;

use crate::async_impl::body::Body;
use crate::async_impl::h2_client::pool::AsyncStream;
use crate::async_impl::BoxBody;
use crate::error::{request, BoxError};
use crate::tls::TlsInfo;
use crate::util::recover_lock;

type SendRequest = http1::SendRequest<Body>;

/// Default cap on distinct host entries kept alive in the fallback pool
/// (256); overridable via [`Http1Pool::with_max_idle_entries`]. Bounds the
/// sockets held open for HTTPS hosts that negotiate `http/1.1` via ALPN.
const MAX_IDLE_ENTRIES: usize = 256;

/// How long an idle fallback connection is kept (90s) before eviction.
/// Mirrors `ClientBuilder::pool_idle_timeout`; keep default in sync with
/// `Config::pool_idle_timeout` (`crates/primp/src/async_impl/client.rs:311`)
/// and the H2/H3 pools (`Pool::new` / `H3Client::new`).
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

struct Entry {
    /// Parked sender, independent of other connections currently on loan.
    sender: Option<SendRequest>,
    tls_info: Option<TlsInfo>,
    /// Number of connections currently on loan for this key.
    busy: usize,
    /// When the idle `sender` was last returned to the pool (used for eviction).
    idle_since: Instant,
}

/// Small pooled HTTP/1.1 client for the ALPN `http/1.1` fallback.
///
/// Connections are keyed by `scheme:host:port` and loaned to one request at a
/// time; the next request reuses the connection once its response body drops.
/// Keeps TLS handshakes minimal for h2-unsupported hosts while still opening
/// extra connections under true concurrency.
pub(crate) struct Http1Pool {
    inner: Arc<Mutex<HashMap<String, Entry>>>,
    max_idle_entries: usize,
    idle_timeout: Option<Duration>,
    cleanup_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    is_owner: bool,
}

impl Clone for Http1Pool {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            max_idle_entries: self.max_idle_entries,
            idle_timeout: self.idle_timeout,
            cleanup_handle: Arc::clone(&self.cleanup_handle),
            is_owner: false,
        }
    }
}

impl Drop for Http1Pool {
    fn drop(&mut self) {
        if self.is_owner {
            if let Some(handle) = recover_lock(&self.cleanup_handle).take() {
                handle.abort();
            }
            // Outstanding response bodies own their senders and can still
            // finish. Removing their entries also prevents late returns from
            // parking sockets in the retired pool.
            recover_lock(&self.inner).clear();
        }
    }
}

impl Http1Pool {
    pub(crate) fn empty_like(&self) -> Self {
        Self::with_idle_timeout(self.max_idle_entries, self.idle_timeout)
    }

    pub(crate) fn retire_proxy_route(&self, key_suffix: &str) {
        recover_lock(&self.inner).retain(|key, _| !key.ends_with(key_suffix));
    }

    pub(crate) fn new() -> Self {
        Self::with_max_idle_entries(MAX_IDLE_ENTRIES)
    }

    /// Set the max host entries (idle connections); mirrors
    /// `ClientBuilder::pool_max_connections` and defaults to
    /// [`MAX_IDLE_ENTRIES`]. Clamped to at least 1.
    /// Idle timeout defaults to [`DEFAULT_IDLE_TIMEOUT`] (90s).
    pub(crate) fn with_max_idle_entries(max_idle_entries: usize) -> Self {
        Self::with_idle_timeout(max_idle_entries, Some(DEFAULT_IDLE_TIMEOUT))
    }

    /// Pool with timeout; `None` disables timeout-based eviction.
    pub(crate) fn with_idle_timeout(
        max_idle_entries: usize,
        idle_timeout: Option<Duration>,
    ) -> Self {
        Http1Pool {
            inner: Arc::new(Mutex::new(HashMap::new())),
            max_idle_entries,
            idle_timeout,
            cleanup_handle: Arc::new(Mutex::new(None)),
            is_owner: true,
        }
    }

    fn spawn_idle_cleanup(&self) {
        if self.max_idle_entries == 0 {
            return;
        }
        let Some(timeout) = self.idle_timeout.filter(|timeout| !timeout.is_zero()) else {
            return;
        };
        let mut cleanup_handle = recover_lock(&self.cleanup_handle);
        if cleanup_handle
            .as_ref()
            .is_some_and(|task| !task.is_finished())
        {
            return;
        }
        let inner = Arc::downgrade(&self.inner);
        let max_idle_entries = self.max_idle_entries;
        let sweep_interval = (timeout / 2).max(Duration::from_millis(1));
        *cleanup_handle = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(sweep_interval).await;
                let Some(inner) = inner.upgrade() else {
                    break;
                };
                let mut g = recover_lock(&inner);
                evict_stale(&mut g, max_idle_entries, Some(timeout));
            }
        }));
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let mut g = recover_lock(&self.inner);
        g.retain(|_, e| e.busy > 0);
        for e in g.values_mut() {
            e.sender.take();
        }
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        recover_lock(&self.inner)
            .values()
            .filter(|e| e.sender.is_some())
            .count()
    }

    /// Try to reuse a pooled HTTP/1.1 connection for `key`.
    ///
    /// Returns `None` if no idle connection is ready (the caller then performs
    /// the TLS+ALPN handshake and calls [`request`]).
    pub(crate) fn get(&self, key: &str) -> Option<Http1SendGuard> {
        let (sender, tls_info) = {
            let mut g = recover_lock(&self.inner);
            let entry = g.get_mut(key)?;
            let sender = entry.sender.as_mut()?;
            let expired = self
                .idle_timeout
                .is_some_and(|timeout| entry.idle_since.elapsed() > timeout);
            let readiness = if expired {
                false
            } else {
                // Probe once in place. If the previous response is still
                // draining, keep the sender and its idle age, and let the
                // caller open a fresh connection without waiting.
                let mut cx = Context::from_waker(std::task::Waker::noop());
                match sender.poll_ready(&mut cx) {
                    Poll::Pending => return None,
                    Poll::Ready(result) => result.is_ok(),
                }
            };
            if !readiness {
                entry.sender.take();
                if entry.busy == 0 {
                    g.remove(key);
                }
                return None;
            }
            entry.busy += 1;
            (entry.sender.take(), entry.tls_info.clone())
        };
        Some(Http1SendGuard {
            pool: self.clone(),
            key: key.to_string(),
            sender,
            tls_info,
        })
    }

    /// Send `req` on the freshly negotiated `stream`, parking any idle spare.
    /// If inserting the fresh stream fails, use the idle connection instead.
    pub(crate) async fn request(
        &self,
        key: &str,
        stream: Box<dyn AsyncStream + Unpin + Send + 'static>,
        tls_info: Option<TlsInfo>,
        req: Request<Body>,
    ) -> Result<http::Response<BoxBody>, crate::Error> {
        let mut guard = match self.insert(key.to_string(), stream, tls_info).await {
            Ok(fresh) => fresh,
            Err(err) => self.get(key).ok_or_else(|| request(err))?,
        };
        guard.send_request(req).await
    }

    /// Build an HTTP/1.1 connection over an established TLS stream, spawn its
    /// driver, and return a guard holding the sender. On drop the guard
    /// returns the sender (and `tls_info`) to the pool for reuse.
    async fn insert(
        &self,
        key: String,
        stream: Box<dyn AsyncStream + Unpin + Send + 'static>,
        tls_info: Option<TlsInfo>,
    ) -> Result<Http1SendGuard, BoxError> {
        self.spawn_idle_cleanup();
        let io = TokioIo::new(stream);
        let (sender, conn) = http1::handshake::<_, Body>(io)
            .await
            .map_err(|e| -> BoxError { Box::new(e) })?;
        // Spawn the connection driver. Dropping the JoinHandle does NOT abort
        // the task (same as the h2 driver); the connection stays alive as long
        // as at least one SendRequest clone exists (the one held in the pool).
        tokio::spawn(async move {
            let _ = conn.await;
        });
        // Register only after the handshake succeeds. A spare can stay parked
        // under the same key while this new sender is on loan.
        {
            let mut g = recover_lock(&self.inner);
            evict_stale(&mut g, self.max_idle_entries, self.idle_timeout);
            let entry = g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
            entry.busy += 1;
        }
        Ok(Http1SendGuard {
            pool: self.clone(),
            key,
            sender: Some(sender),
            tls_info,
        })
    }
}

/// Holds a borrowed HTTP/1.1 sender; on drop it returns the sender (and its
/// `tls_info`) to the pool so the connection is reused by a later request.
pub(crate) struct Http1SendGuard {
    pool: Http1Pool,
    key: String,
    sender: Option<SendRequest>,
    tls_info: Option<TlsInfo>,
}

impl Http1SendGuard {
    #[cfg(test)]
    fn park(mut self) {
        if let Some(sender) = self.sender.take() {
            return_sender(&self.pool, &self.key, sender, self.tls_info.take());
        }
    }

    pub(crate) async fn send_request(
        &mut self,
        req: Request<Body>,
    ) -> Result<http::Response<BoxBody>, crate::Error> {
        // This connection is directly connected to the origin server (the TLS
        // stream was established by the h2 connector over the same handshake),
        // so the request MUST be sent in *origin-form* (`GET /path HTTP/1.1`).
        // hyper's `http1::SendRequest` writes *absolute-form*
        // (`GET https://host/path HTTP/1.1`) whenever the request URI still
        // carries a scheme+authority, which strict origin servers (e.g. nginx)
        // reject with `400 Bad Request`. Rewrite to origin-form before sending.
        let req = rewrite_to_origin_form(req);
        // Borrow the sender in place instead of moving it out of the guard:
        // hyper's `send_request` takes `&mut self`, so the sender can stay
        // inside the guard for the whole send. If the caller cancels this
        // future mid-send (client total/read timeout, dropped request), the
        // guard's `Drop` discards the sender and undoes the `busy`
        // bump. Moving it into a local would drop the connection silently on
        // cancellation, leaking `busy` and leaving a sender-less entry behind.
        let resp = match self.sender.as_mut() {
            Some(sender) => sender.send_request(req).await,
            None => {
                return Err(request(std::io::Error::other(
                    "Http1SendGuard held no sender",
                )));
            }
        };
        let resp = match resp {
            Ok(resp) => resp,
            Err(e) => {
                // The request failed before producing a body, so the sender
                // was never moved into a `PoolReturningBody`. Discard it
                // (decrementing `busy`) instead of re-parking: a `send_request`
                // error leaves the connection's keep-alive state indeterminate
                // (hyper aborts the connection), so the failed sender must
                // never be parked over a healthy idle connection — `return_sender`
                // keeps the most-recently-returned sender, so re-parking the
                // dead one would evict the good parked connection. Cancelled
                // sends likewise discard via `Drop`.
                if self.sender.take().is_some() {
                    return_sender_discard(&self.pool, &self.key);
                }
                return Err(request(e));
            }
        };
        let (mut parts, body) = resp.into_parts();
        if let Some(tls_info) = self.tls_info.clone() {
            parts.extensions.insert(tls_info);
        }
        // Move the sender out of the guard into the response body wrapper. The
        // connection is only returned to the pool once the caller has finished
        // (or discarded) the response body, so a connection whose previous
        // response is still being streamed can never be handed to a new
        // request.
        let sender = match self.sender.take() {
            Some(sender) => sender,
            None => {
                // Unreachable: the sender is only taken by the error path
                // above (which returns early) and here. Graceful fallback —
                // no panics on the request path under `panic = "abort"`.
                return Err(request(std::io::Error::other(
                    "Http1SendGuard lost its sender",
                )));
            }
        };
        let body = PoolReturningBody {
            inner: body.map_err(request).boxed(),
            sender: Some(sender),
            pool: self.pool.clone(),
            key: self.key.clone(),
            tls_info: self.tls_info.clone(),
        };
        Ok(http::Response::from_parts(parts, body.boxed()))
    }
}

impl Drop for Http1SendGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            drop(sender);
            return_sender_discard(&self.pool, &self.key);
        }
    }
}

/// Prepare a request for the ALPN-negotiated HTTP/1.1 fallback connection.
///
/// Unlike the legacy hyper client, this origin-connected path does not
/// auto-rewrite to origin-form (`GET /path` instead of absolute-form) — which
/// strict servers reject with `400` — nor inject the mandatory `Host` header.
/// Both are done here.
fn rewrite_to_origin_form<B>(req: Request<B>) -> Request<B> {
    let (mut parts, body) = req.into_parts();

    // Derive the Host value from the original (absolute) URI before we strip
    // the authority to build origin-form.
    let host = host_authority(&parts.uri);

    // 1. Rewrite the URI to origin-form (path + query only).
    // Build from the parsed `PathAndQuery` component instead of re-parsing
    // the string: a failed re-parse would leak the absolute-form to the
    // wire, which strict servers reject with 400.
    let rewritten = parts.uri.path_and_query().map(|pq| {
        let mut new_parts = http::uri::Parts::default();
        new_parts.path_and_query = Some(pq.clone());
        Uri::from_parts(new_parts).ok()
    });
    match rewritten {
        Some(Some(new_uri)) => parts.uri = new_uri,
        Some(None) => {
            log::warn!("h1 fallback: failed to rewrite URI to origin-form");
        }
        // No path and no query → the empty-path origin-form "/".
        None => parts.uri = Uri::default(),
    }

    // 2. Ensure a `Host` header is present, derived from the original URI.
    //    Mirror hyper's legacy client: include the port only when it is not
    //    the default for the scheme.
    if !parts.headers.contains_key(http::header::HOST) {
        if let Some(host) = host {
            if let Ok(host_value) = http::HeaderValue::from_str(&host) {
                parts.headers.insert(http::header::HOST, host_value);
            }
        }
    }

    Request::from_parts(parts, body)
}

/// Build the `Host` value (host[:port]) for a URI, omitting the port when it is
/// the scheme default (80 for http, 443 for https). `None` if no authority.
fn host_authority(uri: &Uri) -> Option<String> {
    let authority = uri.authority()?;
    let host = authority.host();
    let scheme = uri.scheme_str();
    let default_port = match scheme {
        Some("http") => Some(80),
        Some("https") => Some(443),
        _ => None,
    };
    match (authority.port_u16(), default_port) {
        (Some(port), Some(default)) if port == default => Some(host.to_owned()),
        (Some(port), _) => Some(format!("{host}:{port}")),
        (None, _) => Some(host.to_owned()),
    }
}
/// Park the most recently returned sender.
fn return_sender(pool: &Http1Pool, key: &str, sender: SendRequest, tls_info: Option<TlsInfo>) {
    if pool.max_idle_entries == 0 || pool.idle_timeout == Some(Duration::ZERO) || sender.is_closed()
    {
        drop(sender);
        return_sender_discard(pool, key);
        return;
    }
    let mut g = recover_lock(&pool.inner);
    if let Some(entry) = g.get_mut(key) {
        entry.busy = entry.busy.saturating_sub(1);
        entry.sender = Some(sender);
        entry.tls_info = tls_info.or_else(|| entry.tls_info.clone());
        entry.idle_since = Instant::now();
        evict_over_idle_capacity(&mut g, pool.max_idle_entries);
    }
}

/// Decrement `busy` for a sender being discarded instead of parked (a
/// `send_request` error path: the connection's state is indeterminate, so
/// parking it would only hand the next caller a dead connection — and
/// `return_sender`'s most-recently-returned-wins would evict a healthy
/// parked connection with the failed one).
fn return_sender_discard(pool: &Http1Pool, key: &str) {
    let mut g = recover_lock(&pool.inner);
    if let Some(entry) = g.get_mut(key) {
        entry.busy = entry.busy.saturating_sub(1);
        if entry.busy == 0 && entry.sender.is_none() {
            g.remove(key);
        }
    }
}

/// Drop expired parked senders and enforce the idle cap. Keep entries that
/// still track a loan or a pending connect.
fn evict_stale(
    map: &mut HashMap<String, Entry>,
    max_idle_entries: usize,
    idle_timeout: Option<Duration>,
) {
    if let Some(timeout) = idle_timeout {
        map.retain(|_, entry| {
            if entry.sender.is_some() && entry.idle_since.elapsed() > timeout {
                entry.sender.take();
                return entry.busy > 0;
            }
            true
        });
    }

    evict_over_idle_capacity(map, max_idle_entries);
}

fn evict_over_idle_capacity(map: &mut HashMap<String, Entry>, max_idle_entries: usize) {
    if map.len() <= max_idle_entries {
        return;
    }
    let mut idle: Vec<(String, Instant)> = map
        .iter()
        .filter(|(_, e)| e.sender.is_some())
        .map(|(k, e)| (k.clone(), e.idle_since))
        .collect();
    let excess = idle.len().saturating_sub(max_idle_entries);
    if excess == 0 {
        return;
    }
    idle.sort_by_key(|(_, t)| *t);
    for (key, _) in idle.into_iter().take(excess) {
        if let Some(entry) = map.get_mut(&key) {
            entry.sender.take();
            if entry.busy == 0 {
                map.remove(&key);
            }
        }
    }
}

/// Response body that returns its HTTP/1.1 `SendRequest` to the pool when
/// dropped, tying the connection's reuse lifetime to the body so the pool
/// never hands a still-streaming connection to a new request.
struct PoolReturningBody {
    inner: BoxBody,
    sender: Option<SendRequest>,
    pool: Http1Pool,
    key: String,
    tls_info: Option<TlsInfo>,
}

impl http_body::Body for PoolReturningBody {
    type Data = bytes::Bytes;
    type Error = crate::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let frame = Pin::new(&mut self.inner).poll_frame(cx);
        if matches!(&frame, Poll::Ready(Some(Err(_)))) && self.sender.take().is_some() {
            return_sender_discard(&self.pool, &self.key);
        }
        frame
    }
}

impl Drop for PoolReturningBody {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            return_sender(&self.pool, &self.key, sender, self.tls_info.clone());
        }
    }
}

impl Default for Http1Pool {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    async fn request_with_pending_body(
        pool: &Http1Pool,
        key: &str,
    ) -> (http::Response<BoxBody>, tokio::io::DuplexStream) {
        let (client, mut peer) = tokio::io::duplex(4096);
        let request = Request::builder().uri("/").body(Body::empty()).unwrap();
        let (response, ()) =
            tokio::join!(pool.request(key, Box::new(client), None, request), async {
                let mut buf = [0; 4096];
                assert!(peer.read(&mut buf).await.unwrap() > 0);
                peer.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
                    .await
                    .unwrap();
            });
        (response.unwrap(), peer)
    }

    #[tokio::test]
    async fn failed_body_does_not_replace_parked_sender() {
        use http_body_util::BodyExt as _;

        let pool = Http1Pool::new();
        let key = "http:failed-body.example.com:80";
        let (response, peer) = request_with_pending_body(&pool, key).await;
        let (spare, _spare_peer) = tokio::io::duplex(4096);
        pool.insert(key.to_owned(), Box::new(spare), None)
            .await
            .unwrap()
            .park();
        drop(peer);
        assert!(response.into_body().collect().await.is_err());
        assert!(pool.get(key).is_some());
    }

    /// Regression test for Issue 10: when `get()`'s readiness probe fails
    /// (poll_ready returns Err after the server dropped the connection), the
    /// dead entry must be removed from the pool immediately (no zombie left
    /// behind). A subsequent `request()` then creates a fresh entry.
    #[tokio::test]
    async fn zombie_entry_from_failed_readiness_probe() {
        let pool = Http1Pool::new();
        let key = "http:zombie.example.com:80".to_string();

        // Park a live sender, then close the peer while it's in the pool.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        let guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds");
        guard.park();
        drop(server_io);

        // The driver notices the peer death asynchronously; poll until
        // `get()`'s readiness probe fails and removes the entry.
        let mut removed = false;
        for _ in 0..100 {
            if pool.get(&key).is_none() {
                removed = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(removed, "get() must return None when poll_ready fails");

        // The dead entry must be removed (no zombie left in the pool).
        {
            let g = pool.inner.lock().unwrap();
            assert!(
                !g.contains_key(&key),
                "dead entry must be removed from pool after failed readiness probe"
            );
        }

        // Now call request() with a fresh stream — a new entry is created.
        let (fresh_client, mut fresh_server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = fresh_server.read(&mut buf).await;
            let _ = fresh_server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                .await;
            let _ = fresh_server.read(&mut buf).await;
        });
        let resp = pool
            .request(
                &key,
                Box::new(fresh_client),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect("request must succeed on fresh stream");
        assert!(resp.status().is_success());
        drop(resp); // returns the fresh sender to the pool

        // The entry has an idle sender and busy == 0.
        {
            let g = pool.inner.lock().unwrap();
            let e = g.get(&key).expect("entry exists after request");
            assert!(e.sender.is_some(), "entry must have a sender after request");
            assert_eq!(e.busy, 0, "busy must be 0 after request");
        }
    }

    /// Regression test for the `busy` counter leak (#5): when `send_request`
    /// fails before producing a response body, the `busy` bump made in `insert`
    /// must be undone (the sender is discarded) rather than leaked when
    /// `Http1SendGuard::Drop` sees `sender == None`.
    #[tokio::test]
    async fn busy_is_released_on_send_request_error() {
        let pool = Http1Pool::new();
        let key = "http:busy.example.com:80".to_string();

        // Pre-create the pool entry, mirroring how `Http1Pool::request` sets up
        // the slot before calling `insert` (insert only bumps `busy` on an
        // existing entry).
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }

        // Build a real http/1.1 connection over a duplex stream. We drop the
        // server side immediately so the client `SendRequest` is live but any
        // request will fail, exercising the error path in `send_request`.
        let (client_io, server_io) = tokio::io::duplex(64 * 1024);
        drop(server_io);

        let mut guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds (handshake over duplex)");
        assert_eq!(pool.inner.lock().unwrap().get(&key).unwrap().busy, 1);

        // A request over a connection whose peer is gone must error.
        let err = guard
            .send_request(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await;
        assert!(err.is_err(), "send_request must fail on a dead peer");

        // The `busy` bump must have been released on the error path, not
        // leaked — and since the failed sender is discarded (not re-parked),
        // the entry holds no connection and is removed entirely.
        let inner = pool.inner.lock().unwrap();
        assert!(
            !inner.contains_key(&key),
            "entry with no sender and no busy count must be removed"
        );
    }

    /// A failed `send_request` must not evict a healthy parked connection:
    /// the failed sender's keep-alive state is indeterminate, so it is
    /// discarded rather than re-parked — `return_sender` keeps the
    /// most-recently-returned sender, so re-parking the failed one would
    /// replace the good idle connection with the dead one.
    #[tokio::test]
    async fn failed_send_does_not_evict_parked_good_connection() {
        let pool = Http1Pool::new();
        let key = "http:mrr-test.example.com:80".to_string();

        // Pre-create the pool entry, mirroring how `Http1Pool::request` sets up
        // the slot before calling `insert`.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }

        // Healthy connection C over a duplex with a live server side: serve a
        // request, then drop the response so C parks as the idle sender.
        let (client_c, mut server_c) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            loop {
                let n = server_c.read(&mut buf).await.ok();
                if n.is_none() || n == Some(0) {
                    break;
                }
                let _ = server_c
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
                    .await;
            }
        });
        let resp = pool
            .request(
                &key,
                Box::new(client_c),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect("request over healthy connection succeeds");
        assert!(resp.status().is_success());
        drop(resp); // parks C: busy 0, sender Some(C)

        // Dead connection G over a second duplex whose peer is gone: the send
        // fails and the failed sender must be discarded, not parked.
        let (client_g, server_g) = tokio::io::duplex(64 * 1024);
        drop(server_g);
        let mut guard_g = pool
            .insert(key.clone(), Box::new(client_g), None)
            .await
            .expect("insert succeeds (handshake over duplex)");
        let err = guard_g
            .send_request(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await;
        assert!(err.is_err(), "send over dead peer must fail");

        // The healthy parked sender C must still be the one in the pool.
        {
            let g = pool.inner.lock().unwrap();
            let e = g.get(&key).expect("entry must still exist");
            assert!(
                e.sender.is_some(),
                "healthy parked sender must survive a concurrent failed send"
            );
            assert_eq!(e.busy, 0, "busy must be released on the failed send");
        }

        // And it must still be usable: a request over the surviving parked
        // connection succeeds.
        let mut guard_c = pool
            .get(&key)
            .expect("pool must hand out the surviving connection");
        let resp = guard_c
            .send_request(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .expect("surviving connection still works");
        assert!(resp.status().is_success());
    }

    /// An entry with a sender on loan and no parked spare must survive eviction.
    #[test]
    fn evict_stale_keeps_busy_entries() {
        let mut map: HashMap<String, Entry> = HashMap::new();

        // Busy entry (on loan): kept regardless of age.
        map.insert(
            "http:busy:80".into(),
            Entry {
                sender: None,
                tls_info: None,
                busy: 2,
                idle_since: Instant::now() - DEFAULT_IDLE_TIMEOUT * 2,
            },
        );

        evict_stale(&mut map, MAX_IDLE_ENTRIES, Some(DEFAULT_IDLE_TIMEOUT));

        assert!(
            map.contains_key("http:busy:80"),
            "busy entry must not be evicted"
        );
    }

    /// `get` with `None` timeout keeps stale entries.
    #[tokio::test]
    async fn get_with_none_timeout_retains_stale_idle_connection() {
        let pool = Http1Pool::with_idle_timeout(256, None);
        let key = "http:none-timeout.example.com:80".to_string();
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds");
        guard.park();
        {
            let mut g = recover_lock(&pool.inner);
            g.get_mut(&key).unwrap().idle_since =
                Instant::now() - DEFAULT_IDLE_TIMEOUT * 10 - Duration::from_secs(1);
        }
        assert!(
            pool.get(&key).is_some(),
            "None timeout must not evict idle connection in get()"
        );
    }

    /// `evict_stale` with `None` timeout keeps all entries.
    #[tokio::test]
    async fn evict_stale_none_disables_timeout_eviction() {
        let (io, _peer) = tokio::io::duplex(64 * 1024);
        let (sender, conn) = http1::handshake::<_, Body>(TokioIo::new(io))
            .await
            .expect("handshake over duplex");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let mut map: HashMap<String, Entry> = HashMap::new();
        map.insert(
            "http:old:80".into(),
            Entry {
                sender: Some(sender),
                tls_info: None,
                busy: 0,
                idle_since: Instant::now() - DEFAULT_IDLE_TIMEOUT * 10,
            },
        );
        evict_stale(&mut map, MAX_IDLE_ENTRIES, None);
        assert!(
            map.contains_key("http:old:80"),
            "None timeout must retain idle entries"
        );
    }

    /// `evict_stale` enforces a custom entry cap when the pool is configured
    /// via `with_max_idle_entries` (mirroring `pool_max_connections`), evicting
    /// the oldest idle entries first.
    #[tokio::test]
    async fn evict_stale_enforces_custom_cap() {
        let mut map: HashMap<String, Entry> = HashMap::new();

        // Two parked senders; the first is older and shares a key with a loan.
        let old_entry = async {
            let (io, _peer) = tokio::io::duplex(64 * 1024);
            let (sender, conn) = http1::handshake::<_, Body>(TokioIo::new(io))
                .await
                .expect("handshake over duplex");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Entry {
                sender: Some(sender),
                tls_info: None,
                busy: 1,
                idle_since: Instant::now() - Duration::from_secs(10),
            }
        }
        .await;
        let new_entry = async {
            let (io, _peer) = tokio::io::duplex(64 * 1024);
            let (sender, conn) = http1::handshake::<_, Body>(TokioIo::new(io))
                .await
                .expect("handshake over duplex");
            tokio::spawn(async move {
                let _ = conn.await;
            });
            Entry {
                sender: Some(sender),
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            }
        }
        .await;
        map.insert("http:old:80".into(), old_entry);
        map.insert("http:new:80".into(), new_entry);

        evict_stale(&mut map, 1, Some(DEFAULT_IDLE_TIMEOUT));

        let old = map
            .get("http:old:80")
            .expect("outstanding loan is retained");
        assert!(old.sender.is_none(), "oldest idle sender must be evicted");
        assert_eq!(old.busy, 1);
        assert!(
            map.contains_key("http:new:80"),
            "newer idle entry must be kept"
        );
    }

    /// Regression test for the race-arm failure ordering: when the request is
    /// served on the freshly-negotiated connection and THAT send fails, the
    /// failed connection must not be parked over the good idle one. The pool
    /// must be left holding the idle connection (reusable), not the dead one.
    #[tokio::test]
    async fn request_race_failed_fresh_send_keeps_idle_connection() {
        let pool = Http1Pool::new();
        let key = "http:racefail.example.com:80".to_string();

        // Park a live idle connection whose server side answers requests.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }
        let (idle_client, mut idle_server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = idle_server.read(&mut buf).await;
            let _ = idle_server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nidle-ok")
                .await;
            let _ = idle_server.read(&mut buf).await;
        });
        let idle_guard = pool
            .insert(key.clone(), Box::new(idle_client), None)
            .await
            .expect("idle conn inserts");
        idle_guard.park();

        // A freshly-negotiated stream whose peer is already gone: sending on it
        // must fail, exercising the race arm's error path.
        let (fresh_client, fresh_server) = tokio::io::duplex(64 * 1024);
        drop(fresh_server);
        let err = pool
            .request(
                &key,
                Box::new(fresh_client),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect_err("send over the dead fresh connection must fail");
        assert!(err.is_request(), "failure must surface as a request error");

        // The pool must be left balanced and holding a *live* connection: the
        // idle one, not the failed fresh one. A subsequent request over the
        // pooled connection must succeed (the dead fresh sender would fail).
        {
            let g = pool.inner.lock().unwrap();
            let e = g.get(&key).expect("entry preserved after failed race send");
            assert_eq!(e.busy, 0, "busy must be 0 after the failed race send");
            assert!(e.sender.is_some(), "a sender must be parked");
        }

        // NOTE: the second request must go through `get()` + `send_request`
        // directly, NOT `request()`: the race arm always serves on the *fresh*
        // stream it is handed (keeping the pooled connection for reuse), so
        // `request()` with another dead stream would fail again. Reusing the
        // parked sender is what proves the pool kept the *live* idle
        // connection and not the dead fresh one.
        let mut guard = pool
            .get(&key)
            .expect("get must loan the preserved idle connection");
        let resp = guard
            .send_request(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .expect("send over the preserved idle conn must succeed");
        assert!(resp.status().is_success());
        drop(resp); // return the sender to the pool
        assert_eq!(
            pool.inner.lock().unwrap().get(&key).unwrap().busy,
            0,
            "busy must return to 0 after the second request"
        );
    }

    #[tokio::test]
    async fn clear_drops_idle_connections() {
        let pool = Http1Pool::new();
        let key = "http:clear.example.com:80".to_string();
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds over duplex");
        guard.park();
        assert_eq!(pool.len(), 1);
        pool.clear();
        assert_eq!(pool.len(), 0);
        assert!(pool.get(&key).is_none());
    }

    /// An idle pooled connection older than `DEFAULT_IDLE_TIMEOUT` must be dropped by
    /// `get` (and its entry removed) instead of being handed back as a stale,
    /// likely-dead socket.
    #[tokio::test]
    async fn get_drops_timed_out_idle_connection() {
        let pool = Http1Pool::new();
        let key = "http:idle.example.com:80".to_string();

        // Pre-create the pool entry, mirroring how `Http1Pool::request` sets up
        // the slot before calling `insert`.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }

        // Build a real http/1.1 connection over a duplex stream and return it
        // to the pool so an idle sender is parked under `key`.
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds over duplex");
        guard.park();

        // The entry now holds an idle sender.
        assert!(pool
            .inner
            .lock()
            .unwrap()
            .get(&key)
            .unwrap()
            .sender
            .is_some());

        // Backdate the idle timestamp beyond the timeout.
        {
            let mut g = recover_lock(&pool.inner);
            let e = g.get_mut(&key).unwrap();
            e.idle_since = Instant::now() - DEFAULT_IDLE_TIMEOUT - Duration::from_secs(1);
        }

        // get() must drop the stale connection and remove the entry.
        assert!(
            pool.get(&key).is_none(),
            "stale idle conn must not be loaned"
        );
        assert!(
            pool.inner.lock().unwrap().get(&key).is_none(),
            "stale entry must be removed"
        );
    }

    #[tokio::test]
    async fn get_expires_parked_sender_while_another_response_is_held() {
        let pool = Http1Pool::new();
        let key = "http:idle-with-loan.example.com:80";
        let (busy, _busy_peer) = request_with_pending_body(&pool, key).await;
        let (idle, mut idle_peer) = request_with_pending_body(&pool, key).await;
        idle_peer.write_all(b"idle").await.unwrap();
        idle.into_body().collect().await.unwrap();
        recover_lock(&pool.inner).get_mut(key).unwrap().idle_since =
            Instant::now() - DEFAULT_IDLE_TIMEOUT - Duration::from_secs(1);

        assert!(pool.get(key).is_none());
        assert_eq!(recover_lock(&pool.inner).get(key).unwrap().busy, 1);
        drop(busy);
        assert_eq!(pool.len(), 1, "the outstanding loan can still return");
    }

    #[tokio::test]
    async fn zero_idle_timeout_discards_on_return_without_cleanup() {
        let pool = Http1Pool::with_idle_timeout(1, Some(Duration::ZERO));
        let key = "http:zero-idle.example.com:80";
        let (response, mut peer) = request_with_pending_body(&pool, key).await;
        assert!(recover_lock(&pool.cleanup_handle).is_none());
        assert_eq!(recover_lock(&pool.inner)[key].busy, 1);

        peer.write_all(b"body").await.unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "body"
        );
        assert!(!recover_lock(&pool.inner).contains_key(key));

        let mut byte = [0];
        let read = tokio::time::timeout(Duration::from_secs(1), peer.read(&mut byte))
            .await
            .expect("idle HTTP/1.1 connection should close without another request")
            .unwrap();
        assert_eq!(read, 0);
    }

    #[tokio::test]
    async fn returning_connections_enforces_idle_cap_without_a_sweeper() {
        let pool = Http1Pool::with_idle_timeout(1, None);
        let (old, _old_peer) = request_with_pending_body(&pool, "http:old:80").await;
        let (new, _new_peer) = request_with_pending_body(&pool, "http:new:80").await;
        drop(old);
        evict_stale(&mut recover_lock(&pool.inner), 1, None);
        assert_eq!(pool.len(), 1);
        recover_lock(&pool.inner)
            .get_mut("http:old:80")
            .unwrap()
            .idle_since -= Duration::from_secs(1);
        drop(new);

        assert_eq!(pool.len(), 1);
        assert!(!recover_lock(&pool.inner).contains_key("http:old:80"));
    }

    #[tokio::test]
    async fn dropping_pool_owner_closes_idle_socket_while_a_body_is_held() {
        let pool = Http1Pool::new();
        let (busy, mut busy_peer) = request_with_pending_body(&pool, "http:busy:80").await;
        let (idle, mut idle_peer) = request_with_pending_body(&pool, "http:idle:80").await;
        idle_peer.write_all(b"idle").await.unwrap();
        assert_eq!(idle.into_body().collect().await.unwrap().to_bytes(), "idle");
        assert_eq!(pool.len(), 1);

        drop(pool);
        let mut byte = [0];
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), idle_peer.read(&mut byte))
                .await
                .expect("idle socket must close while the other body is held")
                .unwrap(),
            0
        );
        busy_peer.write_all(b"busy").await.unwrap();
        assert_eq!(busy.into_body().collect().await.unwrap().to_bytes(), "busy");
    }

    /// Regression test for BUG B: when `request` finds an idle connection via
    /// `get(key)` AFTER the caller already performed a TLS+ALPN handshake for
    /// `stream`, the freshly negotiated `stream` must NOT be dropped unused.
    ///
    /// We pre-park a live idle connection, then call `request` with a *second*
    /// freshly-built connection (a real handshake over a duplex stream) for the
    /// same key. The fix serves the request on the freshly negotiated stream and
    /// returns the idle connection to the pool, so neither handshake is wasted.
    /// We assert the request succeeds and that no `busy` count is leaked
    /// (it returns to 0, and the pool holds exactly one idle connection).
    #[tokio::test]
    async fn request_uses_fresh_stream_instead_of_wasting_handshake() {
        let pool = Http1Pool::new();
        let key = "http:race.example.com:80".to_string();

        // Pre-create the pool entry and park a live idle connection.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }
        let (idle_client, idle_server) = tokio::io::duplex(64 * 1024);
        let idle_guard = pool
            .insert(key.clone(), Box::new(idle_client), None)
            .await
            .expect("idle conn inserts");
        idle_guard.park();

        // A second, freshly-negotiated (hypothetical) TLS stream for the same
        // host. In the real ALPN race, this is the stream we just handshaked.
        let (fresh_client, mut fresh_server) = tokio::io::duplex(64 * 1024);
        // Drive a minimal HTTP/1.1 server so `request` can actually read a
        // response from the fresh connection (otherwise send_request errors and
        // we can't observe the reuse).
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = fresh_server.read(&mut buf).await;
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
            let _ = fresh_server.write_all(resp).await;
        });

        // `get(key)` will return the idle connection, but `request` must use the
        // freshly-negotiated `fresh_client` rather than dropping it.
        let resp = pool
            .request(
                &key,
                Box::new(fresh_client),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect("request over the fresh stream must succeed");
        assert!(resp.status().is_success());

        // Drop the response body (which holds the freshly-negotiated stream's
        // sender) so it is returned to the pool and `busy` is released.
        drop(resp);

        // `busy` must have been released back to 0 (no leak from the race): the
        // idle connection we checked out was returned unused, and the fresh
        // stream's body has been returned to the pool.
        assert_eq!(
            pool.inner.lock().unwrap().get(&key).unwrap().busy,
            0,
            "busy must return to 0 after the race path"
        );
        // Keep the idle connection's peer alive until here so the parked
        // connection is not closed mid-test.
        drop(idle_server);
    }

    /// Regression test: in the ALPN race (`request` is handed a freshly
    /// handshaked `stream` while an idle connection also exists in the pool),
    /// the freshly negotiated connection must be preserved for reuse — not
    /// silently dropped in favor of the older idle connection. We exercise this
    /// by running the race twice and asserting the pool never loses the ability
    /// to serve another request on the kept connection (i.e. no handshake is
    /// wasted and `busy` returns to 0).
    #[tokio::test]
    async fn request_race_keeps_freshly_negotiated_connection() {
        let pool = Http1Pool::new();
        let key = "http:race2.example.com:80".to_string();

        // Park a live idle connection so `get(key)` inside `request` finds it.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }
        let (_idle_client, idle_server) = tokio::io::duplex(64 * 1024);
        let idle_guard = pool
            .insert(key.clone(), Box::new(_idle_client), None)
            .await
            .expect("idle conn inserts");
        idle_guard.park();

        // First race: hand `request` a freshly-negotiated stream.
        let (fresh1_client, mut fresh1_server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = fresh1_server.read(&mut buf).await;
            let _ = fresh1_server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi")
                .await;
        });
        let resp1 = pool
            .request(
                &key,
                Box::new(fresh1_client),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect("first race request succeeds");
        assert!(resp1.status().is_success());
        drop(resp1); // returns the fresh connection to the pool

        // The pool must still hold exactly one idle connection (the freshly
        // negotiated one, not a leaked/empty entry).
        {
            let g = pool.inner.lock().unwrap();
            let e = g.get(&key).expect("entry preserved after race");
            assert!(
                e.sender.is_some(),
                "freshly negotiated sender must be parked"
            );
            assert_eq!(e.busy, 0, "busy must be 0 after the response body drops");
        }

        // A second request must reuse the parked (fresh) connection without a
        // new handshake: serve another response on a brand new duplex and assert
        // the old parked sender still works.
        let (fresh2_client, mut fresh2_server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut buf = [0u8; 4096];
            let _ = fresh2_server.read(&mut buf).await;
            let _ = fresh2_server
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nbye")
                .await;
        });
        let resp2 = pool
            .request(
                &key,
                Box::new(fresh2_client),
                None,
                Request::builder().uri("/").body(Body::empty()).unwrap(),
            )
            .await
            .expect("second race request succeeds");
        assert!(resp2.status().is_success());
        drop(resp2);

        assert_eq!(
            pool.inner.lock().unwrap().get(&key).unwrap().busy,
            0,
            "busy must return to 0 after the second race path"
        );
        drop(idle_server);
    }

    /// The background idle-cleanup task must evict expired idle entries
    /// without any further pool traffic (lazy eviction alone leaves sockets
    /// lingering past `pool_idle_timeout`).
    #[test]
    fn idle_cleanup_task_evicts_expired_entries() {
        let pool = Http1Pool::with_idle_timeout(256, Some(Duration::from_millis(50)));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(assert_idle_cleanup(pool));
    }

    async fn assert_idle_cleanup(pool: Http1Pool) {
        let key = "http:cleanup.example.com:80".to_string();
        let (busy, _peer) = request_with_pending_body(&pool, &key).await;
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds over duplex");
        guard.park();
        assert_eq!(pool.len(), 1);
        let deadline = Instant::now() + Duration::from_millis(500);
        while pool.len() > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(pool.len(), 0, "idle cleanup task must evict expired entry");
        assert_eq!(recover_lock(&pool.inner).get(&key).unwrap().busy, 1);
        drop(busy);
    }

    #[tokio::test]
    async fn cancelled_fresh_request_keeps_the_idle_connection() {
        use http_body_util::BodyExt as _;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let pool = Http1Pool::new();
        let key = "http:cancel.example.com:80";
        let request = || Request::builder().uri("/").body(Body::empty()).unwrap();
        let (idle_client, mut idle_server) = tokio::io::duplex(4096);
        let idle_peer = tokio::spawn(async move {
            for body in ["first", "spare"] {
                let mut buf = [0; 4096];
                assert!(idle_server.read(&mut buf).await.unwrap() > 0);
                idle_server
                    .write_all(
                        format!("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n{body}").as_bytes(),
                    )
                    .await
                    .unwrap();
            }
        });
        pool.request(key, Box::new(idle_client), None, request())
            .await
            .unwrap()
            .into_body()
            .collect()
            .await
            .unwrap();

        let (fresh_client, mut fresh_server) = tokio::io::duplex(4096);
        let mut pending = Box::pin(pool.request(key, Box::new(fresh_client), None, request()));
        let mut received = [0; 4096];
        tokio::time::timeout(Duration::from_secs(2), async {
            tokio::select! {
                // Confirm dispatch before cancelling the request.
                read = fresh_server.read(&mut received) => assert!(read.unwrap() > 0),
                _ = &mut pending => panic!("fresh request finished without a response"),
            }
        })
        .await
        .unwrap();
        drop(pending);

        let mut spare = pool.get(key).expect("unused sender should still be pooled");
        let response = spare.send_request(request()).await.unwrap();
        assert_eq!(
            response.into_body().collect().await.unwrap().to_bytes(),
            "spare"
        );
        idle_peer.await.unwrap();
    }

    /// Cancellation of a `send_request` future mid-flight discards the sender
    /// (hardening) and undoes the `busy` bump; the pool never re-parks a
    /// sender whose dispatch may have started, mirroring the error path.
    #[tokio::test]
    async fn cancelled_send_request_discards_sender() {
        let pool = Http1Pool::new();
        let key = "http:cancel.example.com:80".to_string();

        // Pre-create the pool entry, mirroring how `Http1Pool::request` sets up
        // the slot before calling `insert`.
        {
            let mut g = recover_lock(&pool.inner);
            g.entry(key.clone()).or_insert_with(|| Entry {
                sender: None,
                tls_info: None,
                busy: 0,
                idle_since: Instant::now(),
            });
        }

        // Build a live http/1.1 connection over a duplex stream. The server
        // side stays open but never responds, so `send_request` pends.
        let (client_io, _server_io) = tokio::io::duplex(64 * 1024);
        let mut guard = pool
            .insert(key.clone(), Box::new(client_io), None)
            .await
            .expect("insert succeeds over duplex");
        assert_eq!(pool.inner.lock().unwrap().get(&key).unwrap().busy, 1);

        // Start a request whose response never arrives, then cancel the whole
        // future while the send is pending (this is what the client timeout
        // layers do). The guard must discard the sender and balance `busy`.
        let handle = tokio::spawn(async move {
            guard
                .send_request(Request::builder().uri("/").body(Body::empty()).unwrap())
                .await
        });
        tokio::task::yield_now().await;
        handle.abort();
        let _ = handle.await;

        {
            let g = pool.inner.lock().unwrap();
            assert!(
                g.get(&key).is_none(),
                "cancelled sender must be discarded, leaving no parked entry"
            );
        }
    }

    #[tokio::test]
    async fn pending_checkout_allows_fresh_request_and_preserves_parked_sender() {
        let pool = Http1Pool::new();
        let key = "http:pending-checkout.example.com:80";
        let (response, _peer) = request_with_pending_body(&pool, key).await;
        drop(response);
        let idle_since = recover_lock(&pool.inner).get(key).unwrap().idle_since;

        // Hyper cannot accept another request until it drains the first body.
        assert!(pool.get(key).is_none());
        let (_fresh, _fresh_peer) = tokio::time::timeout(
            Duration::from_secs(1),
            request_with_pending_body(&pool, key),
        )
        .await
        .expect("fresh request proceeds before the parked connection is ready");
        let entries = recover_lock(&pool.inner);
        let entry = entries.get(key).unwrap();
        assert!(entry.sender.is_some());
        assert_eq!(entry.idle_since, idle_since);
        assert_eq!(entry.busy, 1);
    }
}
