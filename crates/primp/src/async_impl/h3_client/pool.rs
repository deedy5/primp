use bytes::Bytes;
use std::future::{self, Future};

use foldhash::{HashMap, HashMapExt};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

use crate::async_impl::body::ResponseBody;
use crate::error::{BoxError, Error, Kind, SharedError};
use crate::util::recover_lock;
use crate::Body;
use bytes::Buf;
use h3::client::SendRequest;
use h3_quinn::{Connection, OpenStreams};
use http::uri::{Authority, Scheme};
use http::{Request, Response, Uri};
use log::{error, trace};

pub(super) type Key = (Scheme, Authority);
type ConnectResult = Result<PoolClient, SharedError>;

pub struct Pool {
    inner: Arc<Mutex<PoolInner>>,
    /// Owner Pool (from `Pool::new`) aborts driver tasks on drop; transient
    /// clones must not, or a per-request `H3Client::clone()` would kill
    /// connections still in active use.
    is_owner: bool,
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Drop pooled senders; an active body keeps its driver alive.
        if self.is_owner {
            let mut inner = recover_lock(&self.inner);
            if let Some(task) = inner.cleanup_task.take() {
                task.abort();
            }
            for conn in inner.idle_conns.values_mut() {
                conn.retire_driver();
            }
            inner.idle_conns.clear();
        }
    }
}

struct ConnectingLockInner {
    key: Key,
    pool: Arc<Mutex<PoolInner>>,
}

/// Ensures only one HTTP/3 connection is established per host at a time;
/// released automatically on drop.
pub struct ConnectingLock(Option<ConnectingLockInner>);

/// A waiter that receives updates when a connection is established or its
/// attempt fails. A dropped lock without a result means the dial was cancelled.
pub struct ConnectingWaiter {
    receiver: watch::Receiver<Option<ConnectResult>>,
}

pub enum Connecting {
    /// A connection attempt is already in progress; subscribe for updates.
    InProgress(ConnectingWaiter),
    Ready(PoolClient),
    /// The connection lock is acquired; you may initiate a new connection.
    Acquired(ConnectingLock),
}

impl ConnectingLock {
    fn new(key: Key, pool: Arc<Mutex<PoolInner>>) -> Self {
        Self(Some(ConnectingLockInner { key, pool }))
    }

    /// Forget the lock and return corresponding Key
    fn forget(mut self) -> Key {
        // Unwrap is safe because the Option can be None only after dropping the
        // lock
        self.0.take().unwrap().key
    }

    pub(super) fn fail(mut self, error: BoxError) -> BoxError {
        if let Some(ConnectingLockInner { key, pool }) = self.0.take() {
            if let Some(notifier) = recover_lock(&pool).connecting.remove(&key) {
                if notifier.receiver_count() > 0 {
                    let error = SharedError(Arc::new(error));
                    let _ = notifier.send(Some(Err(error.clone())));
                    return Box::new(error);
                }
            }
        }
        error
    }
}

impl Drop for ConnectingLock {
    fn drop(&mut self) {
        if let Some(ConnectingLockInner { key, pool }) = self.0.take() {
            let mut pool = recover_lock(&pool);
            pool.connecting.remove(&key);
            trace!("HTTP/3 connecting lock for {:?} is dropped", key);
        }
    }
}

impl ConnectingWaiter {
    pub async fn receive(mut self) -> Option<Result<PoolClient, BoxError>> {
        self.receiver.wait_for(Option::is_some).await.ok()?;
        let guard = self.receiver.borrow_and_update();
        // clone counts as borrower; the watch-held original balances on drop
        Some(guard.as_ref()?.clone().map_err(|e| Box::new(e) as BoxError))
    }
}

impl Clone for Pool {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            is_owner: false,
        }
    }
}

impl Pool {
    pub fn new(timeout: Option<Duration>, max_connections: usize) -> Self {
        Self {
            inner: Arc::new(Mutex::new(PoolInner {
                connecting: HashMap::new(),
                idle_conns: HashMap::new(),
                timeout,
                max_connections,
                cleanup_task: None,
            })),
            is_owner: true,
        }
    }

    /// Acquire a connecting lock, ensuring only one HTTP/3 connection per host.
    pub fn connecting(&self, key: &Key) -> Connecting {
        let mut inner = recover_lock(&self.inner);

        if let Some(client) = inner.try_pool(key) {
            Connecting::Ready(client)
        } else if let Some(sender) = inner.connecting.get(key) {
            Connecting::InProgress(ConnectingWaiter {
                receiver: sender.subscribe(),
            })
        } else {
            let (tx, _) = watch::channel(None);
            inner.connecting.insert(key.clone(), tx);
            Connecting::Acquired(ConnectingLock::new(key.clone(), Arc::clone(&self.inner)))
        }
    }

    pub fn new_connection(
        &mut self,
        lock: ConnectingLock,
        mut driver: h3::client::Connection<Connection, Bytes>,
        tx: SendRequest<OpenStreams, Bytes>,
    ) -> PoolClient {
        let connection_task = tokio::spawn(async move {
            let e = future::poll_fn(|cx| driver.poll_close(cx)).await;
            trace!("poll_close returned error {e:?}");
        });

        let active_streams = Arc::new(AtomicUsize::new(0));
        let idle_timeout = Arc::new(Mutex::new(Instant::now()));

        let mut inner = recover_lock(&self.inner);
        inner.sweep_expired();

        // We clean up "connecting" here so we don't have to acquire the lock again.
        let key = lock.forget();
        let notifier = inner.connecting.remove(&key);
        let template = PoolClient::new(tx);

        // Send a borrower to awaiters; if there are none, the unsent
        // borrower is dropped and its increment undone.
        if let Some(notifier) = &notifier {
            let _ = notifier.send(Some(Ok(
                template.checked_out(&active_streams, &idle_timeout)
            )));
        }

        // The caller is a borrower too: build its handle from the template
        // while still holding the lock, before insertion, so no entry lookup
        // is needed afterwards (a concurrent `try_pool` could remove the
        // just-inserted entry in between and make a re-lock lookup fail).
        let caller = template.checked_out(&active_streams, &idle_timeout);

        let conn = PoolConnection::new(
            template,
            connection_task,
            Arc::clone(&active_streams),
            Arc::clone(&idle_timeout),
        );
        inner.insert(key, conn);
        self.spawn_idle_cleanup(&mut inner);

        caller
    }

    fn spawn_idle_cleanup(&self, inner: &mut PoolInner) {
        let Some(timeout) = inner.timeout else {
            return;
        };
        if inner.idle_conns.is_empty()
            || inner
                .cleanup_task
                .as_ref()
                .is_some_and(|task| !task.is_finished())
        {
            return;
        }

        let interval = (timeout / 2).max(Duration::from_millis(1));
        let pool = Arc::downgrade(&self.inner);
        inner.cleanup_task = Some(tokio::spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let Some(pool) = pool.upgrade() else {
                    break;
                };
                let mut inner = recover_lock(&pool);
                // An owner can abort this task while it waits for the lock.
                if inner
                    .cleanup_task
                    .as_ref()
                    .is_none_or(|task| task.id() != tokio::task::id())
                {
                    break;
                }
                inner.sweep_expired();
                if inner.idle_conns.is_empty() {
                    inner.cleanup_task.take();
                    break;
                }
            }
        }));
    }
}

struct PoolInner {
    connecting: HashMap<Key, watch::Sender<Option<ConnectResult>>>,
    idle_conns: HashMap<Key, PoolConnection>,
    timeout: Option<Duration>,
    max_connections: usize,
    cleanup_task: Option<tokio::task::JoinHandle<()>>,
}

impl PoolInner {
    fn try_pool(&mut self, key: &Key) -> Option<PoolClient> {
        self.sweep_expired();
        self.idle_conns.get_mut(key).map(PoolConnection::pool)
    }

    fn insert(&mut self, key: Key, conn: PoolConnection) {
        if let Some(mut old) = self.idle_conns.remove(&key) {
            trace!("h3 pool: replacing existing connection for {key:?}");
            old.retire_driver();
        }
        // Cap the pool like the h2 pool: evict the longest-idle entry when
        // full. The per-connection `idle_timeout` timestamp (refreshed on
        // checkout and when the last borrower returns) is the LRU key, so no
        // separate ordering field is needed.
        if self.idle_conns.len() >= self.max_connections {
            let victim = self
                .idle_conns
                .iter()
                .filter(|(_, c)| c.active_streams.load(Ordering::Acquire) == 0)
                .min_by_key(|(_, c)| *recover_lock(&c.idle_timeout))
                .map(|(k, _)| k.clone());
            let Some(victim) = victim else {
                // The callers hold SendRequest clones, so the unpooled driver
                // runs until the last borrower closes the connection.
                return;
            };
            if let Some(mut evicted) = self.idle_conns.remove(&victim) {
                trace!("h3 pool: evicting idle connection for {victim:?} at capacity");
                evicted.retire_driver();
            }
        }
        self.idle_conns.insert(key, conn);
    }

    /// Drop entries that are invalid or past the idle timeout,
    /// mirroring the h2 pool's `clear_expired` gating (`active_streams == 0`).
    /// Invalid entries are dropped regardless of borrowers: their driver has
    /// already signalled close. Active bodies keep a retired driver alive
    /// until their last sender is dropped.
    fn sweep_expired(&mut self) {
        let timeout = self.timeout;
        let now = Instant::now();
        self.idle_conns.retain(|key, conn| {
            let expired = conn.is_invalid()
                || timeout.is_some_and(|duration| {
                    conn.active_streams.load(Ordering::Acquire) == 0
                        && now.saturating_duration_since(*recover_lock(&conn.idle_timeout))
                            > duration
                });
            if expired {
                trace!("h3 pool: sweeping expired connection for {key:?}");
                conn.retire_driver();
            }
            !expired
        });
    }
}

pub struct PoolClient {
    inner: SendRequest<OpenStreams, Bytes>,
    /// None for the pool-stored template client; Some for borrowers.
    /// Borrower Drop decrements `active_streams`.
    active_streams: Option<Arc<AtomicUsize>>,
    idle_timeout: Option<Arc<Mutex<Instant>>>,
}

impl Drop for PoolClient {
    fn drop(&mut self) {
        // Only borrowers carry counters; the template never increments.
        let (Some(count), Some(idle)) = (&self.active_streams, &self.idle_timeout) else {
            return;
        };
        // A sweep observing zero must wait for the matching idle timestamp.
        let mut idle = recover_lock(idle);
        if count.fetch_sub(1, Ordering::AcqRel) == 1 {
            *idle = Instant::now();
        }
    }
}

impl Clone for PoolClient {
    fn clone(&self) -> Self {
        // Cloning a borrower counts as another borrower (e.g. an awaiter of
        // the connecting-watch channel); each clone's Drop decrements once.
        let client = Self {
            inner: self.inner.clone(),
            active_streams: self.active_streams.clone(),
            idle_timeout: self.idle_timeout.clone(),
        };
        if let Some(ref count) = client.active_streams {
            count.fetch_add(1, Ordering::AcqRel);
        }
        client
    }
}

impl PoolClient {
    pub fn new(tx: SendRequest<OpenStreams, Bytes>) -> Self {
        Self {
            inner: tx,
            active_streams: None,
            idle_timeout: None,
        }
    }

    /// Clone the template as a counted borrower: attach the connection's
    /// shared counters and increment `active_streams`.
    fn checked_out(
        &self,
        active_streams: &Arc<AtomicUsize>,
        idle_timeout: &Arc<Mutex<Instant>>,
    ) -> Self {
        let client = Self {
            inner: self.inner.clone(),
            active_streams: Some(Arc::clone(active_streams)),
            idle_timeout: Some(Arc::clone(idle_timeout)),
        };
        active_streams.fetch_add(1, Ordering::AcqRel);
        client
    }

    pub async fn send_request(
        &mut self,
        req: Request<Body>,
    ) -> Result<Response<ResponseBody>, BoxError> {
        use hyper::body::Body as _;

        let deadline = req.extensions().get::<super::UploadDeadline>().copied();
        let (head, mut req_body) = req.into_parts();
        let mut req = Request::from_parts(head, ());

        if let Some(n) = req_body.size_hint().exact() {
            if n > 0 {
                req.headers_mut()
                    .insert(http::header::CONTENT_LENGTH, n.into());
            }
        }

        let (send, mut recv) = self.inner.send_request(req).await?.split();
        let mut upload = UploadStream {
            stream: send,
            finished: false,
            _borrower: self.clone(),
        };

        let (tx, mut rx) = oneshot::channel::<Result<(), BoxError>>();
        let pump = tokio::spawn(async move {
            use http_body_util::BodyExt as _;

            let send_body = async {
                while let Some(frame) = req_body.frame().await {
                    match frame?.into_data() {
                        Ok(data) => upload.stream.send_data(data).await?,
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                upload.stream.send_trailers(trailers).await?;
                                break;
                            }
                        }
                    }
                }
                upload.stream.finish().await?;
                Ok(())
            };
            let result: Result<(), BoxError> = match deadline {
                Some(deadline) => match tokio::time::timeout_at(deadline.0, send_body).await {
                    Ok(result) => result,
                    Err(_) => {
                        drop(upload);
                        let _ = tx.send(Err(crate::error::TimedOut.into()));
                        return;
                    }
                },
                None => send_body.await,
            };

            let result = match result {
                Err(e)
                    if e.downcast_ref::<h3::error::StreamError>()
                        .is_some_and(is_stop_sending) =>
                {
                    Ok(())
                }
                result => result,
            };
            upload.finished = result.is_ok();
            drop(upload);
            if let Err(Err(e)) = tx.send(result) {
                error!("Failed to communicate HTTP/3 upload error: {e:?}");
            }
        });
        let mut pump_guard = PumpGuard {
            handle: Some(pump.abort_handle()),
        };

        let (resp, pending_upload) = {
            let mut response = std::pin::pin!(recv.recv_response());
            tokio::select! {
                result = &mut rx => {
                    if let Ok(Err(error)) = result {
                        pump_guard.handle.take();
                        return Err(error);
                    }
                    (response.await?, None)
                },
                resp = &mut response => (resp?, Some(rx)),
            }
        };
        let resp_body = crate::async_impl::body::boxed(Incoming::new(
            recv,
            resp.headers(),
            pending_upload,
            pump_guard,
            self.clone(),
        ));
        Ok(resp.map(|_| resp_body))
    }
}

struct UploadStream {
    stream: h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>,
    finished: bool,
    _borrower: PoolClient,
}

impl Drop for UploadStream {
    fn drop(&mut self) {
        if !self.finished {
            self.stream
                .stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        }
    }
}

struct PumpGuard {
    handle: Option<tokio::task::AbortHandle>,
}

impl Drop for PumpGuard {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

pub struct PoolConnection {
    /// Pool-stored template client (uncounted); borrowers are clones via
    /// [`PoolConnection::pool`].
    client: PoolClient,
    idle_timeout: Arc<Mutex<Instant>>,
    /// Driver task handle. Idle retirement aborts it; active retirement
    /// detaches it until the last sender closes the connection.
    connection_task: Option<tokio::task::JoinHandle<()>>,
    /// Borrow count (checked-out `PoolClient`s + response bodies); at 0 the
    /// connection is truly idle and its driver can be aborted.
    active_streams: Arc<AtomicUsize>,
}

impl PoolConnection {
    pub fn new(
        client: PoolClient,
        connection_task: tokio::task::JoinHandle<()>,
        active_streams: Arc<AtomicUsize>,
        idle_timeout: Arc<Mutex<Instant>>,
    ) -> Self {
        Self {
            client,
            idle_timeout,
            connection_task: Some(connection_task),
            active_streams,
        }
    }

    pub fn pool(&mut self) -> PoolClient {
        *recover_lock(&self.idle_timeout) = Instant::now();
        self.client
            .checked_out(&self.active_streams, &self.idle_timeout)
    }

    pub fn is_invalid(&self) -> bool {
        self.connection_task
            .as_ref()
            .is_none_or(tokio::task::JoinHandle::is_finished)
    }

    /// Abort an idle driver. An active driver exits when the last h3
    /// `SendRequest` drops and closes the connection.
    fn retire_driver(&mut self) {
        let Some(handle) = self.connection_task.take() else {
            return;
        };
        if self.active_streams.load(Ordering::Acquire) == 0 {
            handle.abort();
        }
    }
}

struct Incoming<S, B> {
    inner: h3::client::RequestStream<S, B>,
    phase: ReceivePhase,
    content_length: Option<u64>,
    send_rx: Option<oneshot::Receiver<Result<(), BoxError>>>,
    pump_guard: Option<PumpGuard>,
    // h3 closes the connection when its last SendRequest is dropped.
    borrower: Option<PoolClient>,
}

enum ReceivePhase {
    Data,
    Trailers,
    Eof,
    Done,
}

impl<S, B> Incoming<S, B> {
    fn new(
        stream: h3::client::RequestStream<S, B>,
        headers: &http::header::HeaderMap,
        send_rx: Option<oneshot::Receiver<Result<(), BoxError>>>,
        pump_guard: PumpGuard,
        borrower: PoolClient,
    ) -> Self {
        Self {
            inner: stream,
            phase: ReceivePhase::Data,
            content_length: headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|h| h.to_str().ok())
                .and_then(|v| v.parse().ok()),
            send_rx,
            pump_guard: Some(pump_guard),
            borrower: Some(borrower),
        }
    }

    fn complete(&mut self) {
        self.phase = ReceivePhase::Done;
        self.send_rx.take();
        self.pump_guard.take();
        self.borrower.take();
    }
}

impl<S, B> http_body::Body for Incoming<S, B>
where
    S: h3::quic::RecvStream,
{
    type Data = Bytes;
    type Error = crate::error::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        if matches!(self.phase, ReceivePhase::Done) {
            return Poll::Ready(None);
        }
        if let Some(receiver) = &mut self.send_rx {
            if let Poll::Ready(result) = Pin::new(receiver).poll(cx) {
                self.send_rx.take();
                if let Ok(Err(error)) = result {
                    self.complete();
                    return Poll::Ready(Some(Err(crate::error::body(error))));
                }
            }
        }

        if matches!(self.phase, ReceivePhase::Data) {
            let result = match ready!(self.inner.poll_recv_data(cx)) {
                Ok(Some(mut data)) => {
                    return Poll::Ready(Some(Ok(hyper::body::Frame::data(
                        data.copy_to_bytes(data.remaining()),
                    ))));
                }
                Ok(None) => Ok(()),
                Err(error) => Err(error),
            };
            if let Err(error) = result {
                self.complete();
                return Poll::Ready(Some(Err(crate::error::body(error))));
            }
            self.phase = ReceivePhase::Trailers;
        }

        if matches!(self.phase, ReceivePhase::Trailers) {
            match ready!(self.inner.poll_recv_trailers(cx)) {
                Ok(Some(trailers)) => {
                    self.phase = ReceivePhase::Eof;
                    return Poll::Ready(Some(Ok(hyper::body::Frame::trailers(trailers))));
                }
                Ok(None) => {}
                Err(error) => {
                    self.complete();
                    return Poll::Ready(Some(Err(crate::error::body(error))));
                }
            }
        }

        // A clean response may end while a valid upload is still sending.
        if let Some(guard) = &mut self.pump_guard {
            guard.handle.take();
        }
        self.complete();
        Poll::Ready(None)
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        if let Some(content_length) = self.content_length {
            hyper::body::SizeHint::with_exact(content_length)
        } else {
            hyper::body::SizeHint::default()
        }
    }
}

pub(crate) fn extract_domain(uri: &mut Uri) -> Result<Key, Error> {
    let uri_clone = uri.clone();
    match (uri_clone.scheme(), uri_clone.authority()) {
        (Some(scheme), Some(auth)) => {
            let scheme_str = scheme.as_str();
            if scheme_str != "https" && scheme_str != "h3" {
                return Err(Error::new(
                    Kind::Request,
                    Some(Box::new(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        format!(
                            "HTTP/3 only supports 'https' or 'h3' schemes, got: {}",
                            scheme_str
                        ),
                    ))),
                ));
            }
            Ok((scheme.clone(), auth.clone()))
        }
        _ => Err(Error::new(Kind::Request, None::<Error>)),
    }
}

pub(crate) fn domain_as_uri((scheme, auth): Key) -> Result<Uri, BoxError> {
    http::uri::Builder::new()
        .scheme(scheme)
        .authority(auth)
        .path_and_query("/")
        .build()
        .map_err(BoxError::from)
}

/// True if the remote requested the peer stop sending without error.
fn is_stop_sending(e: &h3::error::StreamError) -> bool {
    matches!(
        e,
        h3::error::StreamError::RemoteTerminate {
            code: h3::error::Code::H3_NO_ERROR,
            ..
        }
    )
}
