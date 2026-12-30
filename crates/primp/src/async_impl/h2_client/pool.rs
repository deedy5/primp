use std::future::Future;

use foldhash::{HashMap, HashMapExt};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::sync::{oneshot, watch};

use bytes::Bytes;
use h2::client::SendRequest;
use http::{Request, Response, Uri};

/// Default cap (1024) on concurrent in-flight requests per pooled h2 connection.
/// The real h2 stream limit is still enforced per-request via `poll_ready`;
/// this bounds how many borrowers share one connection before waiting.
pub(crate) const DEFAULT_H2_MAX_CONCURRENT_STREAMS: usize = 1024;
use http_body::{Frame, SizeHint};
use http_body_util::BodyExt;
use log::warn;

use crate::error;
use crate::util::recover_lock;

use super::connect::{H2ConnectOutcome, H2Connector};

/// Helper trait combining tokio's `AsyncRead` and `AsyncWrite` into one
/// non-auto trait, so `Box<dyn AsyncStream + Unpin + Send + 'static>` can
/// represent a negotiated HTTP/1.1 fallback stream.
pub(crate) trait AsyncStream: tokio::io::AsyncRead + tokio::io::AsyncWrite {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite> AsyncStream for T {}

/// Compute the pool key (`scheme:host:port`) for a URI (default port 80 for
/// http, else 443). Shared by the h2 pool and the connector so an HTTP/1.1
/// fallback connection is keyed identically to its originating h2 connection.
/// The host is lowercased (DNS names are case-insensitive) so case-variant
/// URIs share one pooled connection per origin — mirroring the DNS cache key
/// normalization (§4.5).
pub(crate) fn pool_key(uri: &Uri) -> String {
    let default_port = match uri.scheme_str() {
        Some("http") => 80,
        _ => 443,
    };
    format!(
        "{}:{}:{}",
        uri.scheme_str().unwrap_or(""),
        uri.host().unwrap_or("").to_ascii_lowercase(),
        uri.port_u16().unwrap_or(default_port)
    )
}

/// Outcome of [`Pool::get_or_connect`].
///
/// With `http_version_pref == All`, the server may pick `h2`
/// ([`ConnectOutcome::H2`]) or `http/1.1`; the latter yields the *already
/// established* TLS stream ([`ConnectOutcome::Http1`]) so the caller runs
/// HTTP/1.1 over it without a second handshake.
pub(crate) enum ConnectOutcome {
    /// A negotiated HTTP/2 connection (with optional spawned driver).
    H2(GetOrConnectResult),
    /// An HTTP/1.1 connection negotiated via ALPN on the same TLS handshake;
    /// `stream` is the established TLS stream and `key` the pool key for reuse.
    Http1 {
        key: String,
        stream: Box<dyn AsyncStream + Unpin + Send + 'static>,
        tls_info: Option<crate::tls::TlsInfo>,
    },
}

/// Process-start epoch used to store `Instant`s as compact `u64` nanosecond
/// counts in `AtomicU64` (see [`now_nanos`] / [`instant_from_nanos`]).
fn epoch() -> Instant {
    use std::sync::OnceLock;
    static EPOCH: OnceLock<Instant> = OnceLock::new();
    *EPOCH.get_or_init(Instant::now)
}

/// Current monotonic time as nanoseconds since [`epoch`], for storing in an
/// `AtomicU64` and reconstructing via [`instant_from_nanos`].
fn now_nanos() -> u64 {
    Instant::now().saturating_duration_since(epoch()).as_nanos() as u64
}

/// Reconstruct an `Instant` from a value produced by [`now_nanos`].
fn instant_from_nanos(nanos: u64) -> Instant {
    epoch() + Duration::from_nanos(nanos)
}

fn jitter(max_ms: u64) -> Duration {
    if max_ms == 0 {
        return Duration::ZERO;
    }
    Duration::from_millis(rand::random::<u64>() % max_ms)
}

pub(crate) type H2Connection =
    Pin<Box<dyn std::future::Future<Output = Result<(), h2::Error>> + Send + 'static>>;

/// Configuration for HTTP/2 keep-alive, carried alongside the connection.
pub(crate) struct KeepAliveConfig {
    pub(crate) interval: Option<Duration>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) while_idle: bool,
}

/// Result of establishing a new H2 connection: the driver future, send
/// handle, optional PingPong, and keep-alive config.
pub(crate) struct H2ConnectResult {
    pub(crate) send_request: SendRequest<Bytes>,
    pub(crate) connection: H2Connection,
    pub(crate) ping_pong: Option<h2::PingPong>,
    pub(crate) keep_alive: KeepAliveConfig,
    pub(crate) tls_info: Option<crate::tls::TlsInfo>,
}

pub(crate) struct PooledSendRequest {
    pub(crate) send_request: SendRequest<Bytes>,
    pub(crate) pool_key: String,
    reservation: StreamReservation,
}

struct StreamReservation {
    /// Active borrower refcount; at 0 the connection is truly idle.
    active_streams: Arc<AtomicUsize>,
    /// Notifies waiters when the connection becomes idle (active_streams → 0).
    stream_completed: Arc<tokio::sync::Notify>,
    /// Shared `last_used` timestamp (nanos since epoch in `AtomicU64`),
    /// refreshed when `active_streams` returns to 0 so idle eviction measures
    /// "time since idle" rather than "since checkout".
    last_used: Arc<AtomicU64>,
    /// The pool's concurrency gate (`PoolInner::max_concurrent_streams`); a
    /// slot frees when `active_streams` drops below this, waking Busy-waiters.
    capacity: usize,
    /// Present only at zero TTL. Borrowers must not keep the pool alive.
    retire_on_idle: Option<Arc<IdleRetirement>>,
}

struct IdleRetirement {
    pool: Weak<Mutex<PoolInner>>,
    key: String,
}

impl StreamReservation {
    /// Release one reservation, returning whether this was the last borrower.
    fn release(&self) -> bool {
        let mut prev = self.active_streams.load(Ordering::Acquire);
        loop {
            if prev == 0 {
                return false;
            }
            if prev == 1 {
                // Publish the idle timestamp before the sweeper can see zero.
                self.last_used.fetch_max(now_nanos(), Ordering::Release);
            }
            match self.active_streams.compare_exchange(
                prev,
                prev - 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(old) => {
                    // Notify parked Busy-waiters whenever a stream slot frees
                    // (count crossed below the concurrency gate), not only when
                    // the connection fully idles (old == 1). Under sustained
                    // saturation the count hovers at the gate and never reaches
                    // 0, so without this the waiters would park until timeout —
                    // the full-idle notify alone would starve them.
                    if old == self.capacity || old == 1 {
                        self.stream_completed.notify_waiters();
                    }
                    return old == 1;
                }
                Err(actual) => {
                    // Another thread changed the count — retry with the
                    // current value.
                    prev = actual;
                }
            }
        }
    }
}

impl Drop for StreamReservation {
    fn drop(&mut self) {
        if let Some(retirement) = &self.retire_on_idle {
            if let Some(pool) = retirement.pool.upgrade() {
                // Checkout uses this same lock. Publish zero and retire the
                // exact entry before a checkout can reserve it again.
                let mut pool = recover_lock(&pool);
                if self.release() {
                    pool.retire_connection(&retirement.key, &self.active_streams);
                }
                return;
            }
        }
        self.release();
    }
}

/// Result of [`Pool::get_or_connect`]. The driver is registered with the pool
/// entry synchronously, so the returned handle is backed by a live driver.
pub(crate) struct GetOrConnectResult {
    pub(crate) pooled: PooledSendRequest,
    pub(crate) tls_info: Option<crate::tls::TlsInfo>,
}

/// Everything needed to spawn the H2 connection driver background task.
pub(crate) struct H2Driver {
    pub(crate) connection: H2Connection,
    pub(crate) ping_pong: Option<h2::PingPong>,
    pub(crate) keep_alive: KeepAliveConfig,
}

struct PooledEntry {
    send_request: SendRequest<Bytes>,
    /// TLS handshake info captured at connect time, surfaced on every reuse so
    /// pooled responses still carry `TlsInfo`.
    tls_info: Option<crate::tls::TlsInfo>,
    /// Shared `last_used` timestamp (nanos since epoch in `AtomicU64`),
    /// refreshed when `active_streams` returns to 0; read by idle eviction.
    last_used: Arc<AtomicU64>,
    /// Dropping the entry tells the driver to stop keep-alive and drain.
    retirement: Option<oneshot::Sender<()>>,
    /// Active pool borrowers, including unfinished response bodies.
    active_streams: Arc<AtomicUsize>,
    /// Notifies waiters when the connection becomes idle.
    stream_completed: Arc<tokio::sync::Notify>,
}

impl PooledEntry {
    /// Read the shared `last_used` timestamp (nanos since epoch) back into an
    /// `Instant` for expiry comparisons — a lock-free atomic read.
    fn last_used_instant(&self) -> Instant {
        instant_from_nanos(self.last_used.load(Ordering::Acquire))
    }
}

/// Monotonically increasing counter for unique sentinel IDs.
static SENTINEL_ID: AtomicU64 = AtomicU64::new(1);

/// Tracks an in-progress connection attempt. Waiters receive a
/// `watch::Receiver` and `.changed().await` until the sender drops (on
/// completion or failure), then re-check the pool.
struct InProgress {
    tx: watch::Sender<()>,
    /// Unique ID so InProgressGuard only removes the sentinel it inserted.
    id: u64,
}

/// Removes the InProgress sentinel on drop (e.g. future cancellation). Set
/// `completed = true` on the normal exit path to skip removal; only the
/// sentinel matching this guard's `id` is removed, never another task's.
struct InProgressGuard {
    inner: Arc<Mutex<PoolInner>>,
    key: String,
    completed: bool,
    sentinel_id: u64,
}

impl Drop for InProgressGuard {
    fn drop(&mut self) {
        if !self.completed {
            let mut guard = recover_lock(&self.inner);
            // Only remove the sentinel we inserted, not another task's.
            if let Some(entry) = guard.in_progress.get(&self.key) {
                if entry.id == self.sentinel_id {
                    guard.in_progress.remove(&self.key);
                }
            }
        }
    }
}

/// Result of trying to reuse an existing connection.
enum ReuseResult {
    /// A connection was reserved for reuse; caller must `poll_ready` first.
    Reused(PooledSendRequest, Option<crate::tls::TlsInfo>),
    /// A connection exists but is in use (active_streams > 0); wait and retry.
    Busy,
    /// No usable connection; caller should create one.
    None,
}

struct PoolInner {
    connections: HashMap<String, PooledEntry>,
    in_progress: HashMap<String, InProgress>,
    idle_timeout: Option<Duration>,
    retire_on_idle: Option<Weak<Mutex<PoolInner>>>,
    max_connections: usize,
    /// Concurrency gate: when `active_streams` reaches this on a pooled
    /// connection, [`try_reuse`] reports `Busy`. The real h2 stream limit is
    /// still enforced per-request via `poll_ready`.
    max_concurrent_streams: usize,
}

impl PoolInner {
    fn new(
        idle_timeout: Option<Duration>,
        max_connections: usize,
        max_concurrent_streams: usize,
    ) -> Self {
        PoolInner {
            connections: HashMap::new(),
            in_progress: HashMap::new(),
            idle_timeout,
            retire_on_idle: None,
            max_connections,
            max_concurrent_streams: max_concurrent_streams.max(1),
        }
    }

    fn idle_retirement(&self, key: &str) -> Option<Arc<IdleRetirement>> {
        self.retire_on_idle.as_ref().map(|pool| {
            Arc::new(IdleRetirement {
                pool: pool.clone(),
                key: key.to_owned(),
            })
        })
    }

    fn retire_connection(&mut self, key: &str, identity: &Arc<AtomicUsize>) -> bool {
        if !self
            .connections
            .get(key)
            .is_some_and(|entry| Arc::ptr_eq(&entry.active_streams, identity))
        {
            return false;
        }
        if let Some(entry) = self.connections.remove(key) {
            entry.stream_completed.notify_waiters();
            return true;
        }
        false
    }

    /// Check for a reusable connection. Returns `None` (removing stale
    /// entries), `Reused` if spare capacity exists (`active_streams <
    /// max_concurrent_streams`), or `Busy` if at capacity. Caller must
    /// `poll_ready` with a real waker outside the lock before sending.
    fn try_reuse(&mut self, key: &str) -> ReuseResult {
        let expired = {
            let Some(entry) = self.connections.get(key) else {
                return ReuseResult::None;
            };
            // Expired only if idle — see `clear_expired` gating.
            if entry.active_streams.load(Ordering::Acquire) != 0 {
                false
            } else {
                self.idle_timeout
                    .map(|timeout| {
                        instant_from_nanos(entry.last_used.load(Ordering::Acquire)).elapsed()
                            > timeout
                    })
                    .unwrap_or(false)
            }
        };

        if expired {
            if let Some(entry) = self.connections.remove(key) {
                entry.stream_completed.notify_waiters();
            }
            return ReuseResult::None;
        }

        let entry = match self.connections.get_mut(key) {
            Some(e) => e,
            None => return ReuseResult::None,
        };

        // Each in-flight request holds one slot, transferred to its response
        // body until completion.
        // The per-request `poll_ready` (in `PoolClient::send_request`) is the
        // authoritative check for the server's real `max_concurrent_streams`,
        // so this gate only bounds how many callers share ONE connection per
        // host before they park (`get_or_connect`'s Busy branch waits on
        // `stream_completed` and retries). The pool holds at most one
        // connection per key — `insert` replaces the entry for a key rather
        // than opening a second one — matching how browsers multiplex HTTP/2
        // on a single connection per origin. Reserving the slot with a
        // compare_exchange loop keeps the count accurate under concurrent
        // callers without exceeding the cap.
        let mut cur = entry.active_streams.load(Ordering::Acquire);
        loop {
            if cur >= self.max_concurrent_streams {
                return ReuseResult::Busy;
            }
            match entry.active_streams.compare_exchange(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }

        let tx = entry.send_request.clone();
        entry.last_used.store(now_nanos(), Ordering::Release);
        let active_streams = Arc::clone(&entry.active_streams);
        let stream_completed = Arc::clone(&entry.stream_completed);
        let last_used = Arc::clone(&entry.last_used);
        let tls_info = entry.tls_info.clone();
        ReuseResult::Reused(
            PooledSendRequest {
                send_request: tx,
                pool_key: key.to_string(),
                reservation: StreamReservation {
                    active_streams,
                    stream_completed,
                    last_used,
                    capacity: self.max_concurrent_streams,
                    retire_on_idle: self.idle_retirement(key),
                },
            },
            tls_info,
        )
    }

    /// Insert a new connection, evicting the oldest idle (or, if none, oldest
    /// busy) entry when the pool is at `max_connections`.
    fn insert(
        &mut self,
        key: String,
        tx: SendRequest<Bytes>,
        tls_info: Option<crate::tls::TlsInfo>,
    ) {
        // Evict the oldest idle entry if at capacity.
        if self.connections.len() >= self.max_connections {
            if let Some(oldest_key) = self
                .connections
                .iter()
                .filter(|(_, e)| e.active_streams.load(Ordering::Acquire) == 0)
                .min_by_key(|(_, e)| e.last_used_instant())
                .map(|(k, _)| k.clone())
            {
                if let Some(entry) = self.connections.remove(&oldest_key) {
                    // Signal waiters before removing so they can retry.
                    entry.stream_completed.notify_waiters();
                    warn!("h2 pool: evicting idle connection for {:?}", oldest_key);
                }
            } else {
                // All connections are busy. Retire the oldest and let it drain.
                if let Some(oldest_key) = self
                    .connections
                    .iter()
                    .min_by_key(|(_, e)| e.last_used_instant())
                    .map(|(k, _)| k.clone())
                {
                    if let Some(entry) = self.connections.remove(&oldest_key) {
                        // Signal waiters before removing so they can retry.
                        entry.stream_completed.notify_waiters();
                        warn!("h2 pool: evicting busy connection for {:?}", oldest_key);
                    }
                }
            }
        }
        // If the key already exists (race between two connect attempts),
        // retire the old entry before overwriting.
        if let Some(old) = self.connections.remove(&key) {
            // Signal waiters before removing so they can retry.
            old.stream_completed.notify_waiters();
        }
        self.connections.insert(
            key,
            PooledEntry {
                send_request: tx,
                tls_info,
                last_used: Arc::new(AtomicU64::new(now_nanos())),
                retirement: None,
                active_streams: Arc::new(AtomicUsize::new(0)),
                stream_completed: Arc::new(tokio::sync::Notify::new()),
            },
        );
    }

    /// Remove expired idle connections. In-flight dials are owned by their guards.
    fn clear_expired(&mut self) {
        // Remove expired connections if idle_timeout is configured.
        if let Some(idle_timeout) = self.idle_timeout {
            // Collect keys to remove first to avoid borrow conflicts.
            // Only idle connections (active_streams == 0) are considered for
            // eviction — a connection borrowed longer than `idle_timeout`
            // must not be evicted while still serving streams, otherwise
            // `last_used` (stale from checkout, refreshed only on return to
            // idle) would cause a healthy driver to be detached mid-stream
            // and a second connection opened for the same origin (violates
            // §4.2 "one connection per key"). Mirrors `Http1Pool::evict_stale`
            // `busy == 0 && sender.is_some()` gating.
            let expired_keys: Vec<String> = self
                .connections
                .iter()
                .filter(|(_, entry)| {
                    entry.active_streams.load(Ordering::Acquire) == 0
                        && entry.last_used_instant().elapsed() > idle_timeout
                })
                .map(|(k, _)| k.clone())
                .collect();
            for key in expired_keys {
                if let Some(entry) = self.connections.remove(&key) {
                    // Signal waiters before removing so they can retry.
                    entry.stream_completed.notify_waiters();
                    warn!("h2 pool: evicting expired connection for {:?}", key);
                }
            }
        }
    }
}

/// Max connect attempts in `get_or_connect` (10) before giving up — prevents
/// infinite loops when connections are persistently at stream capacity.
const MAX_CONNECT_RETRIES: usize = 10;

/// Max total loop iterations in `get_or_connect` (1000) — bounds connect
/// attempts and busy-wait iterations to prevent livelock at full capacity.
const MAX_LOOP_ITERATIONS: usize = 1000;

/// Jitter (3ms) for concurrent waiters that find a connect in flight, avoiding
/// a thundering herd when the connection completes.
const BUSY_WAIT_JITTER_MS: u64 = 3;

/// H2 connection pool with a `std::sync::Mutex` (no async lock held during I/O).
pub(crate) struct Pool {
    inner: Arc<Mutex<PoolInner>>,
    cleanup_handle: Arc<Mutex<Option<tokio::task::JoinHandle<()>>>>,
    /// True only for the pool created by `Pool::new` (stored in the client);
    /// false for every transient clone. The owner retires entries on
    /// drop; clones must not. The cleanup task may not have started yet.
    is_owner: bool,
}

impl Drop for Pool {
    fn drop(&mut self) {
        // Only the owner retires shared pool entries and stops idle cleanup.
        if self.is_owner {
            if let Some(handle) = recover_lock(&self.cleanup_handle).take() {
                handle.abort();
            }
            let mut inner = crate::util::recover_lock(&self.inner);
            inner.connections.clear();
        }
    }
}

impl Pool {
    pub(crate) fn empty_like(&self) -> Self {
        let inner = recover_lock(&self.inner);
        Self::new(
            inner.idle_timeout,
            inner.max_connections,
            inner.max_concurrent_streams,
        )
    }

    pub(crate) fn retire_proxy_route(&self, key_suffix: &str) {
        recover_lock(&self.inner).connections.retain(|key, entry| {
            if !key.ends_with(key_suffix) {
                return true;
            }
            entry.stream_completed.notify_waiters();
            false
        });
    }

    #[cfg(test)]
    pub(crate) fn clear(&self) {
        let mut guard = recover_lock(&self.inner);
        for entry in guard.connections.values() {
            entry.stream_completed.notify_waiters();
        }
        guard.connections.clear();
    }

    #[allow(dead_code)]
    pub(crate) fn len(&self) -> usize {
        recover_lock(&self.inner).connections.len()
    }

    pub(crate) fn new(
        idle_timeout: Option<Duration>,
        max_connections: usize,
        max_concurrent_streams: usize,
    ) -> Self {
        Pool {
            inner: Arc::new_cyclic(|inner| {
                let mut pool =
                    PoolInner::new(idle_timeout, max_connections.max(1), max_concurrent_streams);
                if idle_timeout == Some(Duration::ZERO) {
                    pool.retire_on_idle = Some(inner.clone());
                }
                Mutex::new(pool)
            }),
            cleanup_handle: Arc::new(Mutex::new(None)),
            is_owner: true,
        }
    }

    /// Reuse an existing connection or connect and insert a new one. The lock
    /// is held only for pool-state mutations, never during network I/O.
    ///
    /// Concurrent connect attempts for the same key dedup via a `watch`
    /// channel: only the first performs I/O, the rest wait for it (thundering-
    /// herd protection).
    pub(crate) async fn get_or_connect(
        &self,
        connector: &H2Connector,
        uri: &Uri,
        key: String,
        proxy: Option<&crate::proxy::Intercepted>,
    ) -> Result<ConnectOutcome, crate::error::BoxError> {
        self.spawn_idle_cleanup();

        let mut retries = 0;
        let mut loop_iterations = 0;
        loop {
            // Try to get a connection from the pool (lock held briefly).
            let try_result = {
                let mut guard = recover_lock(&self.inner);
                guard.try_reuse(&key)
            };
            // guard is dropped here — safe to .await below.

            match try_result {
                ReuseResult::Reused(pooled, tls_info) => {
                    // PoolClient checks readiness on the handle it sends with.
                    return Ok(ConnectOutcome::H2(GetOrConnectResult { pooled, tls_info }));
                }
                ReuseResult::Busy => {
                    // Connection exists but in use — wait on notification.
                    // Waiting on capacity is legitimate: it is bounded by the
                    // caller's own timeouts, NOT by this loop's iteration cap.
                    // Counting these cycles would fail requests spuriously
                    // under heavy concurrency (a waiter parked on the Busy
                    // branch loses the wake-up race once per freed slot, so a
                    // late winner accumulates one cycle per other request).
                    let (notify, entry_ptr) = {
                        let guard = recover_lock(&self.inner);
                        match guard.connections.get(&key) {
                            Some(entry) => (
                                Arc::clone(&entry.stream_completed),
                                Arc::as_ptr(&entry.stream_completed),
                            ),
                            None => continue,
                        }
                    };
                    let notified = notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    let still_busy = {
                        let guard = recover_lock(&self.inner);
                        matches!(
                            guard.connections.get(&key),
                            Some(entry)
                                if Arc::as_ptr(&entry.stream_completed) == entry_ptr
                                // Also re-check capacity: a "connection is
                                // idle" notify can fire between the clone above
                                // and the notified() registration — if that
                                // freed a stream slot, the count is now below
                                // the gate and this waiter must NOT park on a
                                // notification it missed.
                                && entry.active_streams.load(Ordering::Acquire)
                                    >= guard.max_concurrent_streams
                        )
                    };
                    if still_busy {
                        notified.await;
                    }
                    continue;
                }
                ReuseResult::None => {}
            }

            // No existing connection — check if another task is connecting.
            let wait_rx = {
                let guard = recover_lock(&self.inner);
                guard.in_progress.get(&key).map(|ip| ip.tx.subscribe())
            };
            if let Some(mut rx) = wait_rx {
                let _ = rx.changed().await;
                tokio::time::sleep(jitter(BUSY_WAIT_JITTER_MS)).await;
                continue;
            }

            // Slow path: connect without holding the lock. Every cycle through
            // here is real work (or a tight retry race), so it is what the
            // loop-iteration cap protects against.
            loop_iterations += 1;
            if loop_iterations > MAX_LOOP_ITERATIONS {
                return Err("h2 pool: max loop iterations exceeded".into());
            }

            // Insert an InProgress sentinel under a single lock hold.
            let sentinel_id = {
                let (maybe_rx, id) = {
                    let mut guard = recover_lock(&self.inner);
                    if let Some(entry) = guard.in_progress.get(&key) {
                        (Some(entry.tx.subscribe()), 0)
                    } else if guard.connections.contains_key(&key) {
                        // A dial finished after our pool lookup. Reuse its result.
                        continue;
                    } else {
                        let (tx, _rx) = watch::channel(());
                        let id = SENTINEL_ID.fetch_add(1, Ordering::Relaxed);
                        guard.in_progress.insert(key.clone(), InProgress { tx, id });
                        (None, id)
                    }
                };

                if let Some(mut rx) = maybe_rx {
                    let _ = rx.changed().await;
                    tokio::time::sleep(jitter(BUSY_WAIT_JITTER_MS)).await;
                    continue;
                }
                id
            };

            let mut _progress_guard = InProgressGuard {
                inner: self.inner.clone(),
                key: key.clone(),
                completed: false,
                sentinel_id,
            };

            // Slow path: connect without holding the lock.
            retries += 1;
            if retries > MAX_CONNECT_RETRIES {
                return Err("h2 pool: max connect retries exceeded".into());
            }
            let connect_result = connector.connect(uri, proxy).await;

            {
                let mut guard = recover_lock(&self.inner);

                match connect_result {
                    Ok(H2ConnectOutcome::H2(h2_result)) => {
                        let tx = h2_result.send_request.clone();
                        // Double-check: another task may have connected while we
                        // were connecting.
                        match guard.try_reuse(&key) {
                            ReuseResult::Reused(pooled, tls_info) => {
                                drop(h2_result.connection);
                                drop(h2_result.ping_pong);
                                if let Some(entry) = guard.in_progress.get(&key) {
                                    if entry.id == sentinel_id {
                                        guard.in_progress.remove(&key);
                                    }
                                }
                                _progress_guard.completed = true;
                                return Ok(ConnectOutcome::H2(GetOrConnectResult {
                                    pooled,
                                    tls_info,
                                }));
                            }
                            ReuseResult::Busy => {
                                // Another task connected and reserved the
                                // connection. Drop ours and retry.
                                drop(h2_result.connection);
                                drop(h2_result.ping_pong);
                                drop(tx);
                                if let Some(entry) = guard.in_progress.get(&key) {
                                    if entry.id == sentinel_id {
                                        guard.in_progress.remove(&key);
                                    }
                                }
                                _progress_guard.completed = true;
                                continue;
                            }
                            ReuseResult::None => {
                                guard.insert(key.clone(), tx.clone(), h2_result.tls_info.clone());
                            }
                        }
                        if let Some(entry) = guard.in_progress.get(&key) {
                            if entry.id == sentinel_id {
                                guard.in_progress.remove(&key);
                            }
                        }
                        _progress_guard.completed = true;
                        let entry = match guard.connections.get_mut(&key) {
                            Some(entry) => entry,
                            None => {
                                return Err(Box::new(crate::error::request(
                                    std::io::Error::other("connection entry missing after insert"),
                                )));
                            }
                        };
                        let active_streams = entry.active_streams.clone();
                        let stream_completed = entry.stream_completed.clone();
                        let last_used = Arc::clone(&entry.last_used);
                        active_streams.fetch_add(1, Ordering::AcqRel);

                        // Register retirement before another caller can evict the entry.
                        entry.retirement = Some(spawn_h2_driver(
                            self.clone(),
                            key.clone(),
                            Arc::clone(&active_streams),
                            H2Driver {
                                connection: h2_result.connection,
                                ping_pong: h2_result.ping_pong,
                                keep_alive: h2_result.keep_alive,
                            },
                        ));

                        return Ok(ConnectOutcome::H2(GetOrConnectResult {
                            pooled: PooledSendRequest {
                                send_request: tx,
                                reservation: StreamReservation {
                                    active_streams,
                                    stream_completed,
                                    last_used,
                                    capacity: guard.max_concurrent_streams,
                                    retire_on_idle: guard.idle_retirement(&key),
                                },
                                pool_key: key,
                            },
                            tls_info: h2_result.tls_info,
                        }));
                    }
                    Ok(H2ConnectOutcome::Http1 { stream, tls_info }) => {
                        // The HTTP/1.1 stream is used directly by the caller
                        // (see NegotiatingConnection); it is not pooled here.
                        // Remove the in-progress sentinel and return.
                        if let Some(entry) = guard.in_progress.get(&key) {
                            if entry.id == sentinel_id {
                                guard.in_progress.remove(&key);
                            }
                        }
                        _progress_guard.completed = true;
                        return Ok(ConnectOutcome::Http1 {
                            key,
                            stream,
                            tls_info,
                        });
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Remove a connection entry and let its driver drain. Returns `true` if
    /// an entry was removed.
    ///
    /// Only removes the entry if its `active_streams` Arc matches `identity`,
    /// so a driver task cannot remove a newer connection inserted for the same
    /// key after its own died. Called by the driver after `conn.await` returns
    /// so a server-initiated close does not leave a dead entry until idle
    /// timeout. Safe when no entry exists.
    pub(crate) fn remove_dead_connection(&self, key: &str, identity: &Arc<AtomicUsize>) -> bool {
        recover_lock(&self.inner).retire_connection(key, identity)
    }

    /// Start one shared cleanup task on first use of the pool.
    fn spawn_idle_cleanup(&self) {
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let mut handle = recover_lock(&self.cleanup_handle);
        if handle.as_ref().is_some_and(|task| !task.is_finished()) {
            return;
        }
        let Some(timeout) = recover_lock(&self.inner)
            .idle_timeout
            .filter(|timeout| !timeout.is_zero())
        else {
            return;
        };
        let interval = (timeout / 2).max(Duration::from_millis(1));
        let pool = self.inner.clone();
        *handle = Some(runtime.spawn(async move {
            loop {
                tokio::time::sleep(interval).await;
                let mut guard = recover_lock(&pool);
                guard.clear_expired();
            }
        }));
    }
}

impl Clone for Pool {
    fn clone(&self) -> Self {
        Pool {
            inner: self.inner.clone(),
            cleanup_handle: self.cleanup_handle.clone(),
            is_owner: false,
        }
    }
}

pub(crate) struct PoolClient;

/// Remove headers that HTTP/2 forbids on request streams.
///
/// They are valid HTTP/1.1 headers, so this must happen at the HTTP/2 send
/// boundary rather than while building the shared request.
fn remove_h2_connection_headers(headers: &mut http::HeaderMap) {
    for name in [
        http::header::CONNECTION,
        http::header::TRANSFER_ENCODING,
        http::header::UPGRADE,
        http::HeaderName::from_static("keep-alive"),
        http::HeaderName::from_static("proxy-connection"),
    ] {
        headers.remove(name);
    }

    // HTTP/2 permits TE only when its value is exactly "trailers". This
    // matches h2's outbound header validation while keeping the request
    // usable when it originated as HTTP/1.1.
    if headers
        .get(http::header::TE)
        .is_some_and(|value| value != "trailers")
    {
        headers.remove(http::header::TE);
    }
}

#[cfg(test)]
mod h2_header_tests {
    use super::remove_h2_connection_headers;
    use http::HeaderMap;

    #[test]
    fn removes_connection_specific_headers_for_h2() {
        let mut headers = HeaderMap::new();
        headers.insert("connection", "keep-alive".parse().unwrap());
        headers.insert("keep-alive", "timeout=5".parse().unwrap());
        headers.insert("proxy-connection", "keep-alive".parse().unwrap());
        headers.insert("transfer-encoding", "chunked".parse().unwrap());
        headers.insert("upgrade", "h2c".parse().unwrap());
        headers.insert("te", "gzip".parse().unwrap());
        headers.insert("x-custom", "preserve".parse().unwrap());

        remove_h2_connection_headers(&mut headers);

        assert!(!headers.contains_key("connection"));
        assert!(!headers.contains_key("keep-alive"));
        assert!(!headers.contains_key("proxy-connection"));
        assert!(!headers.contains_key("transfer-encoding"));
        assert!(!headers.contains_key("upgrade"));
        assert!(!headers.contains_key("te"));
        assert_eq!(headers["x-custom"], "preserve");
    }

    #[test]
    fn preserves_the_allowed_h2_te_value() {
        let mut headers = HeaderMap::new();
        headers.insert("te", "trailers".parse().unwrap());

        remove_h2_connection_headers(&mut headers);

        assert_eq!(headers["te"], "trailers");
    }
}

impl PoolClient {
    pub(crate) async fn send_request(
        pooled: PooledSendRequest,
        req: Request<crate::async_impl::body::Body>,
        pool: &Pool,
    ) -> Result<Response<H2ResponseBody>, crate::Error> {
        let (mut parts, body) = req.into_parts();
        remove_h2_connection_headers(&mut parts.headers);
        // Bodyless requests (GET, HEAD, DELETE without body) must close the
        // stream on HEADERS (END_STREAM) instead of sending a trailing empty
        // DATA frame. primp-h2 0.4.19 counts empty DATA toward a lifetime
        // flood guard (100); 101+ bodyless requests on one reused connection
        // would otherwise trip GOAWAY ENHANCE_YOUR_CALM and surface as
        // BrokenPipe (see h2_pool_saturation).
        let is_empty_body = http_body::Body::is_end_stream(&body);

        // Clone send_request so the reservation stays held through the send.
        let mut tx = pooled.send_request.clone();

        // Check for a connection error or a pending stream on this handle.
        // Readiness on a fresh clone does not reserve stream capacity.
        if let Err(e) = std::future::poll_fn(|cx| tx.poll_ready(cx)).await {
            // The connection is likely dead (GOAWAY, FIN, or transport error).
            // Proactively remove it from the pool so the next request does not
            // reuse it and fail again. This closes the TOCTOU window where
            // other tasks could get a Reused handle for the dead connection
            // before the driver task exits and calls remove_dead_connection.
            pool.remove_dead_connection(&pooled.pool_key, &pooled.reservation.active_streams);
            return Err(error::request(e));
        }

        let (response_fut, send_stream) = match tx
            .send_request(Request::from_parts(parts, ()), is_empty_body)
        {
            Ok(v) => v,
            Err(e) => {
                // send_request failed after poll_ready succeeded — the
                // connection died in the interim. Remove it so the next
                // request does not reuse a dead entry before the driver
                // task observes the close and cleans up.
                pool.remove_dead_connection(&pooled.pool_key, &pooled.reservation.active_streams);
                return Err(error::request(e));
            }
        };

        // Stream the request body frame by frame instead of buffering.
        // Bodyless requests already closed the stream on HEADERS above;
        // skip streaming and the trailing empty DATA frame entirely.
        'upload: {
            if is_empty_body {
                break 'upload;
            }
            let mut body = body;
            let mut send_stream = Some(send_stream);
            while let Some(frame) = body.frame().await {
                let frame = frame.map_err(error::request)?;
                match frame.into_data() {
                    Ok(data) => {
                        if !data.is_empty() {
                            match send_stream.as_mut() {
                                Some(stream) => {
                                    // Gate large chunks on flow-control window to
                                    // bound memory; small bodies use direct send.
                                    if data.len() <= 1024 {
                                        stream.send_data(data, false).map_err(error::request)?;
                                    } else {
                                        let mut remaining = data;
                                        while !remaining.is_empty() {
                                            let len = remaining.len();
                                            stream.reserve_capacity(len);
                                            let capacity =
                                                std::future::poll_fn(|cx| stream.poll_capacity(cx))
                                                    .await;
                                            let capacity = match capacity {
                                                Some(Ok(c)) => c,
                                                Some(Err(e)) => {
                                                    return Err(error::request(e));
                                                }
                                                // The response future preserves the peer's reset reason.
                                                None => break 'upload,
                                            };
                                            if capacity == 0 {
                                                tokio::task::yield_now().await;
                                                continue;
                                            }
                                            let to_send = std::cmp::min(capacity, remaining.len());
                                            let chunk = remaining.split_to(to_send);
                                            stream
                                                .send_data(chunk, false)
                                                .map_err(error::request)?;
                                        }
                                    }
                                }
                                None => {
                                    // Data after trailers — protocol violation.
                                    return Err(error::request("data frame after trailers"));
                                }
                            }
                        }
                    }
                    Err(frame) => {
                        if let Ok(trailers) = frame.into_trailers() {
                            if let Some(mut stream) = send_stream.take() {
                                stream.send_trailers(trailers).map_err(error::request)?;
                            }
                        }
                        // Frame is not data — must be trailers. If into_trailers()
                        // also fails, skip the unknown frame type.
                    }
                }
            }
            // Signal end of request body.
            if let Some(mut stream) = send_stream.take() {
                stream
                    .send_data(Bytes::new(), true)
                    .map_err(error::request)?;
            }
        }

        match response_fut.await {
            Ok(response) => {
                let (parts, recv_stream) = response.into_parts();
                let content_length = parts
                    .headers
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v: &http::HeaderValue| v.to_str().ok())
                    .and_then(|s: &str| s.parse::<u64>().ok());
                Ok(Response::from_parts(
                    parts,
                    H2ResponseBody::new(recv_stream, content_length, pooled.reservation),
                ))
            }
            Err(e) => {
                // A connection-level failure (GOAWAY, transport/IO error,
                // or the connection going away) means this pooled entry is
                // dead. Remove it so subsequent requests do not reuse it
                // before the driver task observes the close. A per-stream
                // RST from the peer (e.reason() set, e.is_reset()) leaves
                // the connection usable, so those are left in the pool.
                if !e.is_reset() {
                    pool.remove_dead_connection(
                        &pooled.pool_key,
                        &pooled.reservation.active_streams,
                    );
                }
                Err(error::request(e))
            }
        }
    }
}

pub(crate) struct H2ResponseBody {
    stream: Option<h2::RecvStream>,
    trailers: Option<http::HeaderMap>,
    content_length: Option<u64>,
    consumed: u64,
    saw_end_of_data: bool,
    reservation: Option<StreamReservation>,
}

impl std::fmt::Debug for H2ResponseBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("H2ResponseBody")
            .field("content_length", &self.content_length)
            .field("consumed", &self.consumed)
            .field("saw_end_of_data", &self.saw_end_of_data)
            .field(
                "active_streams",
                &self
                    .reservation
                    .as_ref()
                    .map_or(0, |slot| slot.active_streams.load(Ordering::Relaxed)),
            )
            .finish()
    }
}

impl H2ResponseBody {
    fn new(
        stream: h2::RecvStream,
        content_length: Option<u64>,
        reservation: StreamReservation,
    ) -> Self {
        let live = !stream.is_end_stream();
        H2ResponseBody {
            stream: live.then_some(stream),
            trailers: None,
            content_length,
            consumed: 0,
            saw_end_of_data: false,
            reservation: live.then_some(reservation),
        }
    }
}

impl http_body::Body for H2ResponseBody {
    type Data = Bytes;
    type Error = crate::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let frame = self.poll_next_frame(cx);
        if matches!(&frame, Poll::Ready(None | Some(Err(_))))
            || matches!(&frame, Poll::Ready(Some(Ok(_)))) && self.is_end_stream()
        {
            // A retained response must not keep a retired connection alive.
            self.stream.take();
            self.reservation.take();
        }
        frame
    }

    fn is_end_stream(&self) -> bool {
        self.stream
            .as_ref()
            .is_none_or(h2::RecvStream::is_end_stream)
            && self.trailers.is_none()
    }

    fn size_hint(&self) -> SizeHint {
        match self.content_length {
            Some(len) => SizeHint::with_exact(len.saturating_sub(self.consumed)),
            None => SizeHint::default(),
        }
    }
}

impl H2ResponseBody {
    fn poll_next_frame(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, crate::Error>>> {
        // Drain any buffered trailers from a previous poll.
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        let Some(stream) = self.stream.as_mut() else {
            return Poll::Ready(None);
        };

        // After end-of-data, poll for trailers (which may arrive after the
        // final DATA frame).
        if self.saw_end_of_data {
            return match stream.poll_trailers(cx) {
                Poll::Ready(Ok(Some(trailers))) => Poll::Ready(Some(Ok(Frame::trailers(trailers)))),
                Poll::Ready(Ok(None)) => Poll::Ready(None),
                Poll::Ready(Err(e)) => Poll::Ready(Some(Err(error::request(e)))),
                Poll::Pending => Poll::Pending,
            };
        }

        // Normal path: poll for the next data frame.
        match stream.poll_data(cx) {
            Poll::Ready(Some(Ok(data))) => {
                let len = data.len() as u64;
                let is_end = stream.is_end_stream();
                if is_end {
                    self.saw_end_of_data = true;
                    // Try to harvest trailers eagerly; if not yet available
                    // they will be picked up on the next poll via the
                    // saw_end_of_data path above.
                    match stream.poll_trailers(cx) {
                        Poll::Ready(Ok(Some(trailers))) => {
                            self.trailers = Some(trailers);
                        }
                        // No trailers and END_STREAM on DATA: body is done.
                        // Return immediately — falling through to Pending
                        // without a waker would hang the task permanently.
                        Poll::Ready(Ok(None)) if data.is_empty() => {
                            return Poll::Ready(None);
                        }
                        // Server sent RST_STREAM or GOAWAY after END_STREAM.
                        // Propagate the error immediately instead of silently
                        // swallowing it and forcing an unnecessary Pending cycle.
                        Poll::Ready(Err(e)) => {
                            return Poll::Ready(Some(Err(error::request(e))));
                        }
                        _ => {}
                    }
                }
                if is_end && data.is_empty() {
                    // Empty final frame — end of body.
                    // Return eagerly harvested trailers if available.
                    if let Some(trailers) = self.trailers.take() {
                        self.saw_end_of_data = false;
                        return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
                    }
                    // Trailers not yet available. Returning Pending here (instead
                    // of Ready(None)) is required: the consumer will re-poll, the
                    // saw_end_of_data branch above will poll for trailers, and
                    // the waker registered by poll_trailers guarantees progress.
                    // Returning Ready(None) would signal end-of-body prematurely
                    // and silently drop any trailers the server is about to send.
                    Poll::Pending
                } else {
                    // Release received-data capacity back to the transport so
                    // the peer's send window expands and it can continue.
                    // (Covers the rare case of a non-empty DATA frame with
                    // END_STREAM set: data is delivered now, trailers harvested
                    // on the next poll via the saw_end_of_data branch above.)
                    if let Err(e) = stream.flow_control().release_capacity(data.len()) {
                        return Poll::Ready(Some(Err(error::request(e))));
                    }
                    self.consumed += len;
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
            }
            Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(error::request(e)))),
            // Stream ended without an explicit empty DATA frame.
            Poll::Ready(None) => {
                self.saw_end_of_data = true;
                match stream.poll_trailers(cx) {
                    Poll::Ready(Ok(Some(trailers))) => {
                        Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                    }
                    Poll::Ready(Ok(None)) => Poll::Ready(None),
                    Poll::Ready(Err(e)) => Poll::Ready(Some(Err(error::request(e)))),
                    Poll::Pending => Poll::Pending,
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

/// Future returned by a keep-alive PING that is driven as its own `select!`
/// branch inside [`spawn_h2_driver`].
pub(crate) type PingFuture = Pin<Box<dyn Future<Output = Result<(), h2::Error>> + Send>>;

/// Poll the in-flight keep-alive ping future, leaving it in `ping_fut` until it
/// settles. The future is polled **in place** (not moved out via `take()`):
/// `tokio::select!` re-evaluates this branch on every re-entry into the driver
/// `loop`, so a `take()`-based helper would drop the still-in-flight ping future
/// on the next tick, orphaning the PING. Polling in place keeps the same future
/// object alive across re-entries until it resolves.
pub(crate) async fn poll_ping(ping_fut: &mut Option<PingFuture>) -> Result<(), h2::Error> {
    let res = match ping_fut.as_mut() {
        Some(fut) => fut.await,
        None => std::future::pending().await,
    };
    *ping_fut = None;
    res
}

/// Spawn the h2 connection driver task. It processes incoming frames and calls
/// `pool.remove_dead_connection` when the connection dies, so the pool never
/// serves stale entries. With keep-alive, it periodically PINGs and closes the
/// connection if no pong arrives in time.
///
/// The returned sender ties keep-alive to the lifetime of the pool entry.
/// The driver can outlive the entry to drain active streams and queued writes.
fn spawn_h2_driver(
    pool: Pool,
    key: String,
    identity: Arc<AtomicUsize>,
    driver: H2Driver,
) -> oneshot::Sender<()> {
    let (retirement, mut retired) = oneshot::channel();
    let keep_alive = driver.keep_alive;
    // Wrap the PingPong in an `Arc<Mutex>` so the keep-alive ping future can own
    // a shared handle and be driven as its own `select!` branch (independent of
    // the connection driver). The `conn` future keeps the connection running
    // while the ping is in flight, allowing the PING/PONG to be exchanged.
    let ping_pong: Option<Arc<tokio::sync::Mutex<h2::PingPong>>> = driver
        .ping_pong
        .map(|p| Arc::new(tokio::sync::Mutex::new(p)));
    let mut conn = driver.connection;

    tokio::spawn(async move {
        if let Some(interval) = keep_alive.interval.filter(|i| !i.is_zero()) {
            // Keep-alive enabled: periodically send PING frames.
            let mut interval = tokio::time::interval(interval);
            interval.tick().await; // skip first immediate tick
            let timeout = keep_alive.timeout.unwrap_or(Duration::from_secs(10));

            // The in-flight keep-alive ping future. It must be polled as its own
            // `select!` branch: awaiting it from inside the tick branch would
            // stop polling `conn`, so the PING/PONG could never be sent/received
            // and a healthy connection would be torn down on every interval.
            let mut ping_fut: Option<PingFuture> = None;

            let result = loop {
                tokio::select! {
                    result = &mut conn => {
                        break result;
                    }
                    _ = &mut retired => {
                        // The pool has dropped its sender. Let h2 close after
                        // its streams and queued writes drain, without pings.
                        drop(ping_fut);
                        break conn.await;
                    }
                    _ = interval.tick() => {
                        // When while_idle is false, skip pings when the
                        // connection has no active streams.
                        if !keep_alive.while_idle
                            && identity.load(std::sync::atomic::Ordering::Acquire) == 0
                        {
                            continue;
                        }
                        // Only queue a new ping if none is already in flight;
                        // the `conn` branch keeps the driver running so the
                        // PING/PONG can be exchanged.
                        if ping_fut.is_none() {
                            if let Some(pp) = &ping_pong {
                                let pp = Arc::clone(pp);
                                ping_fut = Some(Box::pin(async move {
                                    let mut guard = pp.lock().await;
                                    match tokio::time::timeout(
                                        timeout,
                                        guard.ping(h2::Ping::opaque()),
                                    )
                                    .await
                                    {
                                        Ok(Ok(_)) => Ok(()),
                                        Ok(Err(e)) => Err(e),
                                        Err(_) => Err(h2::Reason::NO_ERROR.into()),
                                    }
                                }));
                            }
                        }
                    }
                    ping_result = poll_ping(&mut ping_fut), if ping_fut.is_some() => {
                        match ping_result {
                            Ok(()) => {
                                log::trace!("h2 keep-alive ping acknowledged");
                            }
                            Err(e) => {
                                if e.reason() == Some(h2::Reason::NO_ERROR) {
                                    warn!("h2 keep-alive timeout, closing connection");
                                } else {
                                    warn!("h2 keep-alive ping error: {}", e);
                                }
                                break Err(e);
                            }
                        }
                    }
                }
            };

            if let Err(e) = result {
                warn!("h2 connection driver error: {}", e);
            }
        } else {
            // No keep-alive: simple await.
            if let Err(e) = conn.await {
                warn!("h2 connection driver error: {}", e);
            }
        }
        pool.remove_dead_connection(&key, &identity);
    });
    retirement
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pool_key_lowercases_host_case_variants_share_one_key() {
        let cases = [
            ("https://Example.com/", "https:example.com:443"),
            ("https://example.com/", "https:example.com:443"),
            ("https://EXAMPLE.com:8443/", "https:example.com:8443"),
            ("http://ExAmPlE.COM/", "http:example.com:80"),
            ("https://example.com:443/", "https:example.com:443"),
        ];
        for (url, expected) in cases {
            let uri: Uri = url.parse().unwrap();
            assert_eq!(pool_key(&uri), expected, "for {url}");
        }
    }

    #[test]
    fn test_active_streams_refcount() {
        let count = Arc::new(AtomicUsize::new(0));

        // Simulate acquiring a stream
        count.fetch_add(1, Ordering::AcqRel);
        assert_eq!(count.load(Ordering::Acquire), 1);

        // Simulate another stream
        count.fetch_add(1, Ordering::AcqRel);
        assert_eq!(count.load(Ordering::Acquire), 2);

        // Simulate dropping one
        count.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(count.load(Ordering::Acquire), 1);

        // Simulate dropping the last
        count.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_transient_pool_clone_drop_does_not_abort_drivers() {
        // Regression test for M3: `Pool` is cloned per `get_or_connect` call,
        // and those transient clones are dropped when the call returns. Dropping
        // a non-owner clone must NOT abort the live connection driver tasks,
        // otherwise an in-flight connection would be torn down the moment the
        // transient clone is dropped. Only the owner (the clone holding the
        // idle-cleanup handle) tears down drivers on drop.
        let owner = Pool::new(
            Some(Duration::from_secs(90)),
            4,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        // Simulate `get_or_connect`'s internal `self.clone()`: a transient,
        // non-owner clone.
        let transient = owner.clone();
        // Drop the transient clone. Before the fix this aborted every driver
        // task in the shared `PoolInner` and panicked the next access.
        drop(transient);

        // The owner must still be fully usable: its inner state must be intact
        // and not have had its connection tasks aborted by the transient drop.
        let guard = owner.inner.lock().unwrap();
        assert_eq!(guard.max_connections, 4);
        drop(guard);
        // Owner's own drop should run cleanly (no double-abort / panic).
        drop(owner);
    }

    #[test]
    fn test_pool_max_connections_validation() {
        // Test that pool_max_connections validates minimum value
        let builder = crate::Client::builder();
        let builder = builder.pool_max_connections(0);
        // Should be clamped to 1 — build should succeed
        let client = builder.build().unwrap();
        drop(client);

        // Test that Pool::new clamps max_connections to 1
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            0,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let guard = pool.inner.lock().unwrap();
        assert_eq!(guard.max_connections, 1);
        drop(guard);
    }

    #[test]
    fn test_jitter_range() {
        // Test that jitter produces values in [0, max)
        for _ in 0..1000 {
            let d = super::jitter(50);
            assert!(d.as_millis() < 50, "jitter {}ms >= 50ms", d.as_millis());
        }
    }

    #[test]
    fn test_pool_creation() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        assert!(recover_lock(&pool.cleanup_handle).is_none());
    }

    #[tokio::test]
    async fn test_zero_idle_timeout_skips_cleanup() {
        let pool = Pool::new(Some(Duration::ZERO), 256, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
        pool.spawn_idle_cleanup();
        assert!(recover_lock(&pool.cleanup_handle).is_none());
    }

    #[tokio::test]
    async fn test_pool_clone_shares_inner() {
        let pool1 = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        pool1.spawn_idle_cleanup();
        let pool2 = pool1.clone();

        // Verify they share the same Arc by checking pool_inner address
        let ptr1 = Arc::as_ptr(&pool1.inner);
        let ptr2 = Arc::as_ptr(&pool2.inner);
        assert_eq!(ptr1, ptr2, "cloned pools should share the same inner");

        assert!(Arc::ptr_eq(&pool1.cleanup_handle, &pool2.cleanup_handle));
        drop(pool2);
        assert!(!recover_lock(&pool1.cleanup_handle)
            .as_ref()
            .unwrap()
            .is_finished());
    }

    #[test]
    fn test_pool_inner_default() {
        let inner = PoolInner::new(
            Some(Duration::from_secs(60)),
            100,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        assert!(inner.connections.is_empty());
        assert!(inner.in_progress.is_empty());
        assert_eq!(inner.max_connections, 100);
    }

    #[test]
    fn test_active_streams_atomic() {
        let count = Arc::new(AtomicUsize::new(0));

        // Multiple threads can safely increment/decrement
        let handles: Vec<_> = (0..10)
            .map(|_| {
                let c = Arc::clone(&count);
                std::thread::spawn(move || {
                    c.fetch_add(1, Ordering::AcqRel);
                    std::thread::sleep(Duration::from_millis(1));
                    c.fetch_sub(1, Ordering::AcqRel);
                })
            })
            .collect();

        for h in handles {
            h.join().unwrap();
        }

        assert_eq!(count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_sentinel_id_uniqueness() {
        let id1 = SENTINEL_ID.fetch_add(1, Ordering::Relaxed);
        let id2 = SENTINEL_ID.fetch_add(1, Ordering::Relaxed);
        assert_ne!(id1, id2, "sentinel IDs must be unique");
    }

    #[test]
    fn test_in_progress_guard_only_removes_own_sentinel() {
        let pool = PoolInner::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let inner = Arc::new(Mutex::new(pool));
        let key = "https:example.com:443".to_string();

        // Insert sentinel with ID 1
        let (tx1, _rx1) = watch::channel(());
        {
            let mut guard = inner.lock().unwrap();
            guard
                .in_progress
                .insert(key.clone(), InProgress { tx: tx1, id: 1 });
        }

        // Create a guard for sentinel ID 2 (different task)
        let guard2 = InProgressGuard {
            inner: inner.clone(),
            key: key.clone(),
            completed: false,
            sentinel_id: 2,
        };

        // Drop the guard — it should NOT remove sentinel ID 1
        drop(guard2);

        let guard = inner.lock().unwrap();
        assert!(
            guard.in_progress.contains_key(&key),
            "sentinel ID 1 should still exist"
        );
        assert_eq!(guard.in_progress[&key].id, 1);
    }

    #[test]
    fn test_in_progress_guard_removes_own_sentinel() {
        let pool = PoolInner::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let inner = Arc::new(Mutex::new(pool));
        let key = "https:example.com:443".to_string();

        // Insert sentinel with ID 1
        let (tx1, _rx1) = watch::channel(());
        {
            let mut guard = inner.lock().unwrap();
            guard
                .in_progress
                .insert(key.clone(), InProgress { tx: tx1, id: 1 });
        }

        // Create a guard for sentinel ID 1 (same task)
        let guard1 = InProgressGuard {
            inner: inner.clone(),
            key: key.clone(),
            completed: false,
            sentinel_id: 1,
        };

        // Drop the guard — it SHOULD remove sentinel ID 1
        drop(guard1);

        let guard = inner.lock().unwrap();
        assert!(
            !guard.in_progress.contains_key(&key),
            "sentinel ID 1 should be removed"
        );
    }

    #[test]
    fn test_in_progress_guard_completed_noop() {
        let pool = PoolInner::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let inner = Arc::new(Mutex::new(pool));
        let key = "https:example.com:443".to_string();

        // Insert sentinel with ID 1
        let (tx1, _rx1) = watch::channel(());
        {
            let mut guard = inner.lock().unwrap();
            guard
                .in_progress
                .insert(key.clone(), InProgress { tx: tx1, id: 1 });
        }

        // Create a guard with completed = true
        let guard1 = InProgressGuard {
            inner: inner.clone(),
            key: key.clone(),
            completed: true,
            sentinel_id: 1,
        };

        // Drop the guard — it should NOT remove the sentinel (completed = true)
        drop(guard1);

        let guard = inner.lock().unwrap();
        assert!(
            guard.in_progress.contains_key(&key),
            "sentinel should still exist when completed = true"
        );
    }

    #[tokio::test]
    async fn idle_cleanup_does_not_interrupt_a_live_dial() {
        let pool = Arc::new(Mutex::new(PoolInner::new(
            Some(Duration::ZERO),
            4,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        )));
        let (tx, mut rx) = watch::channel(());
        recover_lock(&pool)
            .in_progress
            .insert("key".to_owned(), InProgress { tx, id: 1 });
        let dial = InProgressGuard {
            inner: pool.clone(),
            key: "key".to_owned(),
            completed: false,
            sentinel_id: 1,
        };
        recover_lock(&pool).clear_expired();
        assert!(
            rx.has_changed().is_ok(),
            "idle cleanup closed the dial notification"
        );
        drop(dial);
        assert!(rx.changed().await.is_err());
    }

    #[tokio::test]
    async fn busy_wakeups_do_not_consume_the_connect_loop_budget() {
        let pool = Pool::new(None, 1, 1);
        let uri: Uri = "http://127.0.0.1:1/".parse().unwrap();
        let key = pool_key(&uri);
        let sender = throwaway_send_request().await;
        recover_lock(&pool.inner).insert(key.clone(), sender, None);
        let checkout = || match recover_lock(&pool.inner).try_reuse(&key) {
            ReuseResult::Reused(slot, _) => slot,
            _ => panic!("expected an available slot"),
        };
        let mut slot = checkout();
        let connector = H2Connector::new(
            crate::dns::DynResolver::gai(),
            None,
            None,
            Default::default(),
            false,
            None,
            None,
            false,
            None,
            #[cfg(any(
                target_os = "android",
                target_os = "fuchsia",
                target_os = "illumos",
                target_os = "ios",
                target_os = "linux",
                target_os = "macos",
                target_os = "solaris",
                target_os = "tvos",
                target_os = "visionos",
                target_os = "watchos",
            ))]
            None,
        );
        let waiter = pool.get_or_connect(&connector, &uri, key.clone(), None);
        tokio::pin!(waiter);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(waiter.as_mut().poll(&mut cx).is_pending());

        // Another checkout wins every wakeup until the final release.
        for wakeup in 0..=MAX_LOOP_ITERATIONS {
            drop(slot);
            slot = checkout();
            assert!(
                waiter.as_mut().poll(&mut cx).is_pending(),
                "wakeup {wakeup}"
            );
        }
        drop(slot);
        assert!(matches!(
            waiter.as_mut().poll(&mut cx),
            Poll::Ready(Ok(ConnectOutcome::H2(_)))
        ));
    }

    #[test]
    fn test_try_reuse_none_for_missing_key() {
        let mut pool = PoolInner::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        assert!(matches!(
            pool.try_reuse("https:missing.example.com:443"),
            ReuseResult::None
        ));
    }

    #[test]
    fn test_pool_inner_clear_expired_empty_pool() {
        let mut pool = PoolInner::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        pool.clear_expired();
        assert!(pool.connections.is_empty());
        assert!(pool.in_progress.is_empty());
    }

    #[test]
    fn test_notification_fires_on_last_drop() {
        let count = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(tokio::sync::Notify::new());

        // Simulate two active streams.
        count.fetch_add(1, Ordering::AcqRel);
        count.fetch_add(1, Ordering::AcqRel);
        assert_eq!(count.load(Ordering::Acquire), 2);

        // Drop first — count goes to 1, no notification expected.
        let prev = count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            notify.notify_waiters();
        }
        assert_eq!(count.load(Ordering::Acquire), 1);

        // Drop second — count goes to 0, notification fires.
        let prev = count.fetch_sub(1, Ordering::AcqRel);
        if prev == 1 {
            notify.notify_waiters();
        }
        assert_eq!(count.load(Ordering::Acquire), 0);

        // Verify the notification counter was bumped (notify_waiters was called).
        // We can't easily poll the Notify in a sync test, but we verified
        // the code path by checking the count reached 0 and the branch fired.
    }

    #[test]
    fn test_notification_not_fired_above_zero() {
        let count = Arc::new(AtomicUsize::new(0));
        let _notify = Arc::new(tokio::sync::Notify::new());

        count.fetch_add(1, Ordering::AcqRel);

        // Drop with prev == 1 → notification fires.
        let prev = count.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(prev, 1, "prev should be 1 so notification branch fires");
        assert_eq!(count.load(Ordering::Acquire), 0);

        // Re-increment — simulates a new stream being opened.
        count.fetch_add(1, Ordering::AcqRel);

        // Drop again — notification fires again.
        let prev = count.fetch_sub(1, Ordering::AcqRel);
        assert_eq!(prev, 1);
        assert_eq!(count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn test_jitter_zero_max() {
        let d = super::jitter(0);
        assert_eq!(d, Duration::ZERO);
    }

    #[test]
    fn test_jitter_one_max() {
        // jitter(1) should return Duration::ZERO since val % 1 == 0
        let d = super::jitter(1);
        assert_eq!(d, Duration::ZERO);
    }

    #[test]
    fn test_pool_max_connections_clamped_to_one() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            0,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let guard = pool.inner.lock().unwrap();
        assert_eq!(
            guard.max_connections, 1,
            "max_connections should be clamped to 1"
        );
        drop(guard);

        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            1,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let guard = pool.inner.lock().unwrap();
        assert_eq!(guard.max_connections, 1);
        drop(guard);

        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            512,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let guard = pool.inner.lock().unwrap();
        assert_eq!(guard.max_connections, 512);
        drop(guard);
    }

    #[test]
    fn test_remove_dead_connection_returns_false_when_missing() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let fake_identity = Arc::new(AtomicUsize::new(0));
        assert!(
            !pool.remove_dead_connection("https:missing.example.com:443", &fake_identity),
            "should return false when no entry exists for the key",
        );
    }

    #[tokio::test]
    async fn test_remove_dead_connection_removes_present_entry() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let key = "https:example.com:443".to_string();

        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let _ = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await;
        });
        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let identity = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request, None);
            Arc::clone(&guard.connections[&key].active_streams)
        };
        assert!(
            recover_lock(&pool.inner).connections.contains_key(&key),
            "entry should be present after insert",
        );

        assert!(
            pool.remove_dead_connection(&key, &identity),
            "should return true when an entry exists for the key and identity matches",
        );
        assert!(
            !recover_lock(&pool.inner).connections.contains_key(&key),
            "entry should be removed",
        );

        drop(server_task);
        driver.abort();
    }

    #[tokio::test]
    async fn test_remove_dead_connection_skips_newer_entry() {
        // Regression test: remove_dead_connection must NOT remove a newer
        // connection that was inserted for the same key after this driver's
        // connection died.
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let key = "https:example.com:443".to_string();

        let (io_client1, io_server1) = tokio::io::duplex(64 * 1024);
        let server_task1 = tokio::spawn(async move {
            let _ = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server1)
                .await;
        });
        let (send_request1, conn1) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client1)
            .await
            .unwrap();
        let driver1 = tokio::spawn(async move {
            let _ = conn1.await;
        });

        // Insert the first connection and capture its identity.
        let old_identity = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request1, None);
            Arc::clone(&guard.connections[&key].active_streams)
        };

        // Insert a newer connection for the same key (simulates reconnect).
        let (io_client2, io_server2) = tokio::io::duplex(64 * 1024);
        let server_task2 = tokio::spawn(async move {
            let _ = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server2)
                .await;
        });
        let (send_request2, conn2) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client2)
            .await
            .unwrap();
        let driver2 = tokio::spawn(async move {
            let _ = conn2.await;
        });

        {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request2, None);
        }

        // The old driver tries to remove its dead connection using its
        // (now stale) identity. It must NOT remove the newer entry.
        assert!(
            !pool.remove_dead_connection(&key, &old_identity),
            "should return false when identity does not match the current entry",
        );
        assert!(
            recover_lock(&pool.inner).connections.contains_key(&key),
            "newer entry must still be present",
        );

        drop(server_task1);
        drop(server_task2);
        driver1.abort();
        driver2.abort();
    }

    #[tokio::test]
    async fn test_remove_dead_connection_notifies_waiters() {
        // Regression test: remove_dead_connection must signal
        // stream_completed.notify_waiters() (matching the other removal
        // paths) so a request waiting in the Busy branch of get_or_connect
        // does not park forever in notified.await when the driver task
        // exits.
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let key = "https:example.com:443".to_string();

        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let _ = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await;
        });
        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let (waiter_notify, identity) = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request, None);
            (
                Arc::clone(&guard.connections[&key].stream_completed),
                Arc::clone(&guard.connections[&key].active_streams),
            )
        };

        // Park a task on the entry's stream_completed Notify — same as a
        // request stuck in the Busy branch of get_or_connect.
        let waiter = tokio::spawn(async move {
            waiter_notify.notified().await;
        });

        // Give the waiter time to register on the Notify. notify_waiters()
        // only wakes currently registered waiters, so the waiter must be
        // parked before we call remove_dead_connection.
        tokio::time::sleep(Duration::from_millis(50)).await;

        assert!(
            pool.remove_dead_connection(&key, &identity),
            "should return true when an entry exists for the key and identity matches",
        );

        // The waiter should complete promptly because remove_dead_connection
        // signals the Notify. A 1s timeout is generous — without the fix the
        // timeout fires.
        match tokio::time::timeout(Duration::from_secs(1), waiter).await {
            Ok(Ok(())) => {}
            Ok(Err(e)) => panic!("waiter task panicked: {}", e),
            Err(_) => panic!(
                "remove_dead_connection did not notify stream_completed — \
                 waiter would park forever in notified.await"
            ),
        }

        drop(server_task);
        driver.abort();
    }

    /// Watch channel used by the `InProgress` sentinel: a subscriber must
    /// observe sender drop (changed() returns Err), otherwise the "another
    /// task is connecting" branch of `get_or_connect` would park forever.
    #[tokio::test]
    async fn sentinel_watch_channel_signals_on_sender_drop() {
        let (tx, mut rx) = watch::channel(());
        let waiter = tokio::spawn(async move { rx.changed().await });
        tokio::time::sleep(Duration::from_millis(20)).await;
        drop(tx);
        let result = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("subscriber did not wake up after sender was dropped")
            .expect("subscriber task panicked");
        assert!(result.is_err(), "rx.changed() must return Err after drop");
    }

    /// InProgressGuard with a non-matching sentinel ID must NOT remove an
    /// existing sentinel — a guard must only remove the entry it inserted.
    #[tokio::test]
    async fn in_progress_guard_only_removes_matching_sentinel_id() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let key = "https:shared.example.com:443".to_string();
        let inner = pool.inner.clone();

        let (tx, _rx) = watch::channel(());
        {
            let mut guard = recover_lock(&inner);
            guard
                .in_progress
                .insert(key.clone(), InProgress { tx, id: 1 });
        }

        // Mismatched ID: must not remove.
        drop(InProgressGuard {
            inner: inner.clone(),
            key: key.clone(),
            completed: false,
            sentinel_id: 999,
        });
        assert!(recover_lock(&inner).in_progress.contains_key(&key));

        // Matching ID: must remove.
        drop(InProgressGuard {
            inner: inner.clone(),
            key: key.clone(),
            completed: false,
            sentinel_id: 1,
        });
        assert!(!recover_lock(&inner).in_progress.contains_key(&key));
    }

    /// Regression test for the refcount window between `PooledSendRequest::drop`
    /// (which decrements `active_streams` to 0) and `H2ResponseBody::new` (which
    /// re-increments it to 1 for the streaming body). A live response body must
    /// hold the connection's `active_streams` count at >= 1 so that a concurrent
    /// `try_reuse`/`clear_expired` never treats an in-flight response as idle
    /// and aborts the driver. We send a real request, capture the live
    /// `H2ResponseBody`, and verify the slot stays reserved through DATA but
    /// is released once trailers arrive, even while the body is retained.
    #[tokio::test]
    async fn active_streams_stays_positive_while_body_streams() {
        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await
                .unwrap();
            while let Some(Ok((_req, mut send))) = conn.accept().await {
                let rsp = http::Response::new(());
                let mut stream = send.send_response(rsp, false).unwrap();
                stream
                    .send_data(bytes::Bytes::from_static(b"hello"), false)
                    .unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("x-test", http::HeaderValue::from_static("done"));
                stream.send_trailers(trailers).unwrap();
            }
        });

        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();
        let driver = tokio::spawn(async move {
            let _ = conn.await;
        });

        let key = "https:refcount.example.com:443".to_string();
        let pool = Pool::new(None, 1, 1);
        let identity = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request.clone(), None);
            Arc::clone(&guard.connections[&key].active_streams)
        };
        let ReuseResult::Reused(pooled, _) = recover_lock(&pool.inner).try_reuse(&key) else {
            panic!("expected the first checkout to succeed");
        };

        let req = http::Request::builder()
            .uri("/")
            .body(crate::async_impl::body::Body::empty())
            .unwrap();
        let mut resp = PoolClient::send_request(pooled, req, &pool).await.unwrap();
        assert_eq!(
            identity.load(Ordering::Acquire),
            1,
            "active_streams must stay >=1 while the response body is resident"
        );

        assert!(matches!(
            recover_lock(&pool.inner).try_reuse(&key),
            ReuseResult::Busy
        ));
        let body = resp.body_mut();
        use http_body_util::BodyExt as _;
        assert!(body.frame().await.unwrap().unwrap().is_data());
        assert_eq!(identity.load(Ordering::Acquire), 1);
        let trailers = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(trailers["x-test"], "done");
        assert_eq!(
            identity.load(Ordering::Acquire),
            0,
            "the last frame releases a live body's slot"
        );
        assert!(body.frame().await.is_none());
        assert!(matches!(
            recover_lock(&pool.inner).try_reuse(&key),
            ReuseResult::Reused(..)
        ));
        drop(resp);
        assert_eq!(
            identity.load(Ordering::Acquire),
            0,
            "active_streams must return to 0 after the body is dropped"
        );

        drop(server_task);
        driver.abort();
    }

    /// Regression test (2026-08-04): when the pool is built OUTSIDE a Tokio
    /// runtime (the Python bindings build path — `primp.Client(...)` calls
    /// `client_builder.build()` inside `py.detach`, no runtime entered),
    /// `spawn_idle_cleanup` early-returns and `cleanup_handle` stays `None`.
    /// The old `Pool::drop` used `cleanup_handle.is_some()` as the owner
    /// signal, so an owner drop was misclassified as a transient clone drop
    /// and aborted NO driver tasks — the connection drivers (and their
    /// sockets) leaked until process exit. Ownership is now tracked
    /// explicitly (`is_owner`), so the owner tears drivers down even when the
    /// idle-cleanup task never spawned.
    #[test]
    fn pool_built_outside_runtime_retires_drivers_on_owner_drop() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            4,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        pool.spawn_idle_cleanup();
        assert!(
            recover_lock(&pool.cleanup_handle).is_none(),
            "outside a runtime, spawn_idle_cleanup must not spawn (the trigger)"
        );
        let inner = Arc::clone(&pool.inner);
        let key = "https:leak.example.com:443".to_string();

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        // The server stays alive for the whole test, so the connection is
        // healthy: the ONLY way the driver task can finish is the pool
        // tearing it down.
        let (server_task, driver_abort_handle) = rt.block_on(async {
            let (io_client, io_server) = tokio::io::duplex(64 * 1024);
            let server_task = tokio::spawn(async move {
                let mut conn = h2::server::Builder::new()
                    .handshake::<_, Bytes>(io_server)
                    .await
                    .unwrap();
                while let Some(Ok((_req, _send))) = conn.accept().await {}
            });
            let (send_request, conn) = h2::client::Builder::new()
                .handshake::<_, Bytes>(io_client)
                .await
                .unwrap();
            let driver = tokio::spawn(async move {
                let _ = conn.await;
            });
            let driver_handle = driver.abort_handle();
            {
                let mut guard = recover_lock(&pool.inner);
                guard.insert(key.clone(), send_request, None);
            }
            (server_task, driver_handle)
        });

        // The "owner" drop happens OUTSIDE the runtime, exactly like the
        // Python bindings path. `cleanup_handle` is `None`, but the owner
        // must still tear down the connection driver.
        drop(pool);

        // The driver must finish after the owner drops the pooled sender.
        // Before the fix it stayed alive: the connection and its socket were
        // leaked until process exit. The pool entry itself is also gone:
        // owner drop clears the map, so no stale connection can
        // be served to a later borrower holding the shared Arc.
        rt.block_on(async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let guard = recover_lock(&inner);
            assert!(
                !guard.connections.contains_key(&key),
                "owner drop must clear pool entries, not retain them"
            );
        });
        assert!(
            driver_abort_handle.is_finished(),
            "the owner pool drop must retire the connection driver even when the \
             pool was built outside a runtime (cleanup_handle is None); otherwise \
             the connection and socket leak until process exit"
        );
        drop(server_task);
        rt.shutdown_timeout(Duration::from_millis(500));
    }

    /// Regression test for BUG A: h2 idle eviction must measure "time since the
    /// connection returned to idle", not "time since checkout".
    ///
    /// A connection borrowed for longer than `idle_timeout` (e.g. a long
    /// streamed response) would previously accrue a stale `last_used` set only
    /// on checkout. When it later returned to idle, `clear_expired` /
    /// `try_reuse` treated it as expired and aborted its healthy driver. The
    /// fix refreshes `last_used` when `active_streams` transitions back to 0 via
    /// the `StreamReservation` held by a request or response body.
    #[tokio::test]
    async fn last_used_refreshed_on_idle_return_prevents_eviction() {
        let idle_timeout = Duration::from_millis(50);
        let mut pool = PoolInner::new(idle_timeout.into(), 8, DEFAULT_H2_MAX_CONCURRENT_STREAMS);

        // Let the process live past the simulated staleness window so the
        // epoch-relative timestamps below resolve to genuine past instants.
        tokio::time::sleep(idle_timeout * 5).await;

        // Two entries. `refreshed` simulates a connection that was borrowed for
        // a long time (stale checkout timestamp) but whose `last_used` was
        // refreshed on idle-return. `stale` simulates the buggy behaviour where
        // `last_used` was never refreshed after a long borrow.
        let refreshed_key = "https:refreshed.example.com:443".to_string();
        let stale_key = "https:stale.example.com:443".to_string();

        // Build entries with a checkout timestamp already older than the idle
        // timeout (mimicking a borrow that outlived idle_timeout). Encode it as
        // nanos-since-epoch to match `now_nanos()`.
        let stale_nanos = now_nanos().saturating_sub((idle_timeout * 4).as_nanos() as u64);
        for (key, ts) in [(&refreshed_key, stale_nanos), (&stale_key, stale_nanos)] {
            let send_request = throwaway_send_request().await;
            pool.connections.insert(
                key.clone(),
                PooledEntry {
                    send_request,
                    tls_info: None,
                    last_used: Arc::new(AtomicU64::new(ts)),
                    retirement: None,
                    active_streams: Arc::new(AtomicUsize::new(0)),
                    stream_completed: Arc::new(tokio::sync::Notify::new()),
                },
            );
        }

        // Simulate the Drop-path refresh for the "refreshed" entry: the borrower
        // returned to idle *now*, so its shared timestamp is updated.
        {
            let entry = pool.connections.get(&refreshed_key).unwrap();
            entry.last_used.store(now_nanos(), Ordering::Release);
        }

        pool.clear_expired();

        assert!(
            pool.connections.contains_key(&refreshed_key),
            "connection refreshed on idle-return must NOT be evicted"
        );
        assert!(
            !pool.connections.contains_key(&stale_key),
            "connection with a stale (unrefreshed) last_used must be evicted"
        );
    }

    /// Same invariant exercised through `try_reuse`'s expired-branch: a
    /// refreshed entry is reusable; a stale one is treated as `None`.
    #[tokio::test]
    async fn try_reuse_respects_refreshed_last_used() {
        let idle_timeout = Duration::from_millis(50);
        let mut pool = PoolInner::new(idle_timeout.into(), 8, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
        // Let the process live past the simulated staleness window.
        tokio::time::sleep(idle_timeout * 5).await;
        let key = "https:reuse.example.com:443".to_string();
        let old_nanos = now_nanos().saturating_sub((idle_timeout * 4).as_nanos() as u64);
        let send_request = throwaway_send_request().await;
        pool.connections.insert(
            key.clone(),
            PooledEntry {
                send_request,
                tls_info: None,
                last_used: Arc::new(AtomicU64::new(old_nanos)),
                retirement: None,
                active_streams: Arc::new(AtomicUsize::new(0)),
                stream_completed: Arc::new(tokio::sync::Notify::new()),
            },
        );

        // Stale timestamp → treated as expired → None (and entry removed).
        assert!(matches!(pool.try_reuse(&key), ReuseResult::None));
        assert!(!pool.connections.contains_key(&key));

        // A fresh timestamp → reusable.
        let key2 = "https:reuse2.example.com:443".to_string();
        let send_request2 = throwaway_send_request().await;
        pool.connections.insert(
            key2.clone(),
            PooledEntry {
                send_request: send_request2,
                tls_info: None,
                last_used: Arc::new(AtomicU64::new(now_nanos())),
                retirement: None,
                active_streams: Arc::new(AtomicUsize::new(0)),
                stream_completed: Arc::new(tokio::sync::Notify::new()),
            },
        );
        assert!(matches!(pool.try_reuse(&key2), ReuseResult::Reused(..)));
    }

    /// End-to-end regression for BUG A over a real duplex h2 connection: borrow
    /// the connection for longer than `idle_timeout` (holding the response body
    /// in flight), then drop it so it returns to idle. The background cleanup
    /// must NOT abort the healthy driver, and a second request must reuse the
    /// same connection.
    #[tokio::test]
    async fn h2_long_borrow_then_idle_is_not_evicted() {
        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await
                .unwrap();
            while let Some(Ok((_req, mut send))) = conn.accept().await {
                let rsp = http::Response::new(());
                let mut stream = send.send_response(rsp, false).unwrap();
                stream
                    .send_data(bytes::Bytes::from_static(b"hello"), true)
                    .unwrap();
            }
        });

        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();

        let key = "https:longborrow.example.com:443".to_string();
        let idle_timeout = Duration::from_millis(30);
        let pool = Pool::new(Some(idle_timeout), 4, DEFAULT_H2_MAX_CONCURRENT_STREAMS);

        // Insert a sender backed by a real driver.
        let (identity, last_used) = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request.clone(), None);
            let entry = guard.connections.get_mut(&key).unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            (
                Arc::clone(&entry.active_streams),
                Arc::clone(&entry.last_used),
            )
        };

        // Check out the connection and issue a request, keeping the response
        // body alive (active_streams stays >= 1).
        let pooled = match {
            let mut guard = recover_lock(&pool.inner);
            guard.try_reuse(&key)
        } {
            ReuseResult::Reused(p, _) => p,
            _ => panic!("expected reuse of freshly inserted connection"),
        };
        let req = http::Request::builder()
            .uri("/")
            .body(crate::async_impl::body::Body::empty())
            .unwrap();
        let resp = PoolClient::send_request(pooled, req, &pool).await.unwrap();

        // Simulate a long borrow: hold the body well past idle_timeout. During
        // this time last_used stays stale (checkout time), but active_streams > 0
        // protects the entry from eviction.
        tokio::time::sleep(idle_timeout * 3).await;
        assert!(
            identity.load(Ordering::Acquire) >= 1,
            "active_streams must stay positive while the body is held"
        );
        let stale_before = last_used.load(Ordering::Acquire);

        // Return to idle: dropping the body decrements active_streams to 0 and
        // (with the fix) refreshes last_used to now.
        drop(resp);
        assert_eq!(identity.load(Ordering::Acquire), 0);
        let refreshed_after = last_used.load(Ordering::Acquire);
        assert!(
            refreshed_after > stale_before,
            "last_used must be refreshed when the connection returns to idle"
        );

        // Run the eviction pass: the entry must survive because last_used is now
        // fresh, and its driver must not be aborted.
        {
            let mut guard = recover_lock(&pool.inner);
            guard.clear_expired();
        }
        assert!(
            recover_lock(&pool.inner).connections.contains_key(&key),
            "connection returned to idle within idle_timeout must NOT be evicted"
        );

        // The connection is still healthy: a second request must reuse it.
        let pooled2 = match {
            let mut guard = recover_lock(&pool.inner);
            guard.try_reuse(&key)
        } {
            ReuseResult::Reused(p, _) => p,
            other => panic!(
                "expected connection to be reusable, got {:?}",
                match other {
                    ReuseResult::Busy => "Busy",
                    ReuseResult::None => "None",
                    ReuseResult::Reused(..) => unreachable!(),
                }
            ),
        };
        let req2 = http::Request::builder()
            .uri("/")
            .body(crate::async_impl::body::Body::empty())
            .unwrap();
        let resp2 = PoolClient::send_request(pooled2, req2, &pool)
            .await
            .expect("second request must reuse the healthy idle connection");
        let body = http_body_util::BodyExt::collect(resp2.into_body())
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&body[..], b"hello");

        drop(server_task);
    }

    /// Regression test: a request whose body is NOT replayable (a streaming
    /// body, `try_clone()` == None) that receives a server-initiated
    /// `REFUSED_STREAM` must NOT be silently retried on a second stream with an
    /// EMPTY body (which would corrupt the upload). The retry loop should give
    /// up on the first REFUSED_STREAM for a non-replayable body and return the
    /// request error instead of sending empty data on the new stream.
    ///
    /// The server REFUSEs the first stream and, on the (buggy) retry, receives
    /// whatever the client sends on the second stream. We echo the second
    /// stream's body back as the response so the test can detect whether the
    /// client uploaded the real payload or an empty one.
    #[tokio::test]
    async fn refused_stream_with_streaming_body_is_not_corrupted() {
        let upload = Bytes::from_static(b"upload-data");
        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await
                .unwrap();
            let mut accepted = 0usize;
            while let Some(Ok((req, mut send))) = conn.accept().await {
                accepted += 1;
                if accepted == 1 {
                    // Server-initiated REFUSED_STREAM on the first stream.
                    let _ = send.send_reset(h2::Reason::REFUSED_STREAM);
                    continue;
                }
                // Collect the request body the client sent on this (retry) stream.
                let mut recv = req.into_body();
                let mut received = Vec::new();
                while let Some(chunk) = recv.data().await {
                    match chunk {
                        Ok(data) => received.extend_from_slice(&data[..]),
                        Err(_) => break,
                    }
                }
                let rsp = http::Response::new(());
                let mut stream = send.send_response(rsp, false).unwrap();
                stream
                    .send_data(Bytes::copy_from_slice(&received), true)
                    .unwrap();
            }
        });

        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();

        let key = "https:refused.example.com:443".to_string();
        let pool = Pool::new(None, 1, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
        let (identity, _last_used) = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request.clone(), None);
            let entry = guard.connections.get_mut(&key).unwrap();
            tokio::spawn(async move {
                let _ = conn.await;
            });
            (
                Arc::clone(&entry.active_streams),
                Arc::clone(&entry.last_used),
            )
        };
        identity.fetch_add(1, Ordering::AcqRel);

        let pooled = match {
            let mut guard = recover_lock(&pool.inner);
            guard.try_reuse(&key)
        } {
            ReuseResult::Reused(p, _) => p,
            _ => panic!("expected reuse of freshly inserted connection"),
        };

        // A streaming (non-replayable) body: `Body::wrap` forces Inner::Streaming
        // so `try_clone()` returns None.
        let body = crate::async_impl::body::Body::wrap(http_body_util::Full::new(upload.clone()));
        assert!(
            body.try_clone().is_none(),
            "precondition: streaming body must not be replayable"
        );
        let req = http::Request::builder().uri("/").body(body).unwrap();

        let result = PoolClient::send_request(pooled, req, &pool).await;
        // A non-replayable body cannot be retried after REFUSED_STREAM, so the
        // request must fail cleanly (never succeed with a corrupt/empty body).
        match result {
            Ok(resp) => {
                let got = http_body_util::BodyExt::collect(resp.into_body())
                    .await
                    .unwrap()
                    .to_bytes();
                assert_eq!(
                    &got[..],
                    &upload[..],
                    "REFUSED_STREAM with a non-replayable body must NOT be retried with an empty body"
                );
            }
            Err(_) => {
                // Failure is the only correct outcome for a non-replayable body:
                // it cannot be re-sent, so the request must not be retried with
                // empty data (which would silently corrupt the upload).
            }
        }

        drop(server_task);
    }

    #[tokio::test]
    async fn refused_stream_during_upload_is_returned_to_retry_policy() {
        let upload = Bytes::from(vec![b'x'; 64 * 1024]);
        let (io_client, io_server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            let mut conn = h2::server::Builder::new()
                .initial_window_size(0)
                .handshake::<_, bytes::Bytes>(io_server)
                .await
                .unwrap();
            while let Some(Ok((_request, mut send))) = conn.accept().await {
                send.send_reset(h2::Reason::REFUSED_STREAM);
            }
        });

        let (send_request, connection) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();
        let key = "https:replayable-refused.example:443".to_string();
        let pool = Pool::new(None, 1, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
        let pooled = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request, None);
            tokio::spawn(async move {
                let _ = connection.await;
            });
            match guard.try_reuse(&key) {
                ReuseResult::Reused(pooled, _) => pooled,
                _ => panic!("expected reuse of freshly inserted connection"),
            }
        };

        let body = crate::async_impl::body::Body::reusable(upload);
        let request = http::Request::builder().uri("/").body(body).unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            PoolClient::send_request(pooled, request, &pool),
        )
        .await
        .unwrap();
        let Err(error) = result else {
            panic!("expected remote stream reset");
        };
        let reset = std::error::Error::source(&error)
            .and_then(|source| source.downcast_ref::<h2::Error>())
            .unwrap_or_else(|| panic!("expected typed HTTP/2 error: {error:?}"));
        assert!(reset.is_remote());
        assert_eq!(reset.reason(), Some(h2::Reason::REFUSED_STREAM));
        server_task.abort();
    }

    /// Build a live `SendRequest` from a throwaway duplex handshake. The
    /// eviction / expiry paths under test read only `last_used`,
    /// `active_streams`, never `send_request`, so the
    /// connection behind this handle can stay idle.
    async fn throwaway_send_request() -> SendRequest<Bytes> {
        let (io_client, io_server) = tokio::io::duplex(1024);
        tokio::spawn(async move {
            let _ = h2::server::Builder::new()
                .handshake::<_, bytes::Bytes>(io_server)
                .await;
        });
        let (send_request, conn) = h2::client::Builder::new()
            .handshake::<_, bytes::Bytes>(io_client)
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        send_request
    }

    #[tokio::test]
    async fn idle_cleanup_keeps_busy_connection() {
        let idle_timeout = Duration::from_millis(30);
        let mut pool = PoolInner::new(Some(idle_timeout), 8, DEFAULT_H2_MAX_CONCURRENT_STREAMS);
        // Let the process live past the simulated staleness window.
        tokio::time::sleep(idle_timeout * 5).await;

        let key = "https:detach.example.com:443".to_string();
        let stale_nanos = now_nanos().saturating_sub((idle_timeout * 4).as_nanos() as u64);
        pool.insert(key.clone(), throwaway_send_request().await, None);
        let entry = &pool.connections[&key];
        entry.last_used.store(stale_nanos, Ordering::Release);
        entry.active_streams.store(1, Ordering::Release);

        // `clear_expired` must NOT evict a busy connection even if its
        // `last_used` is stale — idle timeout measures time-since-idle, not
        // time-since-checkout (mirrors `Http1Pool::evict_stale` and H3
        // `try_pool` gating). A long-held borrow must remain in the pool so
        // new streams can still multiplex onto it.
        pool.clear_expired();
        assert!(
            pool.connections.contains_key(&key),
            "busy connection must NOT be evicted by idle timeout"
        );
    }

    #[tokio::test]
    async fn pool_clear_drops_idle_connections() {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let send_request = throwaway_send_request().await;
        {
            let mut guard = recover_lock(&pool.inner);
            guard.connections.insert(
                "https:clear.example.com:443".to_string(),
                PooledEntry {
                    send_request,
                    tls_info: None,
                    last_used: Arc::new(AtomicU64::new(now_nanos())),
                    retirement: None,
                    active_streams: Arc::new(AtomicUsize::new(0)),
                    stream_completed: Arc::new(tokio::sync::Notify::new()),
                },
            );
        }
        assert_eq!(pool.len(), 1);
        pool.clear();
        assert_eq!(pool.len(), 0);
    }

    #[tokio::test]
    async fn remove_dead_connection_with_active_streams_does_not_abort_driver() {
        check_busy_driver_drains(|pool, key, identity| {
            assert!(pool.remove_dead_connection(key, identity));
            Some(pool)
        })
        .await;
    }

    #[tokio::test]
    async fn clear_outside_runtime_drains_active_driver() {
        check_busy_driver_drains(|pool, _, _| {
            let observer = pool.clone();
            std::thread::spawn(move || observer.clear()).join().unwrap();
            Some(pool)
        })
        .await;
    }

    #[tokio::test]
    async fn owner_drop_outside_runtime_drains_active_driver() {
        check_busy_driver_drains(|pool, _, _| {
            std::thread::spawn(move || drop(pool)).join().unwrap();
            None
        })
        .await;
    }

    async fn check_busy_driver_drains(
        detach: impl FnOnce(Pool, &str, &Arc<AtomicUsize>) -> Option<Pool>,
    ) {
        let pool = Pool::new(
            Some(Duration::from_secs(90)),
            256,
            DEFAULT_H2_MAX_CONCURRENT_STREAMS,
        );
        let key = "https:active.example.com:443".to_string();
        let (io_client, io_server) = tokio::io::duplex(4096);
        let (finish_tx, finish_rx) = oneshot::channel();
        let server = tokio::spawn(async move {
            let mut conn = h2::server::handshake(io_server).await.unwrap();
            let (_, mut respond) = conn.accept().await.unwrap().unwrap();
            let mut body = respond.send_response(Response::new(()), false).unwrap();
            tokio::select! {
                finish = finish_rx => finish.unwrap(),
                _ = conn.accept() => panic!("driver must stay alive while a response streams"),
            }
            body.send_data(Bytes::from_static(b"done"), true).unwrap();
            std::future::poll_fn(|cx| conn.poll_closed(cx))
                .await
                .unwrap();
        });
        let (send_request, conn) = h2::client::handshake(io_client).await.unwrap();
        let (identity, pooled) = {
            let mut guard = recover_lock(&pool.inner);
            guard.insert(key.clone(), send_request, None);
            let entry = guard.connections.get_mut(&key).unwrap();
            let identity = entry.active_streams.clone();
            entry.retirement = Some(spawn_h2_driver(
                pool.clone(),
                key.clone(),
                identity.clone(),
                H2Driver {
                    connection: Box::pin(conn),
                    ping_pong: None,
                    keep_alive: KeepAliveConfig {
                        interval: None,
                        timeout: None,
                        while_idle: false,
                    },
                },
            ));
            let ReuseResult::Reused(pooled, _) = guard.try_reuse(&key) else {
                panic!("expected a reusable connection");
            };
            (identity, pooled)
        };
        tokio::time::timeout(Duration::from_secs(2), async {
            let response =
                PoolClient::send_request(pooled, Request::new(crate::Body::empty()), &pool)
                    .await
                    .unwrap();
            let observer = pool.clone();
            let _owner = detach(pool, &key, &identity);
            assert!(!recover_lock(&observer.inner).connections.contains_key(&key));
            finish_tx.send(()).unwrap();
            assert_eq!(
                response.into_body().collect().await.unwrap().to_bytes(),
                "done"
            );
            server.await.unwrap();
        })
        .await
        .expect("retired driver must drain and close");
    }
}
