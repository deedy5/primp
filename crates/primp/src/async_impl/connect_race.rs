#![cfg(feature = "http3")]

use std::future::Future;
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::StreamExt;
use futures_util::stream::FuturesUnordered;
use tokio::time::Instant;

use crate::error::BoxError;

const FALLBACK_DELAY: Duration = Duration::from_millis(250);

pub(super) fn fallback_delay(deadline: Option<Instant>, candidates: u32) -> Duration {
    deadline.map_or(FALLBACK_DELAY, |deadline| {
        FALLBACK_DELAY.min(deadline.saturating_duration_since(Instant::now()) / candidates)
    })
}

/// Stagger attempts while letting pending handshakes use the full deadline.
/// The caller enforces `deadline` on the entire race.
pub(super) async fn connect<T, F>(
    addrs: impl ExactSizeIterator<Item = SocketAddr>,
    deadline: Option<Instant>,
    attempt: impl Fn(SocketAddr) -> F,
) -> Result<T, BoxError>
where
    F: Future<Output = Result<T, BoxError>>,
{
    let mut addrs = addrs.enumerate();
    let mut pending = FuturesUnordered::new();
    let mut last_error = None;
    let delay = tokio::time::sleep(Duration::ZERO);
    tokio::pin!(delay);

    while let Some((index, addr)) = addrs.next() {
        pending.push(indexed_attempt(index, attempt(addr)));
        let candidates = u32::try_from(addrs.len().saturating_add(1)).unwrap_or(u32::MAX);
        delay
            .as_mut()
            .reset(Instant::now() + fallback_delay(deadline, candidates));

        while !pending.is_empty() {
            let (index, result) = tokio::select! {
                result = pending.next() => result.expect("at least one pending connection attempt"),
                _ = &mut delay, if addrs.len() != 0 => break,
            };
            match result {
                Ok(connection) => return Ok(connection),
                Err(error) => {
                    // Preserve the last candidate's error regardless of completion order.
                    if last_error
                        .as_ref()
                        .is_none_or(|(previous, _)| index > *previous)
                    {
                        last_error = Some((index, error));
                    }
                }
            }
        }
    }
    Err(last_error.map_or_else(|| "no addresses available".into(), |(_, e)| e))
}

async fn indexed_attempt<T>(index: usize, future: impl Future<Output = T>) -> (usize, T) {
    (index, future.await)
}
