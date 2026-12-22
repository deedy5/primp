#![cfg(feature = "http3")]

pub(crate) mod connect;
pub(crate) mod dns;
mod pool;

use crate::async_impl::body::ResponseBody;
use crate::async_impl::h3_client::pool::{Key, Pool, PoolClient};
use crate::error::{BoxError, Error, Kind};
use crate::{error, Body};
use connect::H3Connector;
use http::{Request, Response};
use log::trace;
use std::future::{self, Future};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;
use sync_wrapper::SyncWrapper;
use tokio::time::Instant;
use tower::Service;

#[derive(Clone, Copy)]
pub(super) struct UploadDeadline(pub Instant);

#[derive(Clone)]
pub(crate) struct H3Client {
    pool: Pool,
    connector: H3Connector,
}

impl H3Client {
    pub fn new(
        connector: H3Connector,
        pool_timeout: Option<Duration>,
        max_connections: usize,
    ) -> Self {
        H3Client {
            pool: Pool::new(pool_timeout, max_connections),
            connector,
        }
    }

    async fn get_pooled_client(&mut self, key: Key) -> Result<PoolClient, BoxError> {
        // Only a cancelled leader leaves waiters without a dial result.
        loop {
            let lock = match self.pool.connecting(&key) {
                pool::Connecting::Ready(client) => return Ok(client),
                pool::Connecting::InProgress(waiter) => {
                    trace!("connecting to {key:?} is already in progress, subscribing...");

                    match waiter.receive().await {
                        Some(result) => return result,
                        None => continue,
                    }
                }
                pool::Connecting::Acquired(lock) => lock,
            };

            trace!("connecting to {key:?}...");
            let dest = pool::domain_as_uri(key.clone())?;
            let (driver, tx) = match self.connector.connect(dest).await {
                Ok(connection) => connection,
                Err(error) => return Err(lock.fail(error)),
            };
            trace!("saving new pooled connection to {key:?}");
            return Ok(self.pool.new_connection(lock, driver, tx));
        }
    }

    async fn send_request(
        mut self,
        key: Key,
        req: Request<Body>,
    ) -> Result<Response<ResponseBody>, Error> {
        let mut pooled = match self.get_pooled_client(key).await {
            Ok(client) => client,
            Err(e) => return Err(error::request(e)),
        };
        pooled
            .send_request(req)
            .await
            .map_err(|e| Error::new(Kind::Request, Some(e)))
    }

    pub fn request(&self, mut req: Request<Body>) -> H3ResponseFuture {
        let pool_key = match pool::extract_domain(req.uri_mut()) {
            Ok(s) => s,
            Err(e) => {
                return H3ResponseFuture {
                    inner: SyncWrapper::new(Box::pin(future::ready(Err(e)))),
                };
            }
        };
        H3ResponseFuture {
            inner: SyncWrapper::new(Box::pin(self.clone().send_request(pool_key, req))),
        }
    }
}

impl Service<Request<Body>> for H3Client {
    type Response = Response<ResponseBody>;
    type Error = Error;
    type Future = H3ResponseFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, req: Request<Body>) -> Self::Future {
        self.request(req)
    }
}

type H3ResponseFutureInner =
    SyncWrapper<Pin<Box<dyn Future<Output = Result<Response<ResponseBody>, Error>> + Send>>>;

pub(crate) struct H3ResponseFuture {
    inner: H3ResponseFutureInner,
}

impl Future for H3ResponseFuture {
    type Output = Result<Response<ResponseBody>, Error>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.inner.get_mut().as_mut().poll(cx)
    }
}
