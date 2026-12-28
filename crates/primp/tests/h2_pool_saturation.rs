//! Sustained-concurrency behavior of the h2 pool: many concurrent requests
//! against a single pooled connection must all eventually succeed even when
//! the peer has a small stream limit.

use std::time::Duration;

use primp::Client;

mod support;
use support::server;

/// ~1100 concurrent requests against one slow h2 connection.
#[tokio::test]
async fn many_concurrent_requests_all_succeed_on_one_saturated_connection() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (io, _) = listener.accept().await.unwrap();
        let mut conn = h2::server::Builder::new()
            .max_concurrent_streams(2)
            .handshake::<_, bytes::Bytes>(io)
            .await
            .unwrap();
        while let Some(Ok((_req, mut send))) = conn.accept().await {
            let mut stream = send.send_response(http::Response::new(()), false).unwrap();
            tokio::time::sleep(Duration::from_millis(4)).await;
            stream.send_data(bytes::Bytes::from("ok"), true).unwrap();
        }
    });

    let url = format!("http://{addr}/");
    let client = Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .build()
        .unwrap();

    let mut futs = Vec::new();
    for _ in 0..1100 {
        let client = client.clone();
        let url = url.clone();
        futs.push(async move {
            let res = client.get(&url).send().await.expect("request succeeded");
            assert_eq!(res.status(), primp::StatusCode::OK);
            assert_eq!(res.text().await.unwrap(), "ok");
        });
    }
    futures_util::future::join_all(futs).await;

    drop(client);
    let _ = server.await;
}

#[tokio::test]
async fn capacity_eviction_allows_an_active_response_to_finish() {
    let mut first = server::http(|_| async { http::Response::new(vec![b'x'; 1_000_000].into()) });
    let mut second = server::http(|_| async { http::Response::new("second".into()) });
    let client = Client::builder()
        .no_proxy()
        .http2_prior_knowledge()
        .pool_max_connections(1)
        .pool_idle_timeout(None)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let active = client
        .get(format!("http://{}/", first.addr()))
        .send()
        .await
        .unwrap();
    let other = client
        .get(format!("http://{}/", second.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(other.text().await.unwrap(), "second");
    assert_eq!(active.bytes().await.unwrap(), vec![b'x'; 1_000_000]);
    wait_for_disconnect(&mut first).await;

    drop(client);
    wait_for_disconnect(&mut second).await;
}

#[tokio::test]
async fn retired_connection_drains_upload_after_early_response() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (io, _) = listener.accept().await.unwrap();
            let mut conn = h2::server::Builder::new()
                .initial_window_size(0)
                .handshake::<_, bytes::Bytes>(io)
                .await
                .unwrap();
            let (request, mut respond) = conn.accept().await.unwrap().unwrap();
            respond
                .send_response(http::Response::new(()), true)
                .unwrap();

            // A PONG confirms the client has processed the zero-window SETTINGS.
            let mut ping = conn.ping_pong().unwrap();
            tokio::select! {
                pong = ping.ping(h2::Ping::opaque()) => { pong.unwrap(); }
                _ = conn.accept() => panic!("expected the first connection to stay open"),
            }
            ready_tx.send(()).unwrap();
            // The next request must open a new socket before this one can drain.
            let (next_io, _) = listener.accept().await.unwrap();
            conn.set_initial_window_size(65_535).unwrap();

            let upload = async {
                let mut body = request.into_body();
                assert_eq!(body.data().await.unwrap().unwrap(), "upload");
                while let Some(frame) = body.data().await {
                    assert!(frame.unwrap().is_empty());
                }
                assert!(body.is_end_stream());
            };
            let next_request = async {
                let mut conn = h2::server::handshake(next_io).await.unwrap();
                let (_, mut respond) = conn.accept().await.unwrap().unwrap();
                respond
                    .send_response(http::Response::new(()), true)
                    .unwrap();
                std::future::poll_fn(|cx| conn.poll_closed(cx))
                    .await
                    .unwrap();
            };
            let ((), closed, ()) = tokio::join!(
                upload,
                std::future::poll_fn(|cx| conn.poll_closed(cx)),
                next_request,
            );
            closed.unwrap();
        });

        let client = Client::builder()
            .no_proxy()
            .http2_prior_knowledge()
            .pool_max_idle_per_host(0)
            .http2_keep_alive_interval(Duration::from_millis(10))
            .http2_keep_alive_while_idle(true)
            .build()
            .unwrap();
        let body = http_body_util::StreamBody::new(futures_util::stream::once(async {
            ready_rx.await.unwrap();
            Ok::<_, std::io::Error>(http_body::Frame::data(bytes::Bytes::from_static(b"upload")))
        }));
        let first = client
            .post(&url)
            .body(primp::Body::wrap(body))
            .send()
            .await
            .unwrap();
        assert_eq!(client.get(&url).send().await.unwrap().status(), 200);
        server.await.unwrap();
        // A retained completed response must not hold its socket open.
        assert_eq!(first.status(), 200);
    })
    .await
    .expect("retired connections must drain and close");
}

async fn wait_for_disconnect(server: &mut server::Server) {
    tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if server
                .events()
                .iter()
                .any(|event| matches!(event, server::Event::ConnectionClosed))
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("H2 driver must close its connection");
}
