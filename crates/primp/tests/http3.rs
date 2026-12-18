#![cfg(feature = "http3")]

mod support;

use http::header::CONTENT_LENGTH;
use std::error::Error;
use support::server;

fn assert_send<T: Send>(_: &T) {}

#[tokio::test]
async fn http3_request_full() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        assert_eq!(req.headers()[CONTENT_LENGTH], "5");
        let reqb = req.collect().await.unwrap().to_bytes();
        assert_eq!(reqb, "hello");
        http::Response::default()
    });

    let url = format!("https://{}/content-length", server.addr());
    let res_fut = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send();

    assert_send(&res_fut);
    let res = res_fut.await.expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), primp::StatusCode::OK);
}

async fn find_free_tcp_addr() -> std::net::SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap()
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_failed_connection() {
    let addr = find_free_tcp_addr().await;
    let port = addr.port();

    let url = format!("https://127.0.0.1:{port}/");
    let client = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    // Dead UDP endpoint: the QUIC handshake fails (quinn's 10s handshake
    // timeout, or the user's `connect_timeout` when set). The failure must
    // classify as a timeout AND a connect error (quinn errors are converted
    // to `io::Error` at the connector so the walks in `error.rs` see them).
    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(err.is_connect(), "h3 connect failure must be is_connect()");
    assert!(
        err.is_timeout(),
        "h3 dead-peer connect must be is_timeout()"
    );

    // The pool must not be poisoned: a second attempt fails the same way...
    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(err.is_connect(), "h3 connect failure must be is_connect()");
    assert!(
        err.is_timeout(),
        "h3 dead-peer connect must be is_timeout()"
    );

    // ...and once the server is up at that address, the same client succeeds.
    let server = server::Http3::new()
        .with_addr(addr)
        .build(|_| async { http::Response::default() });

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), primp::StatusCode::OK);
    drop(server);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_connect_honors_connect_timeout() {
    // A dead UDP port: the QUIC handshake gets no reply. Without the fix the
    // handshake hangs for quinn's 10s default handshake timeout regardless of
    // `connect_timeout`; with the fix the error surfaces at ~connect_timeout
    // and classifies as a timeout + connect error.
    let addr = find_free_tcp_addr().await;
    let url = format!("https://127.0.0.1:{}/", addr.port());

    let client = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .connect_timeout(std::time::Duration::from_millis(200))
        .build()
        .expect("client builder");

    let start = std::time::Instant::now();
    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    assert!(
        start.elapsed() < std::time::Duration::from_secs(5),
        "connect_timeout must bound the h3 handshake (quinn's default is 10s); took {:?}",
        start.elapsed()
    );
    assert!(
        err.is_timeout(),
        "timed-out h3 handshake must be is_timeout()"
    );
    assert!(
        err.is_connect(),
        "timed-out h3 handshake must be is_connect()"
    );
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_concurrent_request() {
    let server = server::Http3::new().build(|req| async move {
        let mut res = http::Response::default();
        *res.body_mut() = primp::Body::from(format!("hello {}", req.uri().path()));
        res
    });
    let addr = server.addr();

    let client = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    let mut tasks = vec![];
    for i in 0..10 {
        let client = client.clone();
        tasks.push(async move {
            let url = format!("https://{}/{}", addr, i);

            client
                .post(&url)
                .version(http::Version::HTTP_3)
                .send()
                .await
                .expect("request")
        });
    }

    let handlers = tasks.into_iter().map(tokio::spawn).collect::<Vec<_>>();

    for (i, handler) in handlers.into_iter().enumerate() {
        let result = handler.await.unwrap();

        assert_eq!(result.version(), http::Version::HTTP_3);
        assert_eq!(result.status(), primp::StatusCode::OK);

        let body = result.text().await.unwrap();
        assert_eq!(body, format!("hello /{}", i));
    }

    drop(server);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_test_reconnection() {
    use std::error::Error;

    use h3::error::{ConnectionError, StreamError};

    let server = server::Http3::new().build(|_| async { http::Response::default() });
    let addr = server.addr();

    let url = format!("https://{}/", addr);
    let client = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .http3_max_idle_timeout(std::time::Duration::from_millis(20))
        .build()
        .expect("client builder");

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), primp::StatusCode::OK);
    drop(server);

    let err = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();

    let err = err.source().unwrap().downcast_ref::<StreamError>().unwrap();

    assert!(matches!(
        err,
        StreamError::ConnectionError {
            0: ConnectionError::Timeout { .. },
            ..
        }
    ));

    let server = server::Http3::new()
        .with_addr(addr)
        .build(|_| async { http::Response::default() });

    let res = client
        .post(&url)
        .version(http::Version::HTTP_3)
        .body("hello")
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), primp::StatusCode::OK);
    drop(server);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_pooled_connection_closes_when_client_dropped() {
    let mut server = server::Http3::new().build(|_| async { http::Response::default() });
    let url = format!("https://{}/", server.addr());

    {
        let client = primp::Client::builder()
            .http3_prior_knowledge()
            .danger_accept_invalid_certs(true)
            .build()
            .expect("client builder");

        let res = client
            .post(&url)
            .version(http::Version::HTTP_3)
            .send()
            .await
            .expect("request");
        assert_eq!(res.status(), primp::StatusCode::OK);
    }

    // Dropping the client must tear down the pooled HTTP/3 connection; quinn's
    // default idle timeout (30s) keeps a leaked one alive past this 10s deadline.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if server
            .events()
            .iter()
            .any(|e| matches!(e, server::Event::QuicConnectionClosed))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "pooled HTTP/3 connection leaked: server never saw the connection close after client drop"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_request_stream() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        let reqb = req.collect().await.unwrap().to_bytes();
        assert_eq!(reqb, "hello world");
        http::Response::default()
    });

    let url = format!("https://{}", server.addr());
    let body = primp::Body::wrap_stream(futures_util::stream::iter(vec![
        Ok::<_, std::convert::Infallible>("hello"),
        Ok::<_, std::convert::Infallible>(" "),
        Ok::<_, std::convert::Infallible>("world"),
    ]));

    let res = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body(body)
        .send()
        .await
        .expect("request");

    assert_eq!(res.version(), http::Version::HTTP_3);
    assert_eq!(res.status(), primp::StatusCode::OK);
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_request_stream_error() {
    use http_body_util::BodyExt;

    let server = server::Http3::new().build(move |req| async move {
        // HTTP/3 response can start and finish before the entire request body has been received.
        // To avoid prematurely terminating the session, collect full request body before responding.
        let _ = req.collect().await;

        http::Response::default()
    });

    let url = format!("https://{}", server.addr());
    let body = primp::Body::wrap_stream(futures_util::stream::iter(vec![
        Ok::<_, std::io::Error>("first chunk"),
        Err::<_, std::io::Error>(std::io::Error::other("oh no!")),
    ]));

    let res = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .expect("client builder")
        .post(url)
        .version(http::Version::HTTP_3)
        .body(body)
        .send()
        .await;

    let err = res.unwrap_err();
    assert!(err.is_request());
    let err = err
        .source()
        .unwrap()
        .downcast_ref::<primp::Error>()
        .unwrap();
    assert!(err.is_body());
}

#[tokio::test]
async fn http3_custom_ca_and_crl_control_server_verification() {
    use quinn::crypto::rustls::QuicServerConfig;
    use rcgen::{
        BasicConstraints, CertificateParams, CertificateRevocationListParams, IsCa, Issuer,
        KeyIdMethod, KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber, date_time_ymd,
    };
    use std::sync::Arc;

    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca_params, ca_key);
    let mut leaf_params = CertificateParams::new(vec!["localhost".into()]).unwrap();
    let serial = SerialNumber::from(42);
    leaf_params.serial_number = Some(serial.clone());
    let leaf_key = KeyPair::generate().unwrap();
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let crl = CertificateRevocationListParams {
        this_update: date_time_ymd(2024, 1, 1),
        next_update: date_time_ymd(2099, 1, 1),
        crl_number: SerialNumber::from(1),
        issuing_distribution_point: None,
        revoked_certs: vec![RevokedCertParams {
            serial_number: serial,
            revocation_time: date_time_ymd(2024, 1, 1),
            reason_code: None,
            invalidity_date: None,
        }],
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();
    let root = primp::Certificate::from_der(ca_cert.der()).unwrap();
    let crl =
        primp::tls::CertificateRevocationList::from_pem(crl.pem().unwrap().as_bytes()).unwrap();

    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(Arc::new(
        quinn::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf.der().clone()],
        leaf_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap())),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let mut conn =
                    h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                while let Ok(Some(resolver)) = conn.accept().await {
                    let (_, mut stream) = resolver.resolve_request().await.unwrap();
                    stream.send_response(http::Response::new(())).await.unwrap();
                    stream.finish().await.unwrap();
                }
            });
        }
    });

    let builder = || {
        primp::Client::builder()
            .no_proxy()
            .http3_prior_knowledge()
            .resolve("localhost", addr)
            .timeout(std::time::Duration::from_secs(5))
    };
    let url = format!("https://localhost:{}/", addr.port());
    let response = builder()
        .tls_certs_only([root.clone()])
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let response = builder()
        .tls_certs_only([root.clone()])
        .danger_accept_invalid_hostnames(true)
        .build()
        .unwrap()
        .get(format!("https://{addr}/"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
    let error = builder()
        .tls_certs_only([root])
        .tls_crls_only([crl])
        .build()
        .unwrap()
        .get(&url)
        .send()
        .await
        .unwrap_err();
    assert!(
        format!("{error:?}")
            .to_ascii_lowercase()
            .contains("revoked"),
        "{error:?}"
    );
    task.abort();
}

#[tokio::test]
async fn http3_requires_tls_1_3_with_either_version_selection() {
    let builder = || {
        primp::Client::builder()
            .no_proxy()
            .max_tls_version(primp::tls::Version::TLS_1_2)
    };
    assert!(
        builder()
            .http3_prior_knowledge()
            .build()
            .unwrap_err()
            .is_builder()
    );

    let client = builder().build().unwrap();
    let server = server::http(|_| async { http::Response::new("tcp".into()) });
    let url = format!("http://{}/", server.addr());
    let error = client
        .get(&url)
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(error.is_builder(), "{error:?}");
    assert_eq!(
        client.get(&url).send().await.unwrap().text().await.unwrap(),
        "tcp"
    );
}

#[tokio::test]
async fn http3_sends_client_identity_and_honors_sni_setting() {
    use quinn::crypto::rustls::{HandshakeData, QuicServerConfig};
    use quinn::rustls::{RootCertStore, server::WebPkiClientVerifier};
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use std::sync::Arc;

    let server_cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let mut ca_params = CertificateParams::default();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let client_key = KeyPair::generate().unwrap();
    let client_cert = CertificateParams::default()
        .signed_by(&client_key, &Issuer::new(ca_params, ca_key))
        .unwrap();
    let identity = format!("{}{}", client_cert.pem(), client_key.serialize_pem());
    let identity = primp::Identity::from_pem(identity.as_bytes()).unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots.add(ca_cert.der().clone()).unwrap();
    let mut tls = quinn::rustls::ServerConfig::builder_with_provider(Arc::new(
        quinn::rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_client_cert_verifier(
        WebPkiClientVerifier::builder(Arc::new(client_roots))
            .build()
            .unwrap(),
    )
    .with_single_cert(
        vec![server_cert.cert.der().clone()],
        server_cert.signing_key.serialize_der().try_into().unwrap(),
    )
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let endpoint = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls).unwrap())),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let handshake = conn
                    .handshake_data()
                    .unwrap()
                    .downcast::<HandshakeData>()
                    .unwrap();
                let mut conn =
                    h3::server::Connection::<_, bytes::Bytes>::new(h3_quinn::Connection::new(conn))
                        .await
                        .unwrap();
                if let Ok(Some(resolver)) = conn.accept().await {
                    let (_, mut stream) = resolver.resolve_request().await.unwrap();
                    let response = http::Response::builder()
                        .header(
                            "x-test-sni",
                            handshake.server_name.as_deref().unwrap_or("absent"),
                        )
                        .body(())
                        .unwrap();
                    stream.send_response(response).await.unwrap();
                    stream.finish().await.unwrap();
                    while let Ok(Some(_)) = conn.accept().await {}
                }
            });
        }
    });

    let builder = || {
        primp::Client::builder()
            .no_proxy()
            .http3_prior_knowledge()
            .tls_certs_only([primp::Certificate::from_der(server_cert.cert.der()).unwrap()])
            .resolve("localhost", addr)
            .timeout(std::time::Duration::from_secs(3))
    };
    let url = format!("https://localhost:{}/", addr.port());
    assert!(builder().build().unwrap().get(&url).send().await.is_err());
    for (sni, expected) in [(true, "localhost"), (false, "absent")] {
        let response = builder()
            .identity(identity.clone())
            .tls_sni(sni)
            .build()
            .unwrap()
            .get(&url)
            .send()
            .await
            .unwrap();
        assert_eq!(response.headers()["x-test-sni"], expected);
    }
    task.abort();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn http3_loopback_interface_reaches_ipv4_from_default_endpoint() {
    let server = server::Http3::new().build(|_| async { http::Response::default() });
    let response = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .interface("lo")
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("https://{}/", server.addr()))
        .send()
        .await
        .unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
    assert_eq!(response.status(), http::StatusCode::OK);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn http3_sets_interface_before_binding_link_local_source() {
    let builder = || {
        primp::Client::builder()
            .no_proxy()
            .http3_prior_knowledge()
            .interface("/") // Linux interface names cannot contain a slash.
    };
    let interface_error = builder().build().unwrap_err();
    let link_local_error = builder()
        .local_address("fe80::1".parse::<std::net::IpAddr>().unwrap())
        .build()
        .unwrap_err();
    let raw_os_error = |error: &primp::Error| {
        error
            .source()
            .unwrap()
            .downcast_ref::<std::io::Error>()
            .unwrap()
            .raw_os_error()
            .unwrap()
    };
    assert_eq!(
        raw_os_error(&link_local_error),
        raw_os_error(&interface_error)
    );
}

#[tokio::test]
async fn http3_incompatible_local_address_family_is_a_connect_error() {
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .local_address(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))
        .resolve("family.test", "[::1]:443".parse().unwrap())
        .build()
        .unwrap();

    for url in ["https://[::1]/", "https://family.test/"] {
        let error = client.get(url).send().await.unwrap_err();
        assert!(error.is_connect(), "{url}: {error:?}");
        assert!(!error.is_dns(), "{url}: {error:?}");
    }
}

#[tokio::test]
async fn http3_accepts_an_unrepresentable_connect_deadline() {
    let server = server::Http3::new().build(|_| async { http::Response::default() });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .connect_timeout(std::time::Duration::MAX)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let url = format!("https://{}/", server.addr());
    let response = client.get(url).send().await.unwrap();
    assert_eq!(response.version(), http::Version::HTTP_3);
}

#[tokio::test]
async fn http3_connect_budget_includes_dns_and_multiple_addrs() {
    use std::{net::SocketAddr, time::Duration};
    struct Resolver([SocketAddr; 2]);
    impl primp::dns::Resolve for Resolver {
        fn resolve(&self, _: primp::dns::Name) -> primp::dns::Resolving {
            let addrs = self.0;
            Box::pin(async move {
                tokio::time::sleep(Duration::from_millis(120)).await;
                Ok(Box::new(addrs.into_iter()) as primp::dns::Addrs)
            })
        }
    }
    let first = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let second = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .dns_resolver(Resolver([
            first.local_addr().unwrap(),
            second.local_addr().unwrap(),
        ]))
        .connect_timeout(Duration::from_millis(250))
        .build()
        .unwrap();
    let error = tokio::time::timeout(
        Duration::from_millis(450),
        client.get("https://budget.test/").send(),
    )
    .await
    .expect("the same deadline must cover DNS and both handshakes")
    .unwrap_err();
    assert!(
        error.is_connect() && error.is_timeout() && !error.is_dns(),
        "{error:?}"
    );
    let mut buf = [0; 2048];
    second
        .try_recv_from(&mut buf)
        .expect("the second candidate must get a share of the budget");
}

#[tokio::test]
async fn http3_pending_handshake_survives_same_family_fallback() {
    use std::time::Duration;
    use tokio::net::UdpSocket;

    let server = server::Http3::new().build(|_| async { http::Response::default() });
    let server_addr = server.addr();
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let stalled = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addresses = [relay.local_addr().unwrap(), stalled.local_addr().unwrap()];

    let relay_task = tokio::spawn(async move {
        let mut buf = [0; 2048];
        let (len, client_addr) = relay.recv_from(&mut buf).await.unwrap();
        relay.send_to(&buf[..len], server_addr).await.unwrap();

        // Keep the first QUIC handshake pending until the IPv4 fallback starts.
        stalled.recv_from(&mut buf).await.unwrap();
        loop {
            let (len, from) = relay.recv_from(&mut buf).await.unwrap();
            let to = if from == server_addr {
                client_addr
            } else {
                server_addr
            };
            relay.send_to(&buf[..len], to).await.unwrap();
        }
    });

    let result = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .resolve_to_addrs("fallback.test", &addresses)
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap()
        .get("https://fallback.test/")
        .send()
        .await;
    relay_task.abort();
    assert_eq!(result.unwrap().version(), http::Version::HTTP_3);
}

#[tokio::test]
async fn http3_pending_request_reuses_connection_after_client_drop() {
    let mut server = server::Http3::new().build(|_| async { http::Response::default() });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let url = format!("https://{}", server.addr());
    client
        .get(&url)
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    let request = client.get(url).send();
    drop(client);
    request.await.unwrap().bytes().await.unwrap();
    assert_eq!(
        server
            .events()
            .into_iter()
            .filter(|event| matches!(event, server::Event::QuicConnectionEstablished))
            .count(),
        1
    );
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_waiter_survives_cancelled_handshake_leaders() {
    use std::future::{self, Future};
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Context;
    use std::time::Duration;

    struct Resolver {
        addr: SocketAddr,
        calls: Arc<AtomicUsize>,
    }
    impl primp::dns::Resolve for Resolver {
        fn resolve(&self, name: primp::dns::Name) -> primp::dns::Resolving {
            assert_eq!(name.as_str(), "quic.test");
            if self.calls.fetch_add(1, Ordering::Relaxed) < 3 {
                Box::pin(future::pending())
            } else {
                Box::pin(future::ready(Ok(
                    Box::new([self.addr].into_iter()) as primp::dns::Addrs
                )))
            }
        }
    }

    let mut server = server::Http3::new().build(|_| async { http::Response::default() });
    let calls = Arc::new(AtomicUsize::new(0));
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .dns_resolver(Resolver {
            addr: server.addr(),
            calls: calls.clone(),
        })
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let url = format!("https://quic.test:{}/", server.addr().port());
    let mut waiter = Box::pin(client.get(&url).send());
    let mut cx = Context::from_waker(futures_util::task::noop_waker_ref());
    for attempt in 1..=3 {
        let mut leader = Box::pin(client.get(&url).send());
        assert!(leader.as_mut().poll(&mut cx).is_pending());
        assert!(waiter.as_mut().poll(&mut cx).is_pending());
        assert_eq!(calls.load(Ordering::Relaxed), attempt);
        drop(leader);
    }

    let follower = client.get(&url).send();
    let (response, second) = tokio::join!(waiter, follower);
    assert_eq!(response.unwrap().status(), 200);
    assert_eq!(second.unwrap().status(), 200);
    assert_eq!(calls.load(Ordering::Relaxed), 4);
    assert_eq!(
        server
            .events()
            .into_iter()
            .filter(|event| { matches!(event, server::Event::QuicConnectionEstablished) })
            .count(),
        1
    );
}

#[tokio::test]
async fn http3_waiters_share_completed_connect_failure() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    struct FailingResolver(Arc<AtomicUsize>);
    impl primp::dns::Resolve for FailingResolver {
        fn resolve(&self, _: primp::dns::Name) -> primp::dns::Resolving {
            self.0.fetch_add(1, Ordering::Relaxed);
            Box::pin(async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                Err("resolver failed".into())
            })
        }
    }

    let calls = Arc::new(AtomicUsize::new(0));
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .dns_cache_ttl(Duration::ZERO)
        .dns_resolver(FailingResolver(calls.clone()))
        .build()
        .unwrap();
    let url = "https://quic.test/";
    let (first, second, third) = tokio::join!(
        client.get(url).send(),
        client.get(url).send(),
        client.get(url).send(),
    );
    assert!(
        [first, second, third]
            .into_iter()
            .all(|r| r.unwrap_err().is_dns())
    );
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_cross_origin_sweep_uses_time_since_last_body_finished() {
    use std::time::Duration;

    let mut first =
        server::Http3::new().build(|_| async { http::Response::new(primp::Body::from("body")) });
    let second = server::Http3::new().build(|_| async { http::Response::default() });
    let first_url = format!("https://{}/", first.addr());
    let second_url = format!("https://{}/", second.addr());
    let idle_timeout = Duration::from_millis(200);
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .pool_idle_timeout(idle_timeout)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();

    let body = client.get(&first_url).send().await.unwrap();
    tokio::time::sleep(idle_timeout * 2).await;
    client.get(&second_url).send().await.unwrap();
    assert_eq!(body.text().await.unwrap(), "body");
    assert_eq!(
        client
            .get(&first_url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap(),
        "body"
    );
    assert_eq!(
        first
            .events()
            .into_iter()
            .filter(|event| { matches!(event, server::Event::QuicConnectionEstablished) })
            .count(),
        1
    );

    tokio::time::sleep(idle_timeout * 2).await;
    client.get(&second_url).send().await.unwrap();
    wait_for_connection_closed(&mut first).await;
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_active_body_drains_after_client_drops_outside_runtime() {
    let mut server = server::Http3::new()
        .build(|_| async { http::Response::new(primp::Body::from(vec![b'x'; 1_000_000])) });
    let client = primp::Client::builder()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let response = client
        .get(format!("https://{}/", server.addr()))
        .send()
        .await
        .unwrap();
    std::thread::spawn(move || drop(client)).join().unwrap();
    assert_eq!(response.bytes().await.unwrap(), vec![b'x'; 1_000_000]);
    wait_for_connection_closed(&mut server).await;
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_pool_does_not_retain_overflow_connections() {
    assert_h3_pool_overflow_closes(1).await;
}

#[cfg(feature = "http3")]
#[tokio::test]
async fn http3_pool_zero_does_not_retain_connections() {
    assert_h3_pool_overflow_closes(0).await;
}

#[tokio::test]
async fn http3_per_host_idle_limit_keeps_connections_to_multiple_origins() {
    let mut first = server::Http3::new().build(|_| async { http::Response::default() });
    let second = server::Http3::new().build(|_| async { http::Response::default() });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .pool_max_idle_per_host(1)
        .build()
        .unwrap();
    for addr in [first.addr(), second.addr(), first.addr()] {
        client
            .get(format!("https://{addr}/"))
            .send()
            .await
            .unwrap()
            .bytes()
            .await
            .unwrap();
    }
    assert_eq!(
        first
            .events()
            .into_iter()
            .filter(|event| { matches!(event, server::Event::QuicConnectionEstablished) })
            .count(),
        1
    );
}

#[cfg(feature = "http3")]
async fn assert_h3_pool_overflow_closes(limit: usize) {
    let mut first = server::Http3::new()
        .build(|_| async { http::Response::new(primp::Body::from(vec![b'x'; 1_000_000])) });
    let mut second = server::Http3::new().build(|_| async { http::Response::default() });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .pool_max_connections(1)
        .pool_max_idle_per_host(if limit == 0 { 0 } else { usize::MAX })
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let first_url = format!("https://{}/", first.addr());
    let active = client.get(&first_url).send().await.unwrap();
    client
        .get(format!("https://{}/", second.addr()))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap();
    wait_for_connection_closed(&mut second).await;
    assert_eq!(active.bytes().await.unwrap(), vec![b'x'; 1_000_000]);
    if limit == 1 {
        drop(client);
    }
    wait_for_connection_closed(&mut first).await;
}

#[cfg(feature = "http3")]
async fn wait_for_connection_closed(server: &mut server::Server) {
    // Quinn's default idle timeout keeps a retained connection past this deadline.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        if server
            .events()
            .iter()
            .any(|e| matches!(e, server::Event::QuicConnectionClosed))
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "server never saw the HTTP/3 connection close"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_cancelled_upload_resets_before_and_after_headers() {
    use futures_util::{StreamExt, stream};
    use http_body_util::BodyExt;
    use std::sync::{Arc, Mutex};
    use tokio::sync::oneshot;

    for early_response in [false, true] {
        let (started, mut wait_started) = oneshot::channel();
        let (finished, wait_finished) = oneshot::channel();
        let signals = Arc::new(Mutex::new(Some((started, finished))));
        let server = server::Http3::new().build(move |mut request| {
            let (started, finished) = signals.lock().unwrap().take().unwrap();
            async move {
                let collect = async move {
                    let first = request.frame().await.unwrap().unwrap();
                    assert_eq!(first.into_data().unwrap(), "prefix");
                    started.send(()).unwrap();
                    let reset = request.frame().await.transpose().map(|_| ());
                    finished.send(reset).unwrap();
                };
                if early_response {
                    tokio::spawn(collect);
                } else {
                    collect.await;
                }
                http::Response::default()
            }
        });
        let client = primp::Client::builder()
            .no_proxy()
            .http3_prior_knowledge()
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let (upload_live, upload_dropped) = oneshot::channel::<()>();
        let body =
            stream::iter([Ok::<_, std::io::Error>("prefix")]).chain(stream::poll_fn(move |_| {
                let _keep_sender_alive = &upload_live;
                std::task::Poll::Pending
            }));
        let mut request = Box::pin(
            client
                .post(format!("https://{}/", server.addr()))
                .body(primp::Body::wrap_stream(body))
                .send(),
        );
        if early_response {
            let response = request.await.unwrap();
            wait_started.await.unwrap();
            drop(response);
        } else {
            tokio::select! {
                started = &mut wait_started => started.unwrap(),
                response = &mut request => panic!("unexpected response: {response:?}"),
            }
            drop(request);
        }
        let reset = tokio::time::timeout(std::time::Duration::from_secs(5), wait_finished)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(
                reset,
                h3::error::StreamError::RemoteTerminate {
                    code: h3::error::Code::H3_REQUEST_CANCELLED,
                    ..
                }
            ),
            "{reset:?}"
        );
        assert!(upload_dropped.await.is_err());
    }
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn late_http3_upload_error_wakes_pending_response_reader() {
    use futures_util::stream;
    use http_body_util::StreamBody;

    let server = server::Http3::new().build(|request| async {
        let frames = stream::poll_fn(move |_| {
            let _keep_upload_open = &request;
            std::task::Poll::<Option<Result<http_body::Frame<bytes::Bytes>, std::io::Error>>>::Pending
        });
        http::Response::new(primp::Body::wrap(StreamBody::new(frames)))
    });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let (fail_upload, wait_to_fail) = tokio::sync::oneshot::channel();
    let upload = stream::once(async move {
        wait_to_fail.await.unwrap();
        Err::<bytes::Bytes, _>(std::io::Error::other("late upload failure"))
    });
    let mut response = client
        .post(format!("https://{}/", server.addr()))
        .body(primp::Body::wrap_stream(upload))
        .send()
        .await
        .unwrap();
    let (reader_pending, wait_for_reader) = tokio::sync::oneshot::channel();
    let reader = tokio::spawn(async move {
        let mut read = std::pin::pin!(response.chunk());
        let mut reader_pending = Some(reader_pending);
        std::future::poll_fn(|cx| {
            let result = std::future::Future::poll(read.as_mut(), cx);
            if let Some(signal) = reader_pending.take() {
                assert!(result.is_pending());
                signal.send(()).unwrap();
            }
            result
        })
        .await
    });
    wait_for_reader.await.unwrap();
    fail_upload.send(()).unwrap();
    let error = tokio::time::timeout(std::time::Duration::from_secs(2), reader)
        .await
        .expect("upload error must wake the response reader")
        .unwrap()
        .unwrap_err();
    assert!(error.is_decode());
    use std::error::Error as _;
    assert!(
        std::iter::successors(error.source(), |&source| source.source())
            .any(|source| source.to_string() == "late upload failure")
    );
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_upload_finishes_after_trailers() {
    use http_body_util::{BodyExt, StreamBody};

    let server = server::Http3::new().build(|request| async {
        let body = request.collect().await.unwrap();
        let trailers = body.trailers().unwrap();
        assert_eq!(trailers["x-checksum"], "trailer-value");
        assert_eq!(body.to_bytes(), "upload");
        http::Response::default()
    });
    let mut trailers = http::HeaderMap::new();
    trailers.insert("x-checksum", "trailer-value".parse().unwrap());
    let frames = futures_util::stream::iter([
        Ok::<_, std::io::Error>(http_body::Frame::data(bytes::Bytes::from_static(b"upload"))),
        Ok(http_body::Frame::trailers(trailers)),
    ]);
    let response = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .post(format!("https://{}/", server.addr()))
        .body(primp::Body::wrap(StreamBody::new(frames)))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), http::StatusCode::OK);
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_response_delivers_trailers_after_data() {
    use http_body_util::{BodyExt, StreamBody};

    let server = server::Http3::new().build(|_| async {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", "response-trailer".parse().unwrap());
        let frames = futures_util::stream::iter([
            Ok::<_, std::io::Error>(http_body::Frame::data(bytes::Bytes::from_static(b"reply"))),
            Ok(http_body::Frame::trailers(trailers)),
        ]);
        http::Response::new(primp::Body::wrap(StreamBody::new(frames)))
    });
    let response = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap()
        .get(format!("https://{}/", server.addr()))
        .send()
        .await
        .unwrap();
    let response: http::Response<primp::Body> = response.into();
    let body = response.into_body().collect().await.unwrap();
    assert_eq!(body.trailers().unwrap()["x-checksum"], "response-trailer");
    assert_eq!(body.to_bytes(), "reply");
}

#[cfg(feature = "stream")]
#[tokio::test]
async fn http3_clean_response_eof_does_not_cancel_upload() {
    use futures_util::{StreamExt, stream};
    use http_body_util::BodyExt;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::oneshot;

    let (received, wait_received) = oneshot::channel();
    let received = Arc::new(Mutex::new(Some(received)));
    let server = server::Http3::new().build(move |mut request| {
        let received = received.lock().unwrap().take().unwrap();
        async move {
            assert_eq!(
                request.frame().await.unwrap().unwrap().into_data().unwrap(),
                "prefix"
            );
            tokio::spawn(async move {
                let _ = received.send(request.collect().await.map(|body| body.to_bytes()));
            });
            http::Response::default()
        }
    });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    let (release, wait_release) = oneshot::channel();
    let body = stream::iter([Ok::<_, std::io::Error>("prefix")]).chain(stream::once(async {
        wait_release.await.unwrap();
        Ok("suffix")
    }));
    let response = client
        .post(format!("https://{}/", server.addr()))
        .body(primp::Body::wrap_stream(body))
        .send()
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(2), response.bytes())
            .await
            .expect("response EOF must not wait for the upload")
            .unwrap()
            .is_empty()
    );
    release.send(()).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), wait_received)
            .await
            .unwrap()
            .unwrap()
            .unwrap(),
        "suffix"
    );
}

#[cfg(all(feature = "http3", feature = "stream"))]
#[tokio::test]
async fn http3_clean_response_eof_keeps_the_upload_deadline() {
    use futures_util::{StreamExt, stream};
    use http_body_util::BodyExt;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;
    use tokio::sync::oneshot;

    let (reset, wait_reset) = oneshot::channel();
    let reset = Arc::new(Mutex::new(Some(reset)));
    let server = server::Http3::new().build(move |mut request| {
        let reset = reset.lock().unwrap().take().unwrap();
        async move {
            assert_eq!(
                request.frame().await.unwrap().unwrap().into_data().unwrap(),
                "prefix"
            );
            tokio::spawn(async move {
                let _ = reset.send(request.frame().await.transpose().map(|_| ()));
            });
            http::Response::default()
        }
    });
    let client = primp::Client::builder()
        .no_proxy()
        .http3_prior_knowledge()
        .danger_accept_invalid_certs(true)
        .build()
        .unwrap();
    let (upload_live, mut upload_dropped) = oneshot::channel::<()>();
    let body =
        stream::iter([Ok::<_, std::io::Error>("prefix")]).chain(stream::poll_fn(move |_| {
            let _keep_sender_alive = &upload_live;
            std::task::Poll::Pending
        }));
    let response = client
        .post(format!("https://{}/", server.addr()))
        .timeout(Duration::from_secs(1))
        .body(primp::Body::wrap_stream(body))
        .send()
        .await
        .unwrap();
    assert!(response.bytes().await.unwrap().is_empty());
    assert!(matches!(
        upload_dropped.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));

    let error = tokio::time::timeout(Duration::from_secs(3), wait_reset)
        .await
        .expect("upload must reset at the request deadline")
        .unwrap()
        .unwrap_err();
    assert!(
        matches!(
            error,
            h3::error::StreamError::RemoteTerminate {
                code: h3::error::Code::H3_REQUEST_CANCELLED,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(upload_dropped.await.is_err());
}

#[tokio::test]
async fn http3_rejects_a_matching_proxy_with_either_version_selection() {
    use http::header::{LOCATION, PROXY_AUTHORIZATION};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let server = server::Http3::new().build(|req| async move {
        assert!(!req.headers().contains_key(PROXY_AUTHORIZATION));
        match req.uri().path() {
            "/direct" => http::Response::default(),
            "/redirect" => http::Response::builder()
                .status(302)
                .header(LOCATION, "/via-proxy")
                .body(primp::Body::default())
                .unwrap(),
            path => panic!("unexpected direct request to {path}"),
        }
    });
    let matches = Arc::new(AtomicUsize::new(0));
    for prior_knowledge in [false, true] {
        let matches = matches.clone();
        let builder = primp::Client::builder().proxy(primp::Proxy::custom(move |url| {
            matches.fetch_add(1, Ordering::SeqCst);
            (url.path() == "/via-proxy").then_some("http://127.0.0.1:1")
        }));
        let builder = if prior_knowledge {
            builder.http3_prior_knowledge()
        } else {
            builder
        };
        let client = builder
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        for path in ["/direct", "/via-proxy", "/redirect"] {
            let request = client.get(format!("https://{}{path}", server.addr()));
            let request = if prior_knowledge {
                request
            } else {
                request.version(http::Version::HTTP_3)
            };
            let result = request
                .header(PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
                .send()
                .await;
            if path == "/direct" {
                assert_eq!(result.unwrap().version(), http::Version::HTTP_3);
            } else {
                let error = result.unwrap_err();
                assert!(error.is_builder(), "{path}: {error:?}");
            }
        }
    }
    assert_eq!(matches.load(Ordering::SeqCst), 8);
}

#[cfg(unix)]
#[tokio::test]
async fn http3_rejects_unix_socket_transport() {
    let client = primp::Client::builder()
        .no_proxy()
        .unix_socket("unused.sock")
        .timeout(std::time::Duration::from_secs(1))
        .build()
        .unwrap();
    let error = client
        .get("https://127.0.0.1:1/")
        .version(http::Version::HTTP_3)
        .send()
        .await
        .unwrap_err();
    assert!(error.is_builder(), "{error:?}");
}
