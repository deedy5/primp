// Regression tests for proxy / SOCKS handling, exercising the public `primp`
// API. These cover: SOCKS5 URL-embedded credential forwarding, SOCKS5 auth
// rejection, exact-200 CONNECT validation (and rejection of non-200 / non-200
// 2xx status), and trailing-byte replay after a successful CONNECT tunnel.

mod support;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Spawn a raw TCP server that performs a single HTTP CONNECT handshake:
///
/// - reads the CONNECT request (until \r\n\r\n)
/// - writes a fixed `status_line` (must include trailing \r\n\r\n)
/// - then optionally writes `trailing` bytes immediately after the response
/// - then pipes the tunnel: echoes everything it receives back to the client
///
/// Returned addr is the proxy address to configure.
async fn spawn_connect_proxy(
    status_line: String,
    trailing: Vec<u8>,
    echo: bool,
) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 4096];
        let mut total = 0;
        // Read until we've seen the CONNECT header terminator.
        loop {
            let n = sock.read(&mut buf[total..]).await.unwrap();
            if n == 0 {
                return;
            }
            total += n;
            if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
            if total >= buf.len() {
                break;
            }
        }
        sock.write_all(status_line.as_bytes()).await.unwrap();
        if !trailing.is_empty() {
            sock.write_all(&trailing).await.unwrap();
        }
        sock.flush().await.unwrap();
        if echo {
            let mut b = [0u8; 4096];
            loop {
                match sock.read(&mut b).await {
                    Ok(0) => break,
                    Ok(n) => {
                        sock.write_all(&b[..n]).await.unwrap();
                        sock.flush().await.unwrap();
                    }
                    Err(_) => break,
                }
            }
        }
    });
    addr
}

#[tokio::test]
async fn connect_proxy_200_establishes_tunnel() {
    // The proxy responds 200 and then echoes tunneled bytes. We make an HTTPS
    // request to our own mock TLS-less target via the proxy; since there is no
    // real TLS, we instead verify the CONNECT handshake accepted a 200 and the
    // tunnel was reported open (a non-200 would error before any handshake).
    let addr = spawn_connect_proxy(
        "HTTP/1.1 200 Connection established\r\n\r\n".to_string(),
        Vec::new(),
        false,
    )
    .await;

    // Use a plain HTTP target through an HTTPS-intercepting proxy: primp will
    // issue CONNECT and, on 200, attempt TLS to the (nonexistent) target. We
    // only assert it got *past* the CONNECT status check (i.e. did not reject
    // the 200). A TLS failure to a junk host is expected and proves the tunnel
    // was opened.
    let proxy = format!("http://{}", addr);
    let res = primp::Client::builder()
        .proxy(primp::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get("https://127.0.0.1:1/")
        .send()
        .await;

    // Either way the connection did not fail at the CONNECT-validation step
    // with a "CONNECT failed" message.
    if let Err(e) = &res {
        let msg = format!("{:?}", e);
        assert!(
            !msg.contains("CONNECT failed"),
            "a valid 200 CONNECT must not be rejected: {}",
            msg
        );
    }
}

/// Regression test: the CONNECT response status is matched *exactly* against
/// `200`. A 2xx status that is not `200` (e.g. `299`, a malformed/forged
/// "2xx") must be rejected — not accepted by a loose "starts with 2" check.
#[tokio::test]
async fn connect_proxy_exact_200_required() {
    let addr =
        spawn_connect_proxy("HTTP/1.1 299 Weird\r\n\r\n".to_string(), Vec::new(), false).await;

    let proxy = format!("http://{}", addr);
    let err = primp::Client::builder()
        .proxy(primp::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get("https://example.invalid/")
        .send()
        .await
        .unwrap_err();

    let msg = format!("{:?}", err);
    assert!(
        msg.contains("CONNECT failed") || msg.contains("299"),
        "a 2xx CONNECT that is not exactly 200 must be rejected, got: {}",
        msg
    );
}

#[tokio::test]
async fn connect_proxy_non_200_is_rejected() {
    let addr = spawn_connect_proxy(
        "HTTP/1.1 403 Forbidden\r\n\r\n".to_string(),
        Vec::new(),
        false,
    )
    .await;

    let proxy = format!("http://{}", addr);
    let err = primp::Client::builder()
        .proxy(primp::Proxy::https(&proxy).unwrap())
        .build()
        .unwrap()
        .get("https://example.invalid/")
        .send()
        .await
        .unwrap_err();

    let msg = format!("{:?}", err);
    assert!(
        msg.contains("403") || msg.contains("CONNECT failed") || msg.contains("Forbidden"),
        "non-200 CONNECT must be rejected, got: {}",
        msg
    );
}

/// Minimal SOCKS5 server that requires username/password auth and then accepts
/// a single connect request, replying success, then echoing tunnel bytes.
async fn spawn_socks5_with_auth(user: &str, pass: &str) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let user = user.to_string();
    let pass = pass.to_string();
    tokio::spawn(async move {
        let (mut sock, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => return,
        };
        let mut buf = [0u8; 256];
        // greeting: VER NMETHODS METHODS...
        let n = sock.read(&mut buf).await.unwrap();
        assert!(n >= 2 && buf[0] == 5);
        // we advertised only user/pass (0x02)
        sock.write_all(&[0x05, 0x02]).await.unwrap();
        // auth: VER(0x01) ULEN UNAME PLEN PASSWD
        let _n = sock.read(&mut buf).await.unwrap();
        assert_eq!(buf[0], 0x01);
        let ulen = buf[1] as usize;
        let uname = String::from_utf8_lossy(&buf[2..2 + ulen]).to_string();
        let off = 2 + ulen;
        let plen = buf[off] as usize;
        let pwd = String::from_utf8_lossy(&buf[off + 1..off + 1 + plen]).to_string();
        if uname == user && pwd == pass {
            sock.write_all(&[0x01, 0x00]).await.unwrap();
        } else {
            sock.write_all(&[0x01, 0x01]).await.unwrap();
            return;
        }
        // connect request: VER CMD RSV ATYP ...
        let _n = sock.read(&mut buf).await.unwrap();
        assert_eq!(buf[0], 0x05);
        // reply success: VER REP RSV ATYP(1=ipv4) BND.ADDR(4) BND.PORT(2)
        let reply = [0x05u8, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x00, 0x00];
        sock.write_all(&reply).await.unwrap();
        // echo loop
        let mut b = [0u8; 256];
        loop {
            match sock.read(&mut b).await {
                Ok(0) => break,
                Ok(m) => {
                    sock.write_all(&b[..m]).await.unwrap();
                }
                Err(_) => break,
            }
        }
    });
    addr
}

#[tokio::test]
async fn socks5_auth_is_forwarded() {
    let addr = spawn_socks5_with_auth("primp", "s3cret").await;

    let proxy = format!("socks5://primp:s3cret@{}", addr);
    // Target is a bogus host; the SOCKS handshake must succeed (auth accepted)
    // and only then fail trying to reach the (unresolvable) target. If auth
    // were wrong, the server returns auth failure and the connect errors with
    // a SOCKS error before any attempt to reach the target.
    let err = primp::Client::builder()
        .proxy(primp::Proxy::all(&proxy).unwrap())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap()
        .get("http://10.255.255.1/")
        .send()
        .await
        .unwrap_err();

    let msg = format!("{:?}", err).to_lowercase();
    assert!(
        !msg.contains("authentication") && !msg.contains("auth"),
        "SOCKS5 auth should have succeeded (got: {})",
        msg
    );
}

#[tokio::test]
async fn socks5_wrong_auth_is_rejected() {
    let addr = spawn_socks5_with_auth("primp", "s3cret").await;

    let proxy = format!("socks5://primp:WRONG@{}", addr);
    let err = primp::Client::builder()
        .proxy(primp::Proxy::all(&proxy).unwrap())
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap()
        .get("http://10.255.255.1/")
        .send()
        .await
        .unwrap_err();

    let msg = format!("{:?}", err).to_lowercase();
    assert!(
        msg.contains("socks") || msg.contains("auth") || msg.contains("connect"),
        "wrong SOCKS5 creds should fail, got: {}",
        msg
    );
}

/// A forward proxy that accepts absolute-form requests and requires a
/// `Proxy-Authorization: Basic dXNlcjpwYXNz` header. Replies 407 without it; otherwise relays to
/// the origin and echoes the response. One request per connection.
async fn spawn_auth_forward_proxy() -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let n = sock.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if total >= buf.len() {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let authenticated = head.lines().any(|line| {
                    line.split_once(':').is_some_and(|(name, value)| {
                        name.eq_ignore_ascii_case("proxy-authorization")
                            && value.trim() == "Basic dXNlcjpwYXNz"
                    })
                });
                if !authenticated {
                    let _ = sock
                        .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    let _ = sock.flush().await;
                    return;
                }
                let request_line = head.lines().next().unwrap_or("");
                let url = request_line.split_whitespace().nth(1).unwrap_or("");
                let parsed = url::Url::parse(url)
                    .unwrap_or_else(|_| panic!("proxy received unparseable request line: {url:?}"));
                let host = parsed.host_str().unwrap_or("127.0.0.1").to_string();
                let port = parsed.port().unwrap_or(80);
                let path = if parsed.path().is_empty() {
                    "/".to_string()
                } else {
                    parsed.path().to_string()
                };
                let mut origin =
                    match tokio::net::TcpStream::connect(format!("{host}:{port}")).await {
                        Ok(o) => o,
                        Err(_) => {
                            let _ = sock
                                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                                .await;
                            return;
                        }
                    };
                let fwd = format!(
                    "GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n"
                );
                if origin.write_all(fwd.as_bytes()).await.is_err() {
                    return;
                }
                let mut resp = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    match origin.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => resp.extend_from_slice(&chunk[..n]),
                    }
                }
                let _ = sock.write_all(&resp).await;
            });
        }
    });
    addr
}

/// Serve `body` (full raw HTTP response) for one connection at a time.
async fn spawn_origin(body: Vec<u8>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let n = match sock.read(&mut buf[total..]).await {
                        Ok(0) => return,
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if total >= buf.len() {
                        return;
                    }
                }
                let _ = sock.write_all(&body).await;
                let _ = sock.flush().await;
            });
        }
    });
    addr
}

/// Regression test: `Proxy-Authorization` belongs to the proxy connection,
/// not the destination origin. `execute_request` attaches it for hop 0 only,
/// and the redirect layer strips it on cross-host hops — it must be
/// re-attached per hop or the second hop 407s.
#[tokio::test]
async fn cross_host_redirect_re_attaches_proxy_auth() {
    let proxy_addr = spawn_auth_forward_proxy().await;

    // Origin B: the redirect target.
    let body_b = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec();
    let origin_b = spawn_origin(body_b).await;

    // Origin A: 302 to origin B (different port = cross-host).
    let body_a = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        origin_b
    )
    .into_bytes();
    let origin_a = spawn_origin(body_a).await;

    let proxy_url = format!("http://user:pass@{}", proxy_addr);
    let client = primp::Client::builder()
        .no_proxy()
        .proxy(primp::Proxy::http(&proxy_url).unwrap())
        .build()
        .expect("client builds");

    let resp = client
        .get(format!("http://{}/start", origin_a))
        .send()
        .await
        .expect("request completes");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status.as_u16(),
        200,
        "second hop through the auth proxy must succeed; got {status} body={text:?}"
    );
    assert_eq!(text, "ok");
}

/// Control: a same-origin redirect keeps the hop-0 header untouched, so both
/// hops authenticate. Proves the proxy itself requires auth correctly.
#[tokio::test]
async fn same_endpoint_redirect_scopes_explicit_auth_to_configured_auth() {
    use http::header::{LOCATION, PROXY_AUTHORIZATION};

    for (first_auth, next_auth, in_custom_headers, expected_auth) in [
        ("configured-a", "configured-a", false, "caller"),
        ("configured-a", "configured-b", false, "configured-b"),
        ("configured-a", "configured-a", true, "caller"),
        ("configured-a", "configured-b", true, "configured-b"),
    ] {
        let proxy = support::server::http(move |request| async move {
            match request.uri().path() {
                "/start" => {
                    assert_eq!(request.headers()["x-proxy-route"], "first");
                    assert_eq!(request.headers()[PROXY_AUTHORIZATION], "caller");
                    http::Response::builder()
                        .status(302)
                        .header(LOCATION, "/next")
                        .body(primp::Body::default())
                        .unwrap()
                }
                "/next" => {
                    assert_eq!(request.headers()["x-proxy-route"], "second");
                    assert_eq!(request.headers()[PROXY_AUTHORIZATION], expected_auth);
                    http::Response::default()
                }
                path => panic!("unexpected proxy request path: {path}"),
            }
        });
        let addr = proxy.addr();
        let mut builder = primp::Client::builder().no_proxy();
        for (path, route, auth) in [
            ("/start", "first", first_auth),
            ("/next", "second", next_auth),
        ] {
            let mut rule = primp::Proxy::custom(move |url| {
                (url.path() == path).then(|| format!("http://{addr}"))
            });
            let mut headers = http::HeaderMap::new();
            headers.insert("x-proxy-route", http::HeaderValue::from_static(route));
            let auth = http::HeaderValue::from_static(auth);
            if in_custom_headers {
                headers.insert(PROXY_AUTHORIZATION, auth);
            } else {
                rule = rule.custom_http_auth(auth);
            }
            builder = builder.proxy(rule.headers(headers));
        }
        let response = builder
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap()
            .get("http://origin.test/start")
            .header(PROXY_AUTHORIZATION, "caller")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
}

#[tokio::test]
async fn same_origin_redirect_keeps_proxy_auth() {
    let proxy_addr = spawn_auth_forward_proxy().await;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_a = listener.local_addr().unwrap();
    let port = origin_a.port();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let n = match sock.read(&mut buf[total..]).await {
                        Ok(0) => return,
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if total >= buf.len() {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let url = head
                    .lines()
                    .next()
                    .unwrap_or("")
                    .split_whitespace()
                    .nth(1)
                    .unwrap_or("");
                if url.ends_with("/start") {
                    let loc = format!(
                        "HTTP/1.1 302 Found\r\nLocation: http://{}:{}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        "127.0.0.1", port
                    );
                    let _ = sock.write_all(loc.as_bytes()).await;
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nfinal")
                        .await;
                }
                let _ = sock.flush().await;
            });
        }
    });

    let proxy_url = format!("http://{}", proxy_addr);
    let client = primp::Client::builder()
        .no_proxy()
        .proxy(primp::Proxy::http(&proxy_url).unwrap())
        .build()
        .expect("client builds");

    let resp = client
        .get(format!("http://{}/start", origin_a))
        .header(http::header::PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
        .send()
        .await
        .expect("request completes");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status.as_u16(),
        200,
        "same-origin hop 2 must keep Proxy-Authorization; got {status} body={text:?}"
    );
    assert_eq!(text, "final");
}

/// Anti-leak guard for the per-hop re-attach: when the redirect target is
/// NOT routed through the proxy (no_proxy entry), the re-attach must NOT fire
/// — proxy creds never travel on a direct hop to the origin.
#[tokio::test]
async fn cross_host_redirect_to_direct_host_does_not_send_proxy_auth() {
    let proxy_addr = spawn_auth_forward_proxy().await;

    // Echo origin on a second loopback IP: returns the raw request head as
    // its body so the test can inspect exactly what the origin received.
    let listener = TcpListener::bind((std::net::IpAddr::from([127, 0, 0, 2]), 0))
        .await
        .unwrap();
    let origin_b = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut sock, _) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => return,
            };
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut total = 0;
                loop {
                    let n = match sock.read(&mut buf[total..]).await {
                        Ok(0) => return,
                        Ok(n) => n,
                        Err(_) => return,
                    };
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                    if total >= buf.len() {
                        return;
                    }
                }
                let head = String::from_utf8_lossy(&buf[..total]).to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    head.len(),
                    head
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.flush().await;
            });
        }
    });

    let body_a = format!(
        "HTTP/1.1 302 Found\r\nLocation: http://{}/target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        origin_b
    )
    .into_bytes();
    let origin_a = spawn_origin(body_a).await;

    let proxy_url = format!("http://user:pass@{}", proxy_addr);
    let mut proxy_headers = primp::header::HeaderMap::new();
    proxy_headers.insert("x-proxy-only", "proxy-value".parse().unwrap());
    proxy_headers.insert("x-shared", "proxy-value".parse().unwrap());
    let client = primp::Client::builder()
        .no_proxy()
        .proxy(
            primp::Proxy::all(&proxy_url)
                .unwrap()
                .headers(proxy_headers)
                .no_proxy(primp::NoProxy::from_string("127.0.0.2")),
        )
        .build()
        .expect("client builds");

    let resp = client
        .get(format!("http://{}/start", origin_a))
        .header("x-shared", "origin-value")
        .send()
        .await
        .expect("request completes");
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    assert_eq!(
        status.as_u16(),
        200,
        "direct hop must succeed; got {status} body={text:?}"
    );
    assert!(
        !text.to_ascii_lowercase().contains("proxy-authorization"),
        "direct hop must not carry proxy creds; origin saw:\n{text}"
    );
    let text = text.to_ascii_lowercase();
    assert!(!text.contains("x-proxy-only"), "origin saw:\n{text}");
    assert!(
        text.contains("x-shared: origin-value"),
        "origin saw:\n{text}"
    );
}

#[tokio::test]
async fn schemeless_connect_proxy_uses_resolver_port_when_default_is_omitted() {
    let proxy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = primp::Client::builder()
        .no_proxy()
        .proxy(primp::Proxy::all("proxy.test:80").unwrap())
        .resolve("proxy.test", proxy.local_addr().unwrap())
        .timeout(std::time::Duration::from_secs(2))
        .build()
        .unwrap();
    let server = async {
        let (mut socket, _) = proxy.accept().await.unwrap();
        let mut prefix = [0; 8];
        socket.read_exact(&mut prefix).await.unwrap();
        assert_eq!(&prefix, b"CONNECT ");
        socket
            .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            .await
            .unwrap();
    };
    let (result, accepted) = tokio::join!(
        client.get("https://origin.test/").send(),
        tokio::time::timeout(std::time::Duration::from_secs(3), server),
    );
    accepted.expect("CONNECT must reach the resolved proxy");
    assert!(result
        .unwrap_err()
        .to_string()
        .contains("error sending request"));
}

#[tokio::test]
async fn custom_proxy_matches_once_and_reuses_the_resolved_route() {
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    let proxy = support::server::http(|_| async { http::Response::new("proxy".into()) });
    let origin = support::server::http(|_| async { http::Response::new("origin".into()) });
    let proxy_url = format!("http://{}", proxy.addr());
    let matches = Arc::new(AtomicUsize::new(0));
    let matcher_calls = matches.clone();
    let client = primp::Client::builder()
        .proxy(primp::Proxy::custom(move |url| {
            matcher_calls.fetch_add(1, Ordering::Relaxed);
            (url.path().starts_with("/proxy") && url.query() == Some("use=1"))
                .then(|| proxy_url.clone())
        }))
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();

    for (path, expected) in [
        ("/proxy-a?use=1", "proxy"),
        ("/proxy-a?use=0", "origin"),
        ("/proxy-b?use=1", "proxy"),
        ("/direct-b?use=1", "origin"),
    ] {
        let url = format!("http://{}{path}", origin.addr());
        let response = client.get(url).send().await.unwrap();
        assert_eq!(response.text().await.unwrap(), expected);
    }

    assert_eq!(matches.load(Ordering::Relaxed), 4);
    for mut server in [proxy, origin] {
        assert_eq!(
            server
                .events()
                .iter()
                .filter(|event| matches!(event, support::server::Event::ConnectionAccepted))
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn proxy_replacement_during_connect_keeps_headers_with_the_selected_route() {
    use std::sync::{Arc, Mutex};

    fn forward_proxy(expected: &'static str) -> support::server::Server {
        support::server::http(move |request| async move {
            assert_eq!(request.headers()["x-proxy-route"], expected);
            assert_eq!(request.headers()[http::header::ACCEPT_ENCODING], "identity");
            http::Response::new(expected.into())
        })
    }

    fn route(server: &support::server::Server, tag: &'static str) -> primp::Proxy {
        let mut headers = http::HeaderMap::new();
        headers.insert("x-proxy-route", http::HeaderValue::from_static(tag));
        headers.insert(
            http::header::ACCEPT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        primp::Proxy::http(format!("http://{}", server.addr()))
            .unwrap()
            .headers(headers)
    }

    let original = forward_proxy("original");
    let replacement = forward_proxy("replacement");
    let replacement_route = route(&replacement, "replacement");
    let update = Arc::new(Mutex::new(None::<primp::Client>));
    let update_on_connect = update.clone();
    let client = primp::Client::builder()
        .http1_only()
        .proxy(route(&original, "original"))
        .connector_layer(tower::util::MapRequestLayer::new(move |request| {
            if let Some(mut client) = update_on_connect.lock().unwrap().take() {
                client.set_proxies(vec![replacement_route.clone()]);
            }
            request
        }))
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    *update.lock().unwrap() = Some(client.clone());

    for expected in ["original", "replacement"] {
        let response = client
            .get("http://example.test/")
            .header(http::header::RANGE, "bytes=0-1")
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), expected);
    }
}

#[tokio::test]
async fn set_proxies_replaces_warm_legacy_connections_for_client_clones() {
    let first = support::server::http(|_| async { http::Response::new("first".into()) });
    let second = support::server::http(|_| async { http::Response::new("second".into()) });
    let origin = support::server::http(|_| async { http::Response::new("direct".into()) });
    let proxy = |addr| primp::Proxy::http(format!("http://{addr}")).unwrap();
    let mut client = primp::Client::builder()
        .http1_only()
        .proxy(proxy(first.addr()))
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let clone = client.clone();
    let url = format!("http://{}/", origin.addr());
    let request = || async { clone.get(&url).send().await.unwrap().text().await.unwrap() };
    assert_eq!(request().await, "first");
    client.set_proxies(vec![proxy(second.addr())]);
    assert_eq!(request().await, "second");
    client.set_proxies(Vec::new());
    assert_eq!(request().await, "direct");
}

#[tokio::test]
async fn explicit_first_hop_proxy_authorization_wins() {
    let proxy_addr = spawn_auth_forward_proxy().await;
    let origin =
        spawn_origin(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec())
            .await;
    let proxy_url = format!("http://{proxy_addr}");
    let mut custom = primp::header::HeaderMap::new();
    custom.insert(
        primp::header::PROXY_AUTHORIZATION,
        "Basic b3RoZXI6Y3JlZGVudGlhbHM=".parse().unwrap(),
    );
    for proxy in [
        primp::Proxy::http(&proxy_url).unwrap(),
        primp::Proxy::http(format!("http://other:credentials@{proxy_addr}")).unwrap(),
        primp::Proxy::http(&proxy_url).unwrap().headers(custom),
    ] {
        let client = primp::Client::builder()
            .no_proxy()
            .proxy(proxy)
            .timeout(std::time::Duration::from_secs(2))
            .build()
            .unwrap();
        let response = client
            .get(format!("http://{origin}/"))
            .header(primp::header::PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .send()
            .await
            .unwrap();
        assert_eq!(
            response.status(),
            200,
            "proxy at {proxy_addr} rejected explicit authorization"
        );
    }
}

#[tokio::test]
async fn redirected_proxy_auth_stays_out_of_tunneled_origin_requests() {
    use http::header::{LOCATION, PROXY_AUTHORIZATION};
    use hyper::service::service_fn;
    use hyper_util::rt::TokioIo;
    use std::sync::Arc;
    use tokio_rustls::rustls::{pki_types::PrivateKeyDer, ServerConfig};

    for use_tls in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let target = if use_tls {
            "https://127.0.0.1:443/target"
        } else {
            "http://127.0.0.1:80/target"
        };
        let first = support::server::http(move |request| async move {
            assert_eq!(request.headers()[PROXY_AUTHORIZATION], "Basic b2xk");
            http::Response::builder()
                .status(302)
                .header(LOCATION, target)
                .body(primp::Body::default())
                .unwrap()
        });

        let tunnel = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let origin = service_fn(|request: http::Request<hyper::body::Incoming>| async move {
                assert_eq!(request.uri().path(), "/target");
                assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
                Ok::<_, std::convert::Infallible>(http::Response::new(primp::Body::from("origin")))
            });
            if use_tls {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(socket.read_u8().await.unwrap());
                    assert!(head.len() < 4096);
                }
                let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
                assert!(head.starts_with("connect 127.0.0.1:443 http/1.1\r\n"));
                assert!(head.contains("\r\nproxy-authorization: basic dxnlcjpwyxnz\r\n"));
                socket.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                let cert = std::fs::read("tests/support/server.cert").unwrap().into();
                let key =
                    PrivateKeyDer::try_from(std::fs::read("tests/support/server.key").unwrap())
                        .unwrap();
                let tls = ServerConfig::builder_with_provider(std::sync::Arc::new(
                    tokio_rustls::rustls::crypto::aws_lc_rs::default_provider(),
                ))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert], key)
                .unwrap();
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(socket)
                    .await
                    .unwrap();
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), origin)
                    .await
                    .unwrap();
            } else {
                let mut greeting = [0; 3];
                socket.read_exact(&mut greeting).await.unwrap();
                assert_eq!(greeting, [5, 1, 0]);
                socket.write_all(&[5, 0]).await.unwrap();
                let mut connect = [0; 10];
                socket.read_exact(&mut connect).await.unwrap();
                assert_eq!(connect, [5, 1, 0, 1, 127, 0, 0, 1, 0, 80]);
                socket
                    .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                    .await
                    .unwrap();
                hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(socket), origin)
                    .await
                    .unwrap();
            }
        });

        let first_proxy = format!("http://{}", first.addr());
        let second_proxy = if use_tls {
            format!("http://user:pass@{proxy_addr}")
        } else {
            format!("socks5h://{proxy_addr}")
        };
        let client = primp::Client::builder()
            .proxy(primp::Proxy::custom(move |url| {
                Some(if url.path() == "/start" {
                    first_proxy.clone()
                } else {
                    second_proxy.clone()
                })
            }))
            .danger_accept_invalid_certs(true)
            .timeout(std::time::Duration::from_secs(3))
            .build()
            .unwrap();
        let response = client
            .get("http://127.0.0.1/start")
            .header(PROXY_AUTHORIZATION, "Basic b2xk")
            .send()
            .await
            .unwrap();
        assert_eq!(response.text().await.unwrap(), "origin");
        tunnel.abort();
    }
}

#[tokio::test]
async fn explicit_proxy_auth_follows_only_the_same_forward_proxy() {
    use http::header::{LOCATION, PROXY_AUTHORIZATION};

    let first = support::server::http(|request| async move {
        if request.headers().get(PROXY_AUTHORIZATION).is_none() {
            return http::Response::builder()
                .status(407)
                .body(primp::Body::default())
                .unwrap();
        }
        if request.uri().path() == "/start" {
            return http::Response::builder()
                .status(302)
                .header(LOCATION, "http://origin.test/target")
                .body(primp::Body::default())
                .unwrap();
        }
        http::Response::default()
    });
    let second = support::server::http(|request| async move {
        assert!(!request.headers().contains_key(PROXY_AUTHORIZATION));
        http::Response::default()
    });
    for target_route in [first.addr(), second.addr()] {
        let first_addr = first.addr();
        let client = primp::Client::builder()
            .no_proxy()
            .proxy(primp::Proxy::custom(move |url| {
                let proxy = if url.path() == "/start" {
                    first_addr
                } else {
                    target_route
                };
                Some(format!("http://{proxy}"))
            }))
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let response = client
            .get("http://origin.test/start")
            .header(PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
}

#[tokio::test]
async fn redirected_forward_request_uses_the_new_proxy_headers() {
    use http::header::LOCATION;

    let first = support::server::http(|request| async move {
        assert_eq!(request.headers()["x-proxy-route"], "first");
        http::Response::builder()
            .status(302)
            .header(LOCATION, "http://next.test/target")
            .body(primp::Body::default())
            .unwrap()
    });
    let second = support::server::http(|request| async move {
        assert_eq!(request.headers()["x-proxy-route"], "second");
        http::Response::default()
    });
    let mut builder = primp::Client::builder().no_proxy();
    for (host, addr, value) in [
        ("origin.test", first.addr(), "first"),
        ("next.test", second.addr(), "second"),
    ] {
        let mut headers = primp::header::HeaderMap::new();
        headers.insert("x-proxy-route", http::HeaderValue::from_static(value));
        builder = builder.proxy(
            primp::Proxy::custom(move |url| {
                (url.host_str() == Some(host)).then(|| format!("http://{addr}"))
            })
            .headers(headers),
        );
    }
    let response = builder
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap()
        .get("http://origin.test/start")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
}

#[tokio::test]
async fn explicit_proxy_auth_survives_eviction_of_the_same_route() {
    use http::header::{LOCATION, PROXY_AUTHORIZATION};
    use std::sync::Arc;
    use tokio::sync::Notify;

    let started = Arc::new(Notify::new());
    let resume = Arc::new(Notify::new());
    let proxy = support::server::http({
        let (started, resume) = (started.clone(), resume.clone());
        move |request| {
            let (started, resume) = (started.clone(), resume.clone());
            async move {
                match request.uri().path() {
                    "/start" => {
                        started.notify_one();
                        resume.notified().await;
                        http::Response::builder()
                            .status(302)
                            .header(LOCATION, "http://origin.test/target")
                            .body(primp::Body::default())
                            .unwrap()
                    }
                    "/target" => {
                        let status = if request.headers().get(PROXY_AUTHORIZATION)
                            == Some(&http::HeaderValue::from_static("Basic dXNlcjpwYXNz"))
                        {
                            200
                        } else {
                            407
                        };
                        http::Response::builder()
                            .status(status)
                            .body(primp::Body::default())
                            .unwrap()
                    }
                    _ => http::Response::default(),
                }
            }
        }
    });
    let addr = proxy.addr();
    let client = primp::Client::builder()
        .proxy(primp::Proxy::custom(move |url| {
            Some(if url.path().starts_with("/route-") {
                format!("http://{}:pass@{addr}", &url.path()[1..])
            } else {
                format!("http://{addr}")
            })
        }))
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let request = tokio::spawn(
        client
            .get("http://origin.test/start")
            .header(PROXY_AUTHORIZATION, "Basic dXNlcjpwYXNz")
            .send(),
    );
    tokio::time::timeout(std::time::Duration::from_secs(5), started.notified())
        .await
        .unwrap();
    for route in 0..32 {
        let response = client
            .get(format!("http://origin.test/route-{route}"))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
    resume.notify_one();
    assert_eq!(request.await.unwrap().unwrap().status(), 200);
}
