// Regression tests for SOCKS proxies with IPv6 destinations (F8).
//
// Background: socks4/socks5 LOCAL-DNS mode resolved IPv6 targets to a
// bracket-wrapped literal (`[::1]`) and passed that into hyper-util's socks
// services, which read `Uri::host()` (brackets kept) and fell into the DOMAIN
// path — the proxy received `"[::1]"` as a hostname and DNS-failed the
// tunnel. The handshake is now primp-owned: IPv6 goes out as SOCKS5 ATYP=4
// (native 16-byte address) and SOCKS4 (which cannot carry IPv6) fails with a
// clean error before any request bytes are sent.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Resolves every name to `::1:80`.
struct V6Resolver;

impl primp::dns::Resolve for V6Resolver {
    fn resolve(&self, _name: primp::dns::Name) -> primp::dns::Resolving {
        Box::pin(async move {
            let addrs: primp::dns::Addrs =
                Box::new([SocketAddr::from(([0, 0, 0, 0, 0, 0, 0, 1], 80))].into_iter());
            Ok(addrs)
        })
    }
}

/// SOCKS5 no-auth server: replies to the greeting, records the CONNECT
/// request bytes, replies success, then closes.
async fn spawn_record_socks5() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded2 = recorded.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let n = sock.read(&mut buf).await.unwrap();
        assert!(
            buf[0] == 5 && n >= 2,
            "expected SOCKS5 greeting, got {buf:02x?}"
        );
        sock.write_all(&[0x05, 0x00]).await.unwrap();
        let n = sock.read(&mut buf).await.unwrap();
        recorded2.lock().unwrap().extend_from_slice(&buf[..n]);
        sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        let mut b = [0u8; 256];
        let _ = sock.read(&mut b).await;
    });
    (addr, recorded)
}

/// SOCKS4 server: records whatever arrives, closes without replying.
async fn spawn_record_socks4() -> (SocketAddr, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded2 = recorded.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        match tokio::time::timeout(std::time::Duration::from_secs(3), sock.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => recorded2.lock().unwrap().extend_from_slice(&buf[..n]),
            _ => {}
        }
    });
    (addr, recorded)
}

const V6_BYTES: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

#[tokio::test]
async fn socks_proxy_rejects_incompatible_source_family_before_dialing() {
    for http2 in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let builder = primp::Client::builder()
            .local_address(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST))
            .proxy(primp::Proxy::all(format!("socks5h://{addr}")).unwrap())
            .timeout(std::time::Duration::from_secs(2));
        let client = if http2 {
            builder.http2_prior_knowledge()
        } else {
            builder.http1_only()
        }
        .build()
        .unwrap();

        let err = tokio::select! {
            biased;
            accepted = listener.accept() => panic!("SOCKS TCP dialed despite incompatible source: {accepted:?}"),
            result = client.get("https://target.invalid/").send() => result.unwrap_err(),
        };
        assert!(!err.is_timeout(), "expected immediate rejection: {err:?}");
        assert!(
            !err.is_dns(),
            "SOCKS5h must not resolve the target locally: {err:?}"
        );
    }
}

/// socks5 (LOCAL-DNS): a resolved IPv6 target must reach the proxy as a
/// native IPv6 address (ATYP=0x04), never as a bracketed DOMAIN name.
#[tokio::test]
async fn socks5_local_dns_ipv6_sends_atyp4() {
    let (addr, recorded) = spawn_record_socks5().await;
    let client = primp::Client::builder()
        .proxy(primp::Proxy::all(format!("socks5://{addr}")).unwrap())
        .dns_resolver(V6Resolver)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let _ = client.get("http://ipv6-target.invalid/").send().await;

    let bytes = recorded.lock().unwrap().clone();
    // VER CMD RSV ATYP ADDR[16] PORT[2]
    assert_eq!(
        &bytes[..4],
        &[0x05, 0x01, 0x00, 0x04],
        "CONNECT request must be ATYP=IPv6, got {bytes:02x?}"
    );
    assert_eq!(
        &bytes[4..20],
        &V6_BYTES,
        "expected ::1 address, got {bytes:02x?}"
    );
}

/// socks5h (remote DNS) with an IPv6-literal request URL: the bracket-stripped
/// literal must go out as ATYP=0x04, not as a DOMAIN.
#[tokio::test]
async fn socks5h_ipv6_literal_sends_atyp4() {
    let (addr, recorded) = spawn_record_socks5().await;
    let client = primp::Client::builder()
        .proxy(primp::Proxy::all(format!("socks5h://{addr}")).unwrap())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let _ = client.get("http://[::1]:80/").send().await;

    let bytes = recorded.lock().unwrap().clone();
    assert_eq!(
        &bytes[..4],
        &[0x05, 0x01, 0x00, 0x04],
        "CONNECT request must be ATYP=IPv6, got {bytes:02x?}"
    );
    assert_eq!(
        &bytes[4..20],
        &V6_BYTES,
        "expected ::1 address, got {bytes:02x?}"
    );
}

/// socks4 with an IPv6 destination is a protocol limitation: it must fail
/// with a clean error before any request bytes reach the proxy.
#[tokio::test]
async fn socks4_ipv6_is_a_clean_error() {
    let (addr, recorded) = spawn_record_socks4().await;
    let client = primp::Client::builder()
        .proxy(primp::Proxy::all(format!("socks4://{addr}")).unwrap())
        .dns_resolver(V6Resolver)
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let err = client
        .get("http://ipv6-target.invalid/")
        .send()
        .await
        .unwrap_err();

    let msg = format!("{:?}", err);
    assert!(
        msg.contains("IPv6"),
        "socks4 + IPv6 must fail with a clear IPv6 error, got: {msg}"
    );

    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let bytes = recorded.lock().unwrap().clone();
    assert!(
        bytes.is_empty(),
        "no SOCKS4 request bytes may be sent for an IPv6 destination, got {bytes:02x?}"
    );
}

#[tokio::test]
async fn socks4a_sends_complete_hostname_frame() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = primp::Client::builder()
        .proxy(
            primp::Proxy::all(format!(
                "socks4a://alice@{}",
                listener.local_addr().unwrap()
            ))
            .unwrap(),
        )
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let request = tokio::spawn(client.get("http://local.test/").send());
    let (mut conn, _) = tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let expected = b"\x04\x01\x00\x50\x00\x00\x00\x01alice\x00local.test\x00";
    let mut frame = [0; 25];
    conn.read_exact(&mut frame).await.unwrap();
    assert_eq!(&frame, expected);
    drop(conn);
    assert!(request.await.unwrap().is_err());
}

#[tokio::test]
async fn socks4_rejects_nul_in_userid_before_dialing() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = primp::Proxy::all(format!("socks4://{}", listener.local_addr().unwrap()))
        .unwrap()
        .basic_auth("alice\0", "");
    let client = primp::Client::builder()
        .proxy(proxy)
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let err = tokio::select! {
        biased;
        _ = listener.accept() => panic!("invalid user ID reached the proxy"),
        result = client.get("http://127.0.0.1/").send() => result.unwrap_err(),
    };
    assert!(!err.is_timeout(), "{err:?}");
}

/// SOCKS4 with a configured username must send it as the userid field
/// (offset 8, NUL-terminated); the password has no SOCKS4 field and is
/// deliberately not sent.
#[tokio::test]
async fn socks4_sends_username_as_userid() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let recorded2 = recorded.clone();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 512];
        let n = sock.read(&mut buf).await.unwrap_or(0);
        recorded2.lock().unwrap().extend_from_slice(&buf[..n]);
        let _ = sock.write_all(&[0x00, 0x5A, 0, 0, 127, 0, 0, 1]).await;
        let mut b = [0u8; 64];
        let _ = sock.read(&mut b).await;
    });

    let client = primp::Client::builder()
        .proxy(primp::Proxy::all(format!("socks4://alice@{}", addr)).unwrap())
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let _ = client.get("http://127.0.0.1:80/").send().await;

    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let bytes = recorded.lock().unwrap().clone();
    assert!(
        bytes.len() >= 14,
        "expected SOCKS4 request with userid, got {bytes:02x?}"
    );
    assert_eq!(bytes[0], 0x04);
    assert_eq!(bytes[1], 0x01);
    assert_eq!(&bytes[8..13], b"alice", "userid field must carry username");
    assert_eq!(bytes[13], 0);
}

/// SOCKS4 with a password but no username has no wire field for the
/// password: primp must fail fast instead of silently dropping it.
#[tokio::test]
async fn socks4_password_only_auth_fails() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepted = Arc::new(Mutex::new(false));
    let accepted2 = accepted.clone();
    tokio::spawn(async move {
        if let Ok((_, _)) = listener.accept().await {
            *accepted2.lock().unwrap() = true;
        }
    });

    let client = primp::Client::builder()
        .proxy(
            primp::Proxy::all(format!("socks4://127.0.0.1:{}", addr.port()))
                .unwrap()
                .basic_auth("", "secret"),
        )
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();

    let err = client.get("http://127.0.0.1:80/").send().await.unwrap_err();
    let msg = format!("{err:?}");
    assert!(
        !msg.is_empty(),
        "password-only socks4 auth must error, got success"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert!(
        !*accepted.lock().unwrap(),
        "password-only socks4 auth must fail before dialing"
    );
}

#[tokio::test]
async fn socks4_mixed_dns_skips_ipv6_and_preserves_proxy_rejection() {
    struct MixedResolver;
    impl primp::dns::Resolve for MixedResolver {
        fn resolve(&self, _: primp::dns::Name) -> primp::dns::Resolving {
            Box::pin(async {
                let addresses = ["127.0.0.1:80".parse().unwrap(), "[::1]:80".parse().unwrap()];
                Ok(Box::new(addresses.into_iter()) as primp::dns::Addrs)
            })
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let client = primp::Client::builder()
        .proxy(primp::Proxy::all(format!("socks4://{}", listener.local_addr().unwrap())).unwrap())
        .dns_resolver(MixedResolver)
        .timeout(std::time::Duration::from_secs(3))
        .build()
        .unwrap();
    let request = tokio::spawn(client.get("http://mixed.test/").send());
    let (mut conn, _) = tokio::time::timeout(std::time::Duration::from_secs(3), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let mut frame = [0; 9];
    conn.read_exact(&mut frame).await.unwrap();
    assert_eq!(frame, [4, 1, 0, 80, 127, 0, 0, 1, 0]);
    conn.write_all(&[0, 91, 0, 0, 0, 0, 0, 0]).await.unwrap();
    let err = request.await.unwrap().unwrap_err();
    assert!(format!("{err:?}").contains("status 91"), "{err:?}");
    assert!(futures_util::FutureExt::now_or_never(listener.accept()).is_none());
}
