use std::error::Error;
use std::io;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(15);

// TLS failures are also connect errors. Only tolerate known network failures.
// badssl.com intermittently resets or drops connections, which surfaces as an
// io::Error (e.g. ConnectionReset) rather than a certificate problem. Walking
// the source chain lets tests ignore those transient network errors without
// masking real TLS verification failures.
fn network_failure(err: &(dyn Error + 'static)) -> bool {
    if let Some(io) = err.downcast_ref::<io::Error>() {
        if matches!(
            io.kind(),
            io::ErrorKind::ConnectionReset
                | io::ErrorKind::ConnectionRefused
                | io::ErrorKind::ConnectionAborted
                | io::ErrorKind::NetworkUnreachable
                | io::ErrorKind::HostUnreachable
                | io::ErrorKind::TimedOut
        ) {
            return true;
        }
        // io::Error::source skips the wrapped error itself.
        return io.get_ref().is_some_and(|inner| network_failure(inner));
    }
    err.source().is_some_and(network_failure)
}

// Request the host and verify the page title. If the remote test endpoint is
// unreachable (timeout, DNS, or connection reset), skip the assertion instead
// of failing: these tests target TLS verification behavior, and the remote
// service is not under our control.
async fn assert_title(builder: primp::ClientBuilder, host: &str) {
    let client = builder.no_proxy().build().unwrap();
    let result = async {
        client
            .get(format!("https://{host}/"))
            .timeout(TIMEOUT)
            .send()
            .await?
            .text()
            .await
    }
    .await;

    match result {
        Ok(text) => assert!(text.contains(&format!("<title>{host}</title>"))),
        Err(err) if err.is_timeout() || err.is_dns() || network_failure(&err) => {}
        Err(err) => panic!("{err:?}"),
    }
}

#[test]
fn distinguishes_resets_from_tls_errors() {
    assert!(network_failure(&io::Error::other(io::Error::from(
        io::ErrorKind::ConnectionReset
    ))));
    assert!(!network_failure(&io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid certificate"
    )));
}

#[tokio::test]
async fn test_badssl_modern() {
    assert_title(primp::Client::builder(), "mozilla-modern.badssl.com").await;
}

#[tokio::test]
async fn test_badssl_self_signed() {
    assert_title(
        primp::Client::builder().tls_danger_accept_invalid_certs(true),
        "self-signed.badssl.com",
    )
    .await;
}

#[tokio::test]
async fn test_badssl_wrong_host_hostname_skip_keeps_chain_verification() {
    // Hostname-skip must keep chain verification (wrong.host.badssl.com is
    // CA-signed); a regression built the verifier with an empty store.
    assert_title(
        primp::Client::builder().tls_danger_accept_invalid_hostnames(true),
        "wrong.host.badssl.com",
    )
    .await;
}

#[tokio::test]
async fn test_badssl_no_built_in_roots() {
    let result = primp::Client::builder()
        .tls_certs_only([])
        .no_proxy()
        .build()
        .unwrap()
        .get("https://mozilla-modern.badssl.com/")
        .timeout(TIMEOUT)
        .send()
        .await;

    assert!(result.is_err());
}

#[tokio::test]
async fn test_badssl_wrong_host() {
    // With hostname verification enabled (default), wrong host should fail.
    // A successful response means verification was skipped. Transient network
    // failures are ignored, matching the tolerance in `assert_title`.
    let result = primp::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .get("https://wrong.host.badssl.com/")
        .timeout(TIMEOUT)
        .send()
        .await;

    match result {
        Ok(_) => panic!("wrong host should fail hostname verification"),
        Err(err) if err.is_timeout() || err.is_dns() || network_failure(&err) => {}
        Err(_) => {}
    }

    // With hostname verification disabled, wrong host should succeed
    assert_title(
        primp::Client::builder()
            .tls_danger_accept_invalid_certs(true)
            .tls_danger_accept_invalid_hostnames(true),
        "wrong.host.badssl.com",
    )
    .await;
}
