#![cfg(feature = "cdp")]

mod support;

use primp::Client;
use support::server;

static BROWSER_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test]
async fn browser_client_renders_javascript() {
    let _guard = BROWSER_LOCK.lock().await;
    let server = server::http(move |_req| async move {
        http::Response::builder()
            .header("content-type", "text/html")
            .body(primp::Body::from(
                "<!DOCTYPE html><!--before--><html><body><div id=\"app\"></div><script>document.getElementById('app').textContent = 'from-browser';</script></body></html><!--after-->",
            ))
            .unwrap()
    });
    let client = Client::builder().cdp(true).build().unwrap();
    let html = client
        .get(format!("http://{}/", server.addr()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert!(html.starts_with("<!DOCTYPE html><!--before--><html>"));
    assert!(html.contains("<div id=\"app\">from-browser</div>"));
    assert!(html.ends_with("</html><!--after-->"));
}

#[tokio::test]
async fn browser_client_propagates_headers_and_cookies() {
    let _guard = BROWSER_LOCK.lock().await;
    use std::sync::{Arc, Mutex};

    let seen = Arc::new(Mutex::new(Vec::new()));
    let seen_server = seen.clone();
    let server = server::http(move |req| {
        let seen = seen_server.clone();
        async move {
            seen.lock().unwrap().push(req.headers().clone());
            http::Response::builder()
                .header("content-type", "text/html")
                .body(primp::Body::from("<html><body>ok</body></html>"))
                .unwrap()
        }
    });

    let url = format!("http://{}/", server.addr());
    let jar = Arc::new(primp::cookie::Jar::default());
    jar.add_cookie_str("session=abc; Path=/", &url.parse().unwrap());
    let mut headers = primp::header::HeaderMap::new();
    headers.insert("x-test", "yes".parse().unwrap());
    let client = Client::builder()
        .cdp(true)
        .default_headers(headers)
        .cookie_provider(jar)
        .build()
        .unwrap();

    let html = client.get(&url).send().await.unwrap().text().await.unwrap();
    assert!(html.contains("ok"));

    let requests = seen.lock().unwrap();
    assert!(requests
        .iter()
        .any(|h| h.get("x-test").is_some_and(|v| v == "yes")));
    assert!(requests.iter().any(|h| {
        h.get("cookie")
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("session=abc"))
    }));
}

#[tokio::test]
async fn browser_client_runs_parallel_requests_in_tabs() {
    let _guard = BROWSER_LOCK.lock().await;
    let server = server::http(move |_req| async move {
        http::Response::builder()
            .header("content-type", "text/html")
            .body(primp::Body::from(
                "<html><body><script>document.body.textContent = 'parallel';</script></body></html>",
            ))
            .unwrap()
    });
    let client = Client::builder().cdp(true).build().unwrap();
    let url = format!("http://{}/", server.addr());
    let (a, b) = tokio::join!(client.get(&url).send(), client.get(&url).send());
    assert!(a.unwrap().text().await.unwrap().contains("parallel"));
    assert!(b.unwrap().text().await.unwrap().contains("parallel"));
}

#[tokio::test]
async fn browser_client_follows_redirects() {
    let _guard = BROWSER_LOCK.lock().await;
    let server = server::http(move |req| async move {
        match req.uri().path() {
            "/start" => http::Response::builder()
                .status(302)
                .header("location", "/final")
                .header("x-response-source", "redirect")
                .body(primp::Body::from("redirect"))
                .unwrap(),
            "/final" => http::Response::builder()
                .status(202)
                .header("content-type", "text/html")
                .header("x-response-source", "document")
                .body(primp::Body::from(
                    "<html><body><div id=\"app\"></div><script src=\"/app.js\"></script></body></html>",
                ))
                .unwrap(),
            "/app.js" => http::Response::builder()
                .header("content-type", "application/javascript")
                .header("x-response-source", "script")
                .body(primp::Body::from(
                    "document.getElementById('app').textContent = 'final';",
                ))
                .unwrap(),
            _ => http::Response::builder()
                .status(404)
                .body(primp::Body::from("not found"))
                .unwrap(),
        }
    });
    let client = Client::builder().cdp(true).build().unwrap();
    let response = client
        .get(format!("http://{}/start", server.addr()))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 202);
    assert_eq!(response.headers()["x-response-source"], "document");
    assert!(response
        .text()
        .await
        .unwrap()
        .contains("<div id=\"app\">final</div>"));
}
