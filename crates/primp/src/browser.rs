//! Optional browser requests through CDP, with JavaScript execution by the browser.

use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc, OnceLock,
};
use std::time::Duration;

#[derive(Default)]
pub(crate) struct BrowserSettings {
    pub proxy: Option<String>,
    pub headers: Vec<(String, String)>,
    pub cookies: Vec<(String, String)>,
    pub timeout: Option<Duration>,
}

pub(crate) struct BrowserResponse {
    pub body: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

#[derive(Clone, Default)]
pub(crate) struct Browser {
    inner: Arc<tokio::sync::OnceCell<zendriver::Browser>>,
    runtime: Arc<OnceLock<tokio::runtime::Handle>>,
    close_started: Arc<AtomicBool>,
}

impl Browser {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) async fn close(&self) {
        if self.close_started.swap(true, Ordering::AcqRel) {
            return;
        }
        let Some(browser) = self.inner.get().cloned() else {
            return;
        };

        let _ = browser.close().await;
    }

    async fn launch(&self) -> crate::Result<zendriver::Browser> {
        let _ = self.runtime.set(tokio::runtime::Handle::current());
        self.inner
            .get_or_try_init(|| async {
                zendriver::Browser::builder()
                    .headless(true)
                    .launch()
                    .await
                    .map_err(crate::error::browser)
            })
            .await
            .cloned()
    }

    async fn request_inner(
        &self,
        url: crate::Url,
        method: String,
        body: Option<Vec<u8>>,
        settings: BrowserSettings,
    ) -> crate::Result<BrowserResponse> {
        let browser = self.launch().await?;
        let mut context_builder = browser.browser_context();
        if let Some(proxy) = settings.proxy.as_deref() {
            context_builder = context_builder.proxy(proxy);
        }
        let context = context_builder
            .build()
            .await
            .map_err(crate::error::browser)?;
        let tab = context.new_tab().await.map_err(crate::error::browser)?;
        let result = async {
            let session = tab.session();
            session
                .call("Network.enable", serde_json::json!({}))
                .await
                .map_err(crate::error::browser)?;
            let mut headers: Vec<(String, String)> = settings.headers;
            if !settings.cookies.is_empty() {
                let cookie = settings
                    .cookies
                    .iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("; ");
                headers.push(("Cookie".to_string(), cookie));
            }
            if !headers.is_empty() {
                let headers: serde_json::Map<String, serde_json::Value> = headers
                    .into_iter()
                    .map(|(name, value)| (name, serde_json::Value::String(value)))
                    .collect();
                session
                    .call(
                        "Network.setExtraHTTPHeaders",
                        serde_json::json!({ "headers": headers }),
                    )
                    .await
                    .map_err(crate::error::browser)?;
            }

            // Page navigation is the only operation that gives us the rendered
            // document. Intercept its initial request to preserve the caller's
            // HTTP method and body instead of always issuing a GET.
            let _intercept = if method != "GET" || body.is_some() {
                let request_url = url.as_str().to_string();
                let request_method = method;
                let request_body = body;
                Some(
                    tab.intercept()
                        .modify_request(request_url.clone(), move |request| {
                            if request.url == request_url {
                                zendriver::RequestOverrides {
                                    method: Some(request_method.clone()),
                                    post_data: request_body.clone(),
                                    ..Default::default()
                                }
                            } else {
                                zendriver::RequestOverrides::default()
                            }
                        })
                        .map_err(crate::error::browser)?
                        .start(),
                )
            } else {
                None
            };
            // Redirect hops are not emitted as responseReceived events.
            let response_expectation = tab.expect_response("");
            tab.goto(url.as_str())
                .await
                .map_err(crate::error::browser)?;
            let response = response_expectation.await.map_err(crate::error::browser)?;
            tab.wait_for_load().await.map_err(crate::error::browser)?;
            // Serialize in one evaluation so a navigation cannot invalidate a
            // CDP node ID between fetching the document and reading its HTML.
            let body = tab
                .evaluate(
                    r#"(() => {
                        const serializer = new XMLSerializer();
                        return Array.from(document.childNodes, node =>
                            node.nodeType === Node.ELEMENT_NODE
                                ? node.outerHTML
                                : serializer.serializeToString(node)
                        ).join('');
                    })()"#,
                )
                .await
                .map_err(crate::error::browser)?;
            Ok(BrowserResponse {
                body,
                status: response.status,
                headers: response.headers.into_iter().collect(),
            })
        }
        .await;
        let _ = tab.close().await;
        drop(context);
        result
    }

    pub(crate) async fn request(
        &self,
        url: crate::Url,
        method: String,
        body: Option<crate::Body>,
        settings: BrowserSettings,
    ) -> crate::Result<BrowserResponse> {
        let timeout = settings.timeout;
        let future = async {
            let body = match body {
                Some(body) => {
                    use http_body_util::BodyExt;
                    Some(
                        body.collect()
                            .await
                            .map_err(crate::error::browser)?
                            .to_bytes()
                            .to_vec(),
                    )
                }
                None => None,
            };
            self.request_inner(url, method, body, settings).await
        };
        match timeout {
            Some(duration) => tokio::time::timeout(duration, future).await.map_err(|_| {
                crate::error::browser(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "browser render timed out",
                ))
            })?,
            None => future.await,
        }
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        // zendriver's synchronous drop path only kills the tracked Chrome PID.
        // Run its graceful async shutdown so Chrome can terminate its renderer,
        // GPU, and utility processes as well.
        if std::sync::Arc::strong_count(&self.inner) != 1 {
            return;
        }
        let Some(browser) = self.inner.get().cloned() else {
            return;
        };

        if let Some(handle) = self.runtime.get() {
            handle.spawn(async move {
                let _ = browser.close().await;
            });
        } else if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                let _ = browser.close().await;
            });
        } else {
            let close_thread = std::thread::Builder::new()
                .name("primp-browser-close".to_string())
                .spawn(move || {
                    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                    else {
                        return;
                    };
                    runtime.block_on(async move {
                        let _ = browser.close().await;
                    });
                });
            let _ = close_thread;
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::{Client, Proxy};

    #[test]
    fn client_proxy_is_forwarded_to_browser() {
        let proxy = Proxy::all("http://user:pass@127.0.0.1:8080").unwrap();
        let client = Client::builder().proxy(proxy).build().unwrap();
        let url = crate::Url::parse("https://example.com/").unwrap();
        assert_eq!(
            client.proxy_for_url(&url).as_deref(),
            Some("http://user:pass@127.0.0.1:8080/")
        );
    }
}
