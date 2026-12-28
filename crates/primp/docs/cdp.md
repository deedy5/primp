# CDP browser requests

The optional `cdp` feature routes the normal client request API through a local
Chrome or Chromium browser over CDP. The browser performs the request and
executes JavaScript while processing the page. The response still uses the
regular `Client` and `RequestBuilder` APIs.

## Requirements

- A Chrome or Chromium executable must be available.
- The Rust crate must be built with the `cdp` feature:

```toml
[dependencies]
primp = { version = "2", features = ["cdp"] }
```

## Rust

Enable CDP request mode when building the client:

```rust,no_run
use std::time::Duration;

#[tokio::main]
async fn main() -> Result<(), primp::Error> {
    let client = primp::Client::builder()
        .cdp(true)
        .timeout(Duration::from_secs(30))
        .build()?;

    let response = client.get("https://example.com").send().await?;
    println!("{}", response.text().await?);
    Ok(())
}
```

Run the bundled example with:

```bash
cargo run -p primp --features cdp --example cdp -- https://example.com
```

## CDP request behavior

CDP mode supports the normal request methods and forwards request headers,
cookies, proxies, request bodies, and total timeouts. Each client lazily starts
one browser process and creates a separate tab for each request. The browser
executes JavaScript while handling the request; navigation and page loading are
included in the configured total timeout.

The browser process must be able to access the requested URL. Client TLS
verification settings and HTTP-only transport settings do not configure the
browser's own TLS stack; use Chrome or Chromium's normal runtime configuration
when those settings are required.

Redirect policies are handled by the browser in CDP mode.
