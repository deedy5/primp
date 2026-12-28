# 🪞 PRIMP 🦀

> HTTP client that can impersonate web browsers

## 📦 Installation

Add to your `Cargo.toml`:

```toml
[dependencies]
primp = "2"
```

## Quick Start

```rust
use primp::{Client, Impersonate};

#[tokio::main]
async fn main() -> Result<(), primp::Error> {
    let client = Client::builder()
        .impersonate(Impersonate::ChromeV146)
        .build()?;
    let resp = client.get("https://tls.peet.ws/api/all").send().await?;
    println!("Body: {}", resp.text().await?);
    Ok(())
}
```
*More examples:* see the [examples](examples/) directory.

## WebSocket

The `websocket` feature adds an RFC 6455 client on top of the HTTP upgrade
path, so the handshake uses the same TLS, proxy and impersonation settings as
regular requests:

```rust,ignore
use primp::Client;

#[tokio::main]
async fn main() -> Result<(), primp::Error> {
    let client = Client::builder().build()?;
    let mut ws = client.websocket("wss://echo.websocket.org").send().await?;

    ws.send_text("hello").await?;
    if let Some(message) = ws.recv().await? {
        println!("{message:?}");
    }
    ws.close().await?;
    Ok(())
}
```

`ws://` and `wss://` URLs are accepted. Incoming pings are answered
automatically, fragmented messages are reassembled, and `max_message_size`
caps how much a single message may buffer (64 MiB by default).

## 🔧 Building from Source

```bash
# Clone the repository
git clone https://github.com/deedy5/primp.git && cd primp

# Build primp
cargo build -r -p primp
```

## 🧪 Testing

```bash
# Test primp rust library
cargo test -p primp

# Test all crates
cargo test --workspace
```

## Browser profiles

| Browser | Profiles |
|:--------|:---------|
| Chrome | `chrome_144`, `chrome_145`, `chrome_146`, `chrome_147`, `chrome_148`, `chrome_149`, `chrome_150`, `chrome_151`, `chrome_152`, `chrome_153`, `chrome_154`, `chrome_155`, `chrome_156`, `chrome_157`, `chrome_158`, `chrome_159`, `chrome` |
| Safari | `safari_18.5`, `safari_26`, `safari_26.3`, `safari_26.4`, `safari` |
| Edge | `edge_144`, `edge_145`, `edge_146`, `edge_147`, `edge_148`, `edge_149`, `edge_150`, `edge_151`, `edge_152`, `edge_153`, `edge_154`, `edge_155`, `edge_156`, `edge_157`, `edge_158`, `edge_159`, `edge` |
| Firefox | `firefox_140`, `firefox_146`, `firefox_147`, `firefox_148`, `firefox_149`, `firefox_150`, `firefox_151`, `firefox_153`, `firefox` |
| Opera | `opera_126`, `opera_127`, `opera_128`, `opera_129`, `opera_130`, `opera_131`, `opera_132`, `opera_133`, `opera_134`, `opera_135`, `opera_136`, `opera_137`, `opera_138`, `opera_139`, `opera_140`, `opera_141`, `opera_142`, `opera` |
| Random | `random` |

**OS:** `android`, `ios`, `linux`, `macos`, `windows`, `random`

____
### Disclaimer

This tool is for educational purposes only. Use it at your own risk.
