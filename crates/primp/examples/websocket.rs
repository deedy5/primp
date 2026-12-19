//! Opens a WebSocket, sends a message and prints the echo.
//!
//! Run with: cargo run --example websocket --features websocket

use primp::Client;

#[tokio::main]
async fn main() -> Result<(), primp::Error> {
    let client = Client::builder().build()?;
    let mut ws = client.websocket("wss://echo.websocket.org").send().await?;

    ws.send_text("hello from primp").await?;
    if let Some(message) = ws.recv().await? {
        println!("{message:?}");
    }

    ws.close().await?;
    Ok(())
}
