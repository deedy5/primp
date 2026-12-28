//! Make a request through a local Chrome instance over CDP.
//!
//! Run with:
//! `cargo run -p primp --features cdp --example cdp -- https://example.com`

#[cfg(not(feature = "cdp"))]
fn main() {
    eprintln!("This example requires the `cdp` feature.");
}

#[cfg(feature = "cdp")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "https://example.com".to_string());

    let client = primp::Client::builder()
        .cdp(true)
        .timeout(std::time::Duration::from_secs(30))
        .build()?;

    let response = client.get(&url).send().await?;
    println!("status: {}", response.status());
    println!("{}", response.text().await?);
    Ok(())
}
