mod events;
mod network_monitor;
mod process_monitor;

use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() {
    let api_url = std::env::var("AEGIS_API_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3001/api/ingest".to_string());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .expect("Failed to build HTTP client");

    println!("=== PROJECT AEGIS Agent Active ===");
    println!("Forwarding live process & TCPv4 events to {}\n", api_url);

    let (tx, mut rx) = mpsc::channel(256);

    let proc_tx = tx.clone();
    tokio::spawn(async move {
        process_monitor::run(proc_tx).await;
    });

    let net_tx = tx;
    tokio::spawn(async move {
        network_monitor::run(net_tx).await;
    });

    while let Some(event) = rx.recv().await {
        match client.post(&api_url).json(&event).send().await {
            Ok(resp) if resp.status().is_success() => {
                if let Ok(json) = serde_json::to_string(&event) {
                    println!("[SENT] {}", json);
                }
            }
            Ok(resp) => eprintln!("[WARN] Backend returned HTTP {}", resp.status()),
            Err(err) => eprintln!("[ERR] Could not reach backend: {}", err),
        }
    }
}
