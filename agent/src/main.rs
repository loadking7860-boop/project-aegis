mod events;
mod network_monitor;
mod process_monitor;

use reqwest::header;
use std::time::Duration;
use tokio::sync::mpsc;

#[tokio::main]
async fn main() {
    let api_url = std::env::var("AEGIS_API_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3001/api/ingest".to_string());
    let api_key = std::env::var("AEGIS_API_KEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());

    let mut default_headers = header::HeaderMap::new();
    if let Some(ref key) = api_key {
        let mut auth_val = header::HeaderValue::from_str(&format!("Bearer {}", key))
            .expect("Invalid AEGIS_API_KEY header value");
        auth_val.set_sensitive(true);
        default_headers.insert(header::AUTHORIZATION, auth_val);
    }

    let client = reqwest::Client::builder()
        .default_headers(default_headers)
        .timeout(Duration::from_secs(2))
        .build()
        .expect("Failed to build HTTP client");

    println!("=== PROJECT AEGIS Agent Active ===");
    println!(
        "Forwarding live process & TCPv4 events to {} (auth={})\n",
        api_url,
        if api_key.is_some() { "enabled" } else { "disabled" }
    );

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
