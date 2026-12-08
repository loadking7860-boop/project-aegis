mod events;
mod network_monitor;
mod process_monitor;

use tokio::sync::mpsc;

#[tokio::main]
async fn main() {
    println!("=== PROJECT AEGIS Agent Starting ===");
    println!("Monitoring processes & TCPv4 sockets (Press Ctrl+C to stop)...\n");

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
        if let Ok(json) = serde_json::to_string(&event) {
            println!("{}", json);
        }
    }
}
