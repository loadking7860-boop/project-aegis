use crate::events::SecurityEvent;
use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::net::Ipv4Addr;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time;

#[derive(Clone)]
struct SocketInfo {
    state: String,
    uid: u32,
}

fn decode_hex_addr(hex_str: &str) -> Option<String> {
    let (ip_hex, port_hex) = hex_str.split_once(':')?;
    let ip_num = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    Some(format!("{}:{}", Ipv4Addr::from(ip_num.swap_bytes()), port))
}

fn decode_state(hex: &str) -> &'static str {
    match hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "06" => "TIME_WAIT",
        "0A" => "LISTEN",
        _ => "OTHER",
    }
}

fn scan_tcp() -> HashMap<(String, String), SocketInfo> {
    let mut map = HashMap::new();
    if let Ok(content) = fs::read_to_string("/proc/net/tcp") {
        for line in content.lines().skip(1) {
            let cols: Vec<&str> = line.split_whitespace().collect();
            if cols.len() < 8 {
                continue;
            }
            if let (Some(local), Some(remote)) =
                (decode_hex_addr(cols[1]), decode_hex_addr(cols[2]))
            {
                let state = decode_state(cols[3]).to_string();
                let uid = cols[7].parse::<u32>().unwrap_or(0);
                map.insert((local, remote), SocketInfo { state, uid });
            }
        }
    }
    map
}

pub async fn run(tx: Sender<SecurityEvent>) {
    let mut known = scan_tcp();
    let mut ticker = time::interval(Duration::from_secs(1));

    loop {
        ticker.tick().await;
        let current = scan_tcp();

        for ((local, remote), info) in &current {
            if !known.contains_key(&(local.clone(), remote.clone())) {
                let event = SecurityEvent::NetworkConnectionOpened {
                    timestamp: Utc::now(),
                    local_addr: local.clone(),
                    remote_addr: remote.clone(),
                    state: info.state.clone(),
                    uid: info.uid,
                };
                if tx.send(event).await.is_err() {
                    return;
                }
            }
        }

        for (local, remote) in known.keys() {
            if !current.contains_key(&(local.clone(), remote.clone())) {
                let event = SecurityEvent::NetworkConnectionClosed {
                    timestamp: Utc::now(),
                    local_addr: local.clone(),
                    remote_addr: remote.clone(),
                };
                if tx.send(event).await.is_err() {
                    return;
                }
            }
        }

        known = current;
    }
}
