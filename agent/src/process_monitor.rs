use crate::events::SecurityEvent;
use chrono::Utc;
use std::collections::HashMap;
use std::fs;
use std::time::Duration;
use tokio::sync::mpsc::Sender;
use tokio::time;

#[derive(Clone)]
struct ProcSnapshot {
    ppid: u32,
    uid: u32,
    name: String,
    cmdline: String,
}

fn read_proc(pid: u32) -> Option<ProcSnapshot> {
    let status = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    let mut name = String::new();
    let mut ppid = 0;
    let mut uid = 0;

    for line in status.lines() {
        if let Some(v) = line.strip_prefix("Name:") {
            name = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("PPid:") {
            ppid = v.trim().parse().unwrap_or(0);
        } else if let Some(v) = line.strip_prefix("Uid:") {
            uid = v
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }

    let cmdline = fs::read(format!("/proc/{}/cmdline", pid))
        .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
        .unwrap_or_default();

    Some(ProcSnapshot { ppid, uid, name, cmdline })
}

fn scan_all() -> HashMap<u32, ProcSnapshot> {
    let mut map = HashMap::new();
    if let Ok(entries) = fs::read_dir("/proc") {
        for entry in entries.flatten() {
            if let Some(s) = entry.file_name().to_str() {
                if let Ok(pid) = s.parse::<u32>() {
                    if let Some(info) = read_proc(pid) {
                        map.insert(pid, info);
                    }
                }
            }
        }
    }
    map
}

pub async fn run(tx: Sender<SecurityEvent>) {
    let mut known = scan_all();
    let mut ticker = time::interval(Duration::from_secs(1));

    loop {
        ticker.tick().await;
        let current = scan_all();

        // Detect newly started processes
        for (pid, info) in &current {
            if !known.contains_key(pid) {
                let event = SecurityEvent::ProcessStarted {
                    timestamp: Utc::now(),
                    pid: *pid,
                    ppid: info.ppid,
                    uid: info.uid,
                    name: info.name.clone(),
                    cmdline: info.cmdline.clone(),
                };
                if tx.send(event).await.is_err() {
                    return;
                }
            }
        }

        // Detect terminated processes
        for (pid, info) in &known {
            if !current.contains_key(pid) {
                let event = SecurityEvent::ProcessExited {
                    timestamp: Utc::now(),
                    pid: *pid,
                    name: info.name.clone(),
                };
                if tx.send(event).await.is_err() {
                    return;
                }
            }
        }

        known = current;
    }
}
