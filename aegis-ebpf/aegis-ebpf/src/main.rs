use aegis_ebpf_common::{AegisEvent, EVENT_NET_CONNECT, EVENT_PROCESS_EXEC};
use aya::{maps::RingBuf, programs::TracePoint};
use log::{info, warn};
use reqwest::{Client, header};
use serde_json::json;
use std::{fs, net::Ipv4Addr, time::Duration};
use tokio::io::unix::AsyncFd;

fn read_proc_metadata(pid: u32) -> (u32, String, String) {
    let status_path = format!("/proc/{}/status", pid);
    let ppid = fs::read_to_string(status_path)
        .ok()
        .and_then(|content| {
            content
                .lines()
                .find(|line| line.starts_with("PPid:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|val| val.parse::<u32>().ok())
        })
        .unwrap_or(0);

    let exe_path = fs::read_link(format!("/proc/{}/exe", pid))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let raw_cmdline = fs::read(format!("/proc/{}/cmdline", pid))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|s| !s.is_empty())
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();

    let cmdline = if !exe_path.is_empty() && !raw_cmdline.is_empty() {
        format!("{} ({})", raw_cmdline, exe_path)
    } else if !exe_path.is_empty() {
        exe_path.clone()
    } else {
        raw_cmdline
    };

    (ppid, exe_path, cmdline)
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

    let ingest_url = std::env::var("AEGIS_BACKEND_URL")
        .unwrap_or_else(|_| "http://127.0.0.1:3001/api/ingest".to_string());
    let api_key = std::env::var("AEGIS_API_KEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty());
    let self_pid = std::process::id();

    let mut default_headers = header::HeaderMap::new();
    if let Some(ref key) = api_key {
        let mut auth_val = header::HeaderValue::from_str(&format!("Bearer {}", key))?;
        auth_val.set_sensitive(true);
        default_headers.insert(header::AUTHORIZATION, auth_val);
    }

    let client = Client::builder()
        .default_headers(default_headers)
        .timeout(Duration::from_secs(2))
        .build()?;

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/aegis-ebpf"
    )))?;

    let exec_prog: &mut TracePoint = ebpf.program_mut("aegis_ebpf").unwrap().try_into()?;
    exec_prog.load()?;
    exec_prog.attach("sched", "sched_process_exec")?;

    let sock_prog: &mut TracePoint = ebpf.program_mut("aegis_sock_state").unwrap().try_into()?;
    sock_prog.load()?;
    sock_prog.attach("sock", "inet_sock_set_state")?;

    info!(
        "Attached eBPF tracepoints (sched:sched_process_exec, sock:inet_sock_set_state) -> {} (auth={})",
        ingest_url,
        if api_key.is_some() { "enabled" } else { "disabled" }
    );

    let ring_buf = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut async_fd = AsyncFd::new(ring_buf)?;

    loop {
        let mut guard = async_fd.readable_mut().await?;
        let ring = guard.get_inner_mut();

        while let Some(item) = ring.next() {
            if item.len() < std::mem::size_of::<AegisEvent>() {
                continue;
            }
            let event: AegisEvent =
                unsafe { std::ptr::read_unaligned(item.as_ptr() as *const AegisEvent) };

            if event.pid == self_pid {
                continue;
            }

            let comm_len = event
                .comm
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(event.comm.len());
            let comm = String::from_utf8_lossy(&event.comm[..comm_len]).into_owned();

            let payload = match event.kind {
                EVENT_PROCESS_EXEC => {
                    let (ppid, exe, cmdline) = read_proc_metadata(event.pid);
                    json!({
                        "event_type": "process_started",
                        "source": "ebpf_kernel",
                        "pid": event.pid,
                        "ppid": ppid,
                        "uid": event.uid,
                        "name": comm,
                        "exe": if exe.is_empty() { serde_json::Value::Null } else { json!(exe) },
                        "cmdline": cmdline
                    })
                }
                EVENT_NET_CONNECT => {
                    let local_addr = format!("{}:{}", Ipv4Addr::from(event.saddr), event.sport);
                    let remote_addr = format!("{}:{}", Ipv4Addr::from(event.daddr), event.dport);
                    json!({
                        "event_type": "network_connection_opened",
                        "source": "ebpf_kernel",
                        "pid": event.pid,
                        "name": comm,
                        "local_addr": local_addr,
                        "remote_addr": remote_addr,
                        "state": "SYN_SENT",
                        "uid": event.uid
                    })
                }
                _ => continue,
            };

            let tx_client = client.clone();
            let tx_url = ingest_url.clone();
            tokio::spawn(async move {
                if let Err(err) = tx_client.post(&tx_url).json(&payload).send().await {
                    warn!("Failed to post eBPF event to {}: {}", tx_url, err);
                }
            });
        }

        guard.clear_ready();
    }
}
