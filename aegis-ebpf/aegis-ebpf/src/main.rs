use std::fs;
use std::time::Duration;

use aegis_ebpf_common::ExecEvent;
use aya::{maps::RingBuf, programs::TracePoint};
use reqwest::Client;
use serde_json::json;
use tokio::io::unix::AsyncFd;
use tokio::signal;

fn enrich_process(pid: u32, comm: &str) -> (Option<u32>, String, String) {
    let raw_cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|bytes| {
            bytes
                .split(|&b| b == 0)
                .filter(|part| !part.is_empty())
                .map(|part| String::from_utf8_lossy(part).into_owned())
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();

    let exe_path = fs::read_link(format!("/proc/{pid}/exe"))
        .map(|p| {
            p.to_string_lossy()
                .trim_end_matches(" (deleted)")
                .to_string()
        })
        .unwrap_or_default();

    let ppid = fs::read_to_string(format!("/proc/{pid}/status"))
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("PPid:")
                    .and_then(|val| val.trim().parse::<u32>().ok())
            })
        });

    let cmdline = if raw_cmdline.is_empty() {
        if !exe_path.is_empty() {
            exe_path.clone()
        } else {
            comm.to_string()
        }
    } else if !exe_path.is_empty() && !raw_cmdline.contains(&exe_path) {
        format!("{raw_cmdline} ({exe_path})")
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
    let client = Client::builder()
        .timeout(Duration::from_secs(2))
        .build()?;

    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/aegis-ebpf"
    )))?;

    let program: &mut TracePoint = ebpf.program_mut("aegis_ebpf").unwrap().try_into()?;
    program.load()?;
    program.attach("sched", "sched_process_exec")?;

    let ring_buf = RingBuf::try_from(ebpf.take_map("EVENTS").unwrap())?;
    let mut async_fd = AsyncFd::new(ring_buf)?;

    println!("=== AEGIS eBPF Kernel Collector Active ===");
    println!("Forwarding sched_process_exec -> {ingest_url} (Ctrl+C to stop)...\n");

    loop {
        tokio::select! {
            _ = signal::ctrl_c() => {
                println!("\nShutting down AEGIS eBPF collector...");
                break;
            }
            Ok(mut guard) = async_fd.readable_mut() => {
                let ring_buf = guard.get_inner_mut();
                while let Some(item) = ring_buf.next() {
                    if item.len() == std::mem::size_of::<ExecEvent>() {
                        let event = unsafe {
                            std::ptr::read_unaligned(item.as_ptr() as *const ExecEvent)
                        };
                        let comm = String::from_utf8_lossy(&event.comm)
                            .trim_end_matches('\0')
                            .to_string();

                        let (ppid, exe, cmdline) = enrich_process(event.pid, &comm);

                        println!(
                            "[KERNEL EXEC] pid={:<7} ppid={:<7} uid={:<5} comm={:<16} cmd={}",
                            event.pid,
                            ppid.map(|p| p.to_string()).unwrap_or_else(|| "-".into()),
                            event.uid,
                            comm,
                            cmdline
                        );

                        let payload = json!({
                            "event_type": "process_started",
                            "source": "ebpf_kernel",
                            "pid": event.pid,
                            "ppid": ppid,
                            "uid": event.uid,
                            "name": comm,
                            "exe": exe,
                            "cmdline": cmdline,
                        });

                        let http = client.clone();
                        let url = ingest_url.clone();
                        tokio::spawn(async move {
                            if let Err(err) = http.post(&url).json(&payload).send().await {
                                log::debug!("Failed to forward kernel event to {url}: {err}");
                            }
                        });
                    }
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}
