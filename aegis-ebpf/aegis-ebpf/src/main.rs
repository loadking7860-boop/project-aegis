use aegis_ebpf_common::ExecEvent;
use aya::{maps::RingBuf, programs::TracePoint};
use tokio::io::unix::AsyncFd;
use tokio::signal;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    env_logger::init();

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
    println!("Streaming sched_process_exec from Linux kernel (Ctrl+C to stop)...\n");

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
                        println!(
                            "[KERNEL EXEC] pid={:<7} uid={:<5} comm={}",
                            event.pid, event.uid, comm
                        );
                    }
                }
                guard.clear_ready();
            }
        }
    }

    Ok(())
}
