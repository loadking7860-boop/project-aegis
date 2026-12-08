#![no_std]
#![no_main]

use aegis_ebpf_common::{AegisEvent, EVENT_NET_CONNECT, EVENT_PROCESS_EXEC};
use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid},
    macros::{map, tracepoint},
    maps::RingBuf,
    programs::TracePointContext,
};

const AF_INET: u16 = 2;
const IPPROTO_TCP: u16 = 6;
const TCP_ESTABLISHED: i32 = 1;
const TCP_SYN_SENT: i32 = 2;
const TCP_CLOSE: i32 = 7;

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[tracepoint]
pub fn aegis_ebpf(ctx: TracePointContext) -> u32 {
    match try_aegis_exec(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_aegis_exec(_ctx: TracePointContext) -> Result<u32, u32> {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    if let Some(mut entry) = EVENTS.reserve::<AegisEvent>(0) {
        unsafe {
            *entry.as_mut_ptr() = AegisEvent {
                kind: EVENT_PROCESS_EXEC,
                pid,
                uid,
                sport: 0,
                dport: 0,
                saddr: [0; 4],
                daddr: [0; 4],
                comm,
            };
        }
        entry.submit(0);
    }

    Ok(0)
}

#[tracepoint]
pub fn aegis_sock_state(ctx: TracePointContext) -> u32 {
    match try_aegis_sock_state(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_aegis_sock_state(ctx: TracePointContext) -> Result<u32, u32> {
    let oldstate: i32 = unsafe { ctx.read_at(16).map_err(|_| 1u32)? };
    let newstate: i32 = unsafe { ctx.read_at(20).map_err(|_| 1u32)? };

    // Capture outbound TCP connection initiation (TCP_CLOSE -> TCP_SYN_SENT / TCP_ESTABLISHED)
    if oldstate != TCP_CLOSE || (newstate != TCP_SYN_SENT && newstate != TCP_ESTABLISHED) {
        return Ok(0);
    }

    let family: u16 = unsafe { ctx.read_at(28).map_err(|_| 1u32)? };
    let protocol: u16 = unsafe { ctx.read_at(30).map_err(|_| 1u32)? };
    if family != AF_INET || protocol != IPPROTO_TCP {
        return Ok(0);
    }

    let daddr: [u8; 4] = unsafe { ctx.read_at(36).map_err(|_| 1u32)? };
    // Skip loopback (127.0.0.0/8) to avoid tracing local backend ingestion traffic
    if daddr[0] == 127 {
        return Ok(0);
    }

    let sport: u16 = unsafe { ctx.read_at(24).map_err(|_| 1u32)? };
    let dport: u16 = unsafe { ctx.read_at(26).map_err(|_| 1u32)? };
    let saddr: [u8; 4] = unsafe { ctx.read_at(32).map_err(|_| 1u32)? };

    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let uid = bpf_get_current_uid_gid() as u32;
    let comm = bpf_get_current_comm().unwrap_or([0u8; 16]);

    if let Some(mut entry) = EVENTS.reserve::<AegisEvent>(0) {
        unsafe {
            *entry.as_mut_ptr() = AegisEvent {
                kind: EVENT_NET_CONNECT,
                pid,
                uid,
                sport,
                dport,
                saddr,
                daddr,
                comm,
            };
        }
        entry.submit(0);
    }

    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
