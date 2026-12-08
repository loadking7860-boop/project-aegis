#![no_std]

pub const EVENT_PROCESS_EXEC: u32 = 1;
pub const EVENT_NET_CONNECT: u32 = 2;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct AegisEvent {
    pub kind: u32,
    pub pid: u32,
    pub uid: u32,
    pub sport: u16,
    pub dport: u16,
    pub saddr: [u8; 4],
    pub daddr: [u8; 4],
    pub comm: [u8; 16],
}
