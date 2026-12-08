use chrono::{DateTime, Utc};
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum SecurityEvent {
    ProcessStarted {
        timestamp: DateTime<Utc>,
        pid: u32,
        ppid: u32,
        uid: u32,
        name: String,
        cmdline: String,
    },
    ProcessExited {
        timestamp: DateTime<Utc>,
        pid: u32,
        name: String,
    },
    NetworkConnectionOpened {
        timestamp: DateTime<Utc>,
        local_addr: String,
        remote_addr: String,
        state: String,
        uid: u32,
    },
    NetworkConnectionClosed {
        timestamp: DateTime<Utc>,
        local_addr: String,
        remote_addr: String,
    },
}
