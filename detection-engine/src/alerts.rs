use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum SecurityEvent {
    ProcessStarted {
        timestamp: DateTime<Utc>,
        pid: u32,
        ppid: u32,
        uid: u32,
        name: String,
        #[serde(default)]
        exe: Option<String>,
        cmdline: String,
    },
    NetworkConnectionOpened {
        timestamp: DateTime<Utc>,
        local_addr: String,
        remote_addr: String,
        state: String,
        uid: u32,
    },
}

#[derive(Debug, Clone, Serialize)]
pub struct Alert {
    pub rule_id: &'static str,
    pub title: &'static str,
    pub severity: Severity,
    pub timestamp: DateTime<Utc>,
    pub description: String,
    pub evidence: Vec<SecurityEvent>,
}
