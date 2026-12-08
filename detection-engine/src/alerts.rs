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

impl Severity {
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "event_type", rename_all = "snake_case")]
pub enum SecurityEvent {
    ProcessStarted {
        #[serde(default = "Utc::now")]
        timestamp: DateTime<Utc>,
        pid: u32,
        #[serde(default)]
        ppid: u32,
        #[serde(default)]
        uid: u32,
        name: String,
        #[serde(default)]
        exe: Option<String>,
        #[serde(default)]
        cmdline: String,
    },
    NetworkConnectionOpened {
        #[serde(default = "Utc::now")]
        timestamp: DateTime<Utc>,
        #[serde(default)]
        local_addr: String,
        remote_addr: String,
        #[serde(default)]
        state: String,
        #[serde(default)]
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
