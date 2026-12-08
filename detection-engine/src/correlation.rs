use crate::alerts::{Alert, SecurityEvent, Severity};
use crate::rules;
use chrono::Duration;
use std::collections::{HashMap, VecDeque};

pub struct DetectionEngine {
    outbound_windows: HashMap<u32, VecDeque<SecurityEvent>>,
    burst_threshold: usize,
    window_secs: i64,
}

impl DetectionEngine {
    pub fn new(burst_threshold: usize, window_secs: i64) -> Self {
        Self {
            outbound_windows: HashMap::new(),
            burst_threshold,
            window_secs,
        }
    }

    pub fn process_event(&mut self, event: SecurityEvent) -> Vec<Alert> {
        let mut alerts = rules::evaluate_stateless(&event);

        // Rule AEGIS-003: Stateful correlation for rapid outbound TCP bursts
        if let SecurityEvent::NetworkConnectionOpened {
            timestamp,
            ref remote_addr,
            uid,
            ..
        } = event
        {
            // Ignore passive LISTEN sockets (0.0.0.0:0) and loopback traffic
            if remote_addr != "0.0.0.0:0" && !remote_addr.starts_with("127.") {
                let cutoff = timestamp - Duration::seconds(self.window_secs);
                let queue = self.outbound_windows.entry(uid).or_default();

                while let Some(front) = queue.front() {
                    let front_ts = match front {
                        SecurityEvent::NetworkConnectionOpened { timestamp, .. } => *timestamp,
                        SecurityEvent::ProcessStarted { timestamp, .. } => *timestamp,
                    };
                    if front_ts < cutoff {
                        queue.pop_front();
                    } else {
                        break;
                    }
                }

                queue.push_back(event);

                if queue.len() >= self.burst_threshold {
                    let evidence: Vec<SecurityEvent> = queue.drain(..).collect();
                    alerts.push(Alert {
                        rule_id: "AEGIS-003",
                        title: "Rapid Outbound Connection Burst",
                        severity: Severity::High,
                        timestamp,
                        description: format!(
                            "UID {} opened {} external TCP connections within {} seconds",
                            uid,
                            evidence.len(),
                            self.window_secs
                        ),
                        evidence,
                    });
                }
            }
        }

        alerts
    }
}
