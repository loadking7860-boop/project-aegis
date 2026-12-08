use crate::alerts::{Alert, SecurityEvent, Severity};
use crate::rules;
use chrono::Duration;
use std::collections::{HashMap, VecDeque};
use std::fs;
use std::path::Path;

const MAX_PROCESS_CACHE: usize = 4096;

pub struct DetectionEngine {
    outbound_windows: HashMap<u32, VecDeque<SecurityEvent>>,
    process_cache: HashMap<u32, SecurityEvent>,
    process_order: VecDeque<u32>,
    burst_threshold: usize,
    window_secs: i64,
}

fn resolve_binary_name<'a>(exe: Option<&'a str>, fallback_name: &'a str) -> &'a str {
    if let Some(path) = exe
        && !path.is_empty()
        && let Some(file) = Path::new(path).file_name().and_then(|s| s.to_str())
    {
        return file;
    }
    fallback_name
}

fn is_monitored_service(bin_name: &str) -> bool {
    matches!(
        bin_name,
        "nginx"
            | "apache2"
            | "httpd"
            | "caddy"
            | "lighttpd"
            | "envoy"
            | "haproxy"
            | "gunicorn"
            | "uwsgi"
            | "puma"
            | "unicorn"
            | "postgres"
            | "mysqld"
            | "mariadbd"
            | "redis-server"
            | "mongod"
            | "memcached"
    ) || bin_name.starts_with("php-fpm")
}

fn is_suspicious_service_child(bin_name: &str) -> bool {
    matches!(
        bin_name,
        "sh" | "bash"
            | "dash"
            | "zsh"
            | "ksh"
            | "ash"
            | "nc"
            | "ncat"
            | "netcat"
            | "socat"
            | "curl"
            | "wget"
            | "python"
            | "python3"
            | "perl"
            | "ruby"
            | "php"
    )
}

impl DetectionEngine {
    pub fn new(burst_threshold: usize, window_secs: i64) -> Self {
        Self {
            outbound_windows: HashMap::new(),
            process_cache: HashMap::new(),
            process_order: VecDeque::new(),
            burst_threshold,
            window_secs,
        }
    }

    fn record_process(&mut self, pid: u32, event: SecurityEvent) {
        if pid == 0 {
            return;
        }
        if !self.process_cache.contains_key(&pid) {
            if self.process_cache.len() >= MAX_PROCESS_CACHE
                && let Some(oldest_pid) = self.process_order.pop_front()
            {
                self.process_cache.remove(&oldest_pid);
            }
            self.process_order.push_back(pid);
        }
        self.process_cache.insert(pid, event);
    }

    fn resolve_parent_info(&self, ppid: u32) -> Option<(String, Option<SecurityEvent>)> {
        if ppid <= 1 {
            return None;
        }
        if let Some(parent_ev) = self.process_cache.get(&ppid)
            && let SecurityEvent::ProcessStarted { name, exe, .. } = parent_ev
        {
            let bin = resolve_binary_name(exe.as_deref(), name).to_string();
            return Some((bin, Some(parent_ev.clone())));
        }

        // Fallback to /proc/<ppid>/comm for long-lived daemons started before collector attach
        let comm = fs::read_to_string(format!("/proc/{}/comm", ppid)).ok()?;
        let trimmed = comm.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some((trimmed.to_string(), None))
        }
    }

    pub fn process_event(&mut self, event: SecurityEvent) -> Vec<Alert> {
        let mut alerts = rules::evaluate_stateless(&event);

        // Rule AEGIS-004: Parent-child process lineage (service spawning shell or net/script tool)
        if let SecurityEvent::ProcessStarted {
            timestamp,
            pid,
            ppid,
            uid,
            ref name,
            ref exe,
            ref cmdline,
        } = event
        {
            let child_bin = resolve_binary_name(exe.as_deref(), name);

            if is_suspicious_service_child(child_bin)
                && let Some((parent_bin, parent_ev)) = self.resolve_parent_info(ppid)
                && is_monitored_service(&parent_bin)
            {
                let mut evidence = Vec::with_capacity(2);
                if let Some(p_ev) = parent_ev {
                    evidence.push(p_ev);
                }
                evidence.push(event.clone());

                alerts.push(Alert {
                    rule_id: "AEGIS-004",
                    title: "Suspicious Service Child Process",
                    severity: Severity::Critical,
                    timestamp,
                    description: format!(
                        "Service process '{}' (PPID {}) spawned unexpected child '{}' (PID {}, UID {}): {}",
                        parent_bin, ppid, child_bin, pid, uid, cmdline
                    ),
                    evidence,
                });
            }

            self.record_process(pid, event);
            return alerts;
        }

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
