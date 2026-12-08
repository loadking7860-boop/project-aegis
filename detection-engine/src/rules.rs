use crate::alerts::{Alert, SecurityEvent, Severity};

pub fn evaluate_stateless(event: &SecurityEvent) -> Vec<Alert> {
    let mut alerts = Vec::new();

    if let SecurityEvent::ProcessStarted {
        timestamp,
        pid,
        uid,
        name,
        cmdline,
        ..
    } = event
    {
        // Rule AEGIS-001: Execution from world-writable temp directories
        let temp_paths = ["/tmp/", "/dev/shm/", "/var/tmp/"];
        if temp_paths.iter().any(|p| cmdline.contains(p)) {
            alerts.push(Alert {
                rule_id: "AEGIS-001",
                title: "Execution from Temporary Directory",
                severity: Severity::High,
                timestamp: *timestamp,
                description: format!(
                    "Process '{}' (PID {}, UID {}) executed binary or script from temporary storage: {}",
                    name, pid, uid, cmdline
                ),
                evidence: vec![event.clone()],
            });
        }

        // Rule AEGIS-002: Reverse shell or piped remote script execution
        let shell_indicators = [
            "/dev/tcp/",
            "bash -i",
            "sh -i",
            "nc -e",
            "ncat -e",
            "| sh",
            "| bash",
        ];
        if shell_indicators.iter().any(|sig| cmdline.contains(sig)) {
            alerts.push(Alert {
                rule_id: "AEGIS-002",
                title: "Suspicious Shell / Reverse-Shell Pattern",
                severity: Severity::Critical,
                timestamp: *timestamp,
                description: format!(
                    "Process '{}' (PID {}, UID {}) matched reverse-shell or remote-exec signature: {}",
                    name, pid, uid, cmdline
                ),
                evidence: vec![event.clone()],
            });
        }
    }

    alerts
}
