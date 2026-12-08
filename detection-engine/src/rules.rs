use crate::alerts::{Alert, SecurityEvent, Severity};
use std::path::Path;

pub fn evaluate_stateless(event: &SecurityEvent) -> Vec<Alert> {
    let mut alerts = Vec::new();

    if let SecurityEvent::ProcessStarted {
        timestamp,
        pid,
        uid,
        name,
        exe,
        cmdline,
        ..
    } = event
    {
        // Rule AEGIS-001: Execution from world-writable temp directories
        let temp_dirs = ["/tmp/", "/dev/shm/", "/var/tmp/"];
        let exe_str = exe.as_deref().unwrap_or("");

        // Strip trailing " (/path/to/exe)" annotation added by aegis-ebpf before tokenizing argv
        let raw_args = if !exe_str.is_empty() {
            cmdline
                .strip_suffix(&format!(" ({})", exe_str))
                .unwrap_or(cmdline)
        } else {
            cmdline.as_str()
        };

        let mut tokens = raw_args.split_whitespace();
        let argv0 = tokens.next().unwrap_or("");
        let bin_name = Path::new(if !exe_str.is_empty() { exe_str } else { argv0 })
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let is_interpreter = matches!(
            bin_name,
            "sh" | "bash" | "dash" | "zsh" | "python" | "python3" | "perl" | "ruby" | "php" | "node"
        );

        let mut script_in_temp = false;
        if is_interpreter {
            for arg in tokens {
                if arg == "-c" || arg == "-e" || arg == "--" {
                    break;
                }
                if !arg.starts_with('-') {
                    script_in_temp = temp_dirs.iter().any(|p| arg.starts_with(p));
                    break;
                }
            }
        }

        let ran_from_temp =
            temp_dirs.iter().any(|p| exe_str.starts_with(p) || argv0.starts_with(p)) || script_in_temp;

        if ran_from_temp {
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
