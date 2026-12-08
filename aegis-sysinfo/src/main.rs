use std::error::Error;
use std::fs;

struct ProcessInfo {
    pid: u32,
    ppid: u32,
    uid: u32,
    name: String,
    cmdline: String,
}

fn read_cmdline(pid: u32) -> String {
    let path = format!("/proc/{}/cmdline", pid);
    match fs::read(path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            text.replace('\0', " ").trim().to_string()
        }
        Err(_) => String::new(),
    }
}

fn read_process_info(pid: u32) -> Option<ProcessInfo> {
    let status_path = format!("/proc/{}/status", pid);
    let content = fs::read_to_string(status_path).ok()?;

    let mut name = String::new();
    let mut ppid = 0;
    let mut uid = 0;

    for line in content.lines() {
        if let Some(val) = line.strip_prefix("Name:") {
            name = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("PPid:") {
            ppid = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("Uid:") {
            // Format is: Real Effective Saved Filesystem (we take Real UID)
            uid = val
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }

    let cmdline = read_cmdline(pid);

    Some(ProcessInfo {
        pid,
        ppid,
        uid,
        name,
        cmdline,
    })
}

fn main() -> Result<(), Box<dyn Error>> {
    let mut processes = Vec::new();

    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if let Some(name_str) = entry.file_name().to_str() {
            if let Ok(pid) = name_str.parse::<u32>() {
                if let Some(proc_info) = read_process_info(pid) {
                    processes.push(proc_info);
                }
            }
        }
    }

    processes.sort_by_key(|p| p.pid);

    // Filter to user-space processes (those with a non-empty cmdline)
    let userspace: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|p| !p.cmdline.is_empty())
        .collect();

    println!(
        "=== AEGIS User-Space Processes (Showing {} of {} total) ===",
        userspace.len(),
        processes.len()
    );
    println!("{:<7} {:<7} {:<6} {:<16} {}", "PID", "PPID", "UID", "NAME", "CMDLINE");
    println!("{:-<80}", "");

    for p in userspace.iter().take(20) {
        let cmd_preview: String = p.cmdline.chars().take(42).collect();
        println!(
            "{:<7} {:<7} {:<6} {:<16} {}",
            p.pid, p.ppid, p.uid, p.name, cmd_preview
        );
    }

    Ok(())
}
