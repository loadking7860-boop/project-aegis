use std::error::Error;
use std::fs;

pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub uid: u32,
    pub name: String,
    pub cmdline: String,
}

fn read_cmdline(pid: u32) -> String {
    let path = format!("/proc/{}/cmdline", pid);
    match fs::read(path) {
        Ok(bytes) => String::from_utf8_lossy(&bytes)
            .replace('\0', " ")
            .trim()
            .to_string(),
        Err(_) => String::new(),
    }
}

fn read_process_info(pid: u32) -> Option<ProcessInfo> {
    let content = fs::read_to_string(format!("/proc/{}/status", pid)).ok()?;
    let mut name = String::new();
    let mut ppid = 0;
    let mut uid = 0;

    for line in content.lines() {
        if let Some(val) = line.strip_prefix("Name:") {
            name = val.trim().to_string();
        } else if let Some(val) = line.strip_prefix("PPid:") {
            ppid = val.trim().parse().unwrap_or(0);
        } else if let Some(val) = line.strip_prefix("Uid:") {
            uid = val
                .split_whitespace()
                .next()
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
        }
    }

    Some(ProcessInfo {
        pid,
        ppid,
        uid,
        name,
        cmdline: read_cmdline(pid),
    })
}

pub fn print_processes(limit: usize) -> Result<(), Box<dyn Error>> {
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
    let userspace: Vec<&ProcessInfo> = processes
        .iter()
        .filter(|p| !p.cmdline.is_empty())
        .collect();

    println!(
        "=== AEGIS User-Space Processes ({} of {} total) ===",
        userspace.len(),
        processes.len()
    );
    println!("{:<7} {:<7} {:<6} {:<16} {}", "PID", "PPID", "UID", "NAME", "CMDLINE");
    println!("{:-<80}", "");

    for p in userspace.iter().take(limit) {
        let cmd_preview: String = p.cmdline.chars().take(42).collect();
        println!(
            "{:<7} {:<7} {:<6} {:<16} {}",
            p.pid, p.ppid, p.uid, p.name, cmd_preview
        );
    }

    Ok(())
}
