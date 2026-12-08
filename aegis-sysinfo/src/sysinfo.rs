use std::error::Error;
use std::fs;

pub fn print_sysinfo() -> Result<(), Box<dyn Error>> {
    println!("=== AEGIS System Information ===");

    let version = fs::read_to_string("/proc/version")?;
    println!("Kernel: {}", version.trim());

    let uptime_raw = fs::read_to_string("/proc/uptime")?;
    let uptime_secs: f64 = uptime_raw
        .split_whitespace()
        .next()
        .unwrap_or("0")
        .parse()?;
    println!("Uptime: {:.1} minutes", uptime_secs / 60.0);

    let meminfo = fs::read_to_string("/proc/meminfo")?;
    for line in meminfo.lines() {
        if line.starts_with("MemTotal:") || line.starts_with("MemAvailable:") {
            println!("{}", line);
        }
    }

    Ok(())
}
