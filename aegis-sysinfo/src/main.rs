use std::error::Error;
use std::fs;
use std::net::Ipv4Addr;

struct TcpConnection {
    local_addr: String,
    remote_addr: String,
    state: &'static str,
    uid: u32,
}

fn decode_hex_addr(hex_str: &str) -> Option<String> {
    let (ip_hex, port_hex) = hex_str.split_once(':')?;
    let ip_num = u32::from_str_radix(ip_hex, 16).ok()?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;

    // /proc/net/tcp stores IPv4 in little-endian byte order on x86_64
    let ip = Ipv4Addr::from(ip_num.swap_bytes());
    Some(format!("{}:{}", ip, port))
}

fn decode_tcp_state(state_hex: &str) -> &'static str {
    match state_hex {
        "01" => "ESTABLISHED",
        "02" => "SYN_SENT",
        "03" => "SYN_RECV",
        "04" => "FIN_WAIT1",
        "05" => "FIN_WAIT2",
        "06" => "TIME_WAIT",
        "07" => "CLOSE",
        "08" => "CLOSE_WAIT",
        "09" => "LAST_ACK",
        "0A" => "LISTEN",
        "0B" => "CLOSING",
        _ => "UNKNOWN",
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let content = fs::read_to_string("/proc/net/tcp")?;
    let mut connections = Vec::new();

    // Skip the first header line
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }

        if let (Some(local_addr), Some(remote_addr)) =
            (decode_hex_addr(cols[1]), decode_hex_addr(cols[2]))
        {
            let state = decode_tcp_state(cols[3]);
            let uid = cols[7].parse::<u32>().unwrap_or(0);
            connections.push(TcpConnection {
                local_addr,
                remote_addr,
                state,
                uid,
            });
        }
    }

    println!("=== AEGIS Active TCPv4 Sockets (Total: {}) ===", connections.len());
    println!("{:<22} {:<22} {:<13} {}", "LOCAL ADDRESS", "REMOTE ADDRESS", "STATE", "UID");
    println!("{:-<66}", "");

    for c in &connections {
        println!(
            "{:<22} {:<22} {:<13} {}",
            c.local_addr, c.remote_addr, c.state, c.uid
        );
    }

    Ok(())
}
