mod network;
mod process;
mod sysinfo;

use std::env;
use std::error::Error;

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().collect();
    let command = args.get(1).map(|s| s.as_str()).unwrap_or("all");

    match command {
        "sys" => sysinfo::print_sysinfo()?,
        "procs" => process::print_processes(20)?,
        "net" => network::print_tcp_sockets()?,
        "all" => {
            sysinfo::print_sysinfo()?;
            println!();
            process::print_processes(10)?;
            println!();
            network::print_tcp_sockets()?;
        }
        other => {
            eprintln!("Unknown command: '{}'", other);
            eprintln!("Usage: aegis-sysinfo [sys | procs | net | all]");
        }
    }

    Ok(())
}
