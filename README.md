# PROJECT AEGIS

Linux endpoint security observability and runtime threat detection platform built with Rust, eBPF (Aya), Axum, SQLite, and React/TypeScript.

## Architecture

- `aegis-sysinfo/` — CLI snapshot utility reading `/proc` for kernel version, uptime, memory, running processes, and decoded TCPv4 sockets.
- `agent/` — Async Tokio telemetry agent monitoring processes and TCPv4 sockets and streaming events to the backend API.
- `aegis-ebpf/` — Aya eBPF `sched:sched_process_exec` tracepoint probe streaming kernel execution events (`pid`, `uid`, `comm`) over a `RingBuf`.
- `detection-engine/` — Stateless rule evaluation and stateful sliding-window correlation (`AEGIS-001`, `AEGIS-002`, `AEGIS-003`).
- `backend/` — Axum REST + SSE API backed by SQLite (`WAL` mode) for event ingestion, alert storage, and real-time streaming.
- `dashboard/` — React + TypeScript + Vite dashboard displaying live telemetry, alerts, and JSON evidence.

## Detection Rules

- **AEGIS-001 (High):** Execution from temporary directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`).
- **AEGIS-002 (Critical):** Reverse-shell or piped remote-execution patterns (`/dev/tcp/`, `bash -i`, `nc -e`, `| bash`, `| sh`).
- **AEGIS-003 (High):** Stateful sliding-window burst of external TCP connections per UID.

## Quick Start

1. Start the backend (`[http://0.0.0.0:3001](http://0.0.0.0:3001)`):
   ```bash
   cd backend && cargo run
   ```
2. Start the async agent:
   ```bash
   cd agent && cargo run
   ```
3. Start the React dashboard (`http://<VM_IP>:5173`):
   ```bash
   cd dashboard && npm run dev -- --host
   ```
4. Run the eBPF kernel collector (requires root/BPF capabilities):
   ```bash
   cd aegis-ebpf && cargo run --config 'target."cfg(all())".runner="sudo RUST_LOG=info"'
   ```
