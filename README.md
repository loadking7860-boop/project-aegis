# PROJECT AEGIS

Linux endpoint security observability and runtime threat detection platform built with Rust, eBPF (Aya), Axum, SQLite, and React/TypeScript.

## Telemetry Pipeline

```text
Linux Kernel (sched:sched_process_exec)
        │  RingBuf (pid, uid, comm)
        ▼
aegis-ebpf (User-Space Enricher: /proc/[pid]/{cmdline,exe,status})
        │  Async HTTP POST (/api/ingest)
        ▼
backend (Axum + SQLite WAL + Detection Rules)
        │  Server-Sent Events (/api/stream)
        ▼
dashboard (React + TypeScript Live Telemetry & Alerts UI)
```

## Architecture

- `aegis-ebpf/` — Aya eBPF `sched:sched_process_exec` tracepoint probe and user-space collector that enriches kernel execution records with `/proc/[pid]` metadata (`cmdline`, resolved `exe` path, `ppid`) and streams JSON events to `/api/ingest`.
- `aegis-sysinfo/` — CLI snapshot utility reading `/proc` for kernel version, uptime, memory, running processes, and decoded TCPv4 sockets.
- `agent/` — Async Tokio telemetry agent monitoring processes and TCPv4 sockets and streaming events to the backend API.
- `detection-engine/` — Stateless rule evaluation and stateful sliding-window correlation (`AEGIS-001`, `AEGIS-002`, `AEGIS-003`).
- `backend/` — Axum REST + SSE API (`port 3001`) backed by SQLite (`WAL` mode) for event ingestion, alert persistence, and real-time streaming.
- `dashboard/` — React + TypeScript + Vite dashboard (`port 5173`) displaying live telemetry, triggered alerts, and JSON evidence.

## Detection Rules

- **AEGIS-001 (High):** Execution from temporary directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`).
- **AEGIS-002 (Critical):** Reverse-shell or piped remote-execution patterns (`/dev/tcp/`, `bash -i`, `nc -e`, `| bash`, `| sh`).
- **AEGIS-003 (High):** Stateful sliding-window burst of external TCP connections per UID.

## API Endpoints

- `GET /api/health` — Backend liveness check.
- `POST /api/ingest` — Ingests structured telemetry JSON (`process_started`, network events) and evaluates detection rules.
- `GET /api/events` — Returns persisted telemetry events from SQLite.
- `GET /api/alerts` — Returns triggered security alerts with JSON evidence.
- `GET /api/stream` — Server-Sent Events (SSE) stream for live dashboard updates.

## Quick Start

1. **Start the Axum backend (`http://0.0.0.0:3001`):**
   ```bash
   cd backend && cargo run
   ```
2. **Build and run the eBPF kernel collector (requires `sudo`/BPF capabilities):**
   ```bash
   cd aegis-ebpf
   cargo build --release
   sudo AEGIS_BACKEND_URL=[http://127.0.0.1:3001/api/ingest](http://127.0.0.1:3001/api/ingest) ./target/release/aegis-ebpf
   ```
3. **Start the async `/proc` & socket agent (optional alongside eBPF):**
   ```bash
   cd agent && cargo run
   ```
4. **Start the React dashboard (`http://<VM_IP>:5173`):**
   ```bash
   cd dashboard && npm run dev -- --host
   ```

## End-to-End Verification

With `backend` and `aegis-ebpf` running, execute a short-lived binary from `/tmp` and confirm `AEGIS-001` fires:

```bash
cp /usr/bin/echo /tmp/aegis-kernel-test && /tmp/aegis-kernel-test "hello from kernel" && rm -f /tmp/aegis-kernel-test
curl -s [http://127.0.0.1:3001/api/alerts](http://127.0.0.1:3001/api/alerts)
```
