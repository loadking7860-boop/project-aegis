# PROJECT AEGIS

Linux endpoint security observability and runtime threat detection platform built with Rust, eBPF (Aya), Axum, SQLite, and React/TypeScript.

## Telemetry & Detection Pipeline

```text
Linux Kernel (sched:sched_process_exec)
        │  RingBuf (pid, uid, comm)
        ▼
aegis-ebpf (User-Space Enricher: /proc/[pid]/{cmdline,exe,status})
        │  Async HTTP POST (/api/ingest)
        ▼
backend (Axum + SQLite WAL + shared detection-engine crate)
        │  Server-Sent Events (/api/stream)
        ▼
dashboard (React + TypeScript Live Telemetry & Alerts UI)
```

## Architecture

- `aegis-ebpf/` — Aya eBPF `sched:sched_process_exec` tracepoint probe and user-space collector that enriches kernel execution records with `/proc/[pid]` metadata (`cmdline`, resolved `exe` path, `ppid`) and streams JSON events to `/api/ingest`.
- `detection-engine/` — Shared Rust library and CLI crate implementing path-aware `AEGIS-001`, reverse-shell `AEGIS-002`, and stateful sliding-window `AEGIS-003` correlation.
- `backend/` — Axum REST + SSE API (`port 3001`) backed by SQLite (`WAL` mode) that evaluates ingested telemetry via `detection-engine`, persists events and alert evidence, and broadcasts live updates.
- `agent/` — Async Tokio telemetry agent monitoring `/proc` processes and TCPv4 sockets and streaming events to `/api/ingest`.
- `aegis-sysinfo/` — CLI snapshot utility reading `/proc` for kernel version, uptime, memory, running processes, and decoded TCPv4 sockets.
- `dashboard/` — React + TypeScript + Vite dashboard (`port 5173`) displaying live telemetry, triggered alerts, and JSON evidence.

## Detection Rules

- **AEGIS-001 (High):** Execution of binaries or interpreter scripts from temporary directories (`/tmp/`, `/dev/shm/`, `/var/tmp/`), inspecting resolved `exe` paths and script targets while ignoring benign file operations.
- **AEGIS-002 (Critical):** Reverse-shell or piped remote-execution patterns (`/dev/tcp/`, `bash -i`, `nc -e`, `| bash`, `| sh`).
- **AEGIS-003 (High):** Stateful sliding-window burst of external TCP connections per UID (5 connections within 10 seconds).

## API Endpoints

- `GET /api/health` — Backend liveness check and persisted event/alert counts.
- `POST /api/ingest` — Ingests structured telemetry JSON (`process_started`, `network_connection_opened`) and evaluates detection rules.
- `GET /api/events` — Returns persisted telemetry events from SQLite.
- `GET /api/alerts` — Returns triggered security alerts with JSON evidence.
- `GET /api/stream` — Server-Sent Events (SSE) stream for live dashboard updates.

## Quick Start

Use the root `Makefile` to build, test, and manage all services:

1. **Build all release binaries and the dashboard:**
   ```bash
   make build
   ```
2. **Run all Rust unit tests:**
   ```bash
   make test
   ```
3. **Start the full background stack (`backend`, `agent`, `aegis-ebpf`, `dashboard`):**
   ```bash
   make up
   make status
   ```
4. **Tail logs or stop all services:**
   ```bash
   make logs
   make down
   ```

To run individual services in the foreground instead, use `make run-backend`, `make run-ebpf`, `make run-agent`, or `make run-dashboard`.

## End-to-End Verification

With `make up` active, execute a short-lived binary from `/tmp` and verify that `AEGIS-001` triggers:

```bash
cp /usr/bin/echo /tmp/aegis-kernel-test && /tmp/aegis-kernel-test "hello from kernel" && rm -f /tmp/aegis-kernel-test
curl -s [http://127.0.0.1:3001/api/alerts](http://127.0.0.1:3001/api/alerts)
```
