BACKEND_URL                ?= http://127.0.0.1:3001/api/ingest
HEALTH_URL                 ?= http://127.0.0.1:3001/api/health
AEGIS_API_KEY              ?=
AEGIS_EVENT_RETENTION_DAYS ?= 7

.PHONY: help build build-backend build-ebpf build-agent build-sysinfo build-dashboard \
        test check run-backend run-ebpf run-agent run-dashboard up down status logs install uninstall clean

help:
	@echo "PROJECT AEGIS — Available Make Targets"
	@echo "  make build          Build all Rust crates (release) and dashboard"
	@echo "  make test           Run unit tests across Rust crates"
	@echo "  make check          Run cargo check across Rust crates"
	@echo "  make run-backend    Run Axum backend API on :3001"
	@echo "  make run-ebpf       Build and run eBPF kernel collector (requires sudo)"
	@echo "  make run-agent      Run async /proc and TCPv4 user-space agent"
	@echo "  make run-dashboard  Run React/Vite dashboard on :5173"
	@echo "  make up             Start backend, agent, eBPF collector, and dashboard in background"
	@echo "  make down           Stop all background AEGIS processes"
	@echo "  make status         Check running processes and /api/health"
	@echo "  make logs           Tail background service logs in /tmp/aegis-*.log"
	@echo "  make install        Install binaries and enable systemd daemons"
	@echo "  make uninstall      Disable and remove systemd daemons"
	@echo "  make clean          Remove build artifacts and temporary logs"

build: build-backend build-ebpf build-agent build-sysinfo build-dashboard

build-backend:
	cd backend && cargo build --release

build-ebpf:
	cd aegis-ebpf && cargo build --release

build-agent:
	cd agent && cargo build --release

build-sysinfo:
	cd aegis-sysinfo && cargo build --release

build-dashboard:
	cd dashboard && npm install && npm run build

test:
	cd detection-engine && cargo test
	cd backend && cargo test
	cd agent && cargo test
	cd aegis-sysinfo && cargo test

check:
	cd detection-engine && cargo check
	cd backend && cargo check
	cd agent && cargo check
	cd aegis-sysinfo && cargo check
	cd aegis-ebpf && cargo check

run-backend:
	cd backend && AEGIS_API_KEY="$(AEGIS_API_KEY)" AEGIS_EVENT_RETENTION_DAYS="$(AEGIS_EVENT_RETENTION_DAYS)" cargo run --release

run-ebpf: build-ebpf
	cd aegis-ebpf && sudo RUST_LOG=info AEGIS_BACKEND_URL="$(BACKEND_URL)" AEGIS_API_KEY="$(AEGIS_API_KEY)" ./target/release/aegis-ebpf

run-agent:
	cd agent && AEGIS_API_URL="$(BACKEND_URL)" AEGIS_API_KEY="$(AEGIS_API_KEY)" cargo run --release

run-dashboard:
	cd dashboard && VITE_AEGIS_API_KEY="$(AEGIS_API_KEY)" npm run dev -- --host

up: build-backend build-ebpf build-agent
	@sudo -v
	@curl -sf $(HEALTH_URL) > /dev/null || (cd backend && nohup env AEGIS_API_KEY="$(AEGIS_API_KEY)" AEGIS_EVENT_RETENTION_DAYS="$(AEGIS_EVENT_RETENTION_DAYS)" ./target/release/backend > /tmp/aegis-backend.log 2>&1 < /dev/null &)
	@until curl -sf $(HEALTH_URL) > /dev/null; do sleep 1; done
	@pgrep -x agent > /dev/null || (cd agent && nohup env AEGIS_API_URL="$(BACKEND_URL)" AEGIS_API_KEY="$(AEGIS_API_KEY)" ./target/release/agent > /tmp/aegis-agent.log 2>&1 < /dev/null &)
	@pgrep -x aegis-ebpf > /dev/null || (cd aegis-ebpf && sudo -b env RUST_LOG=info AEGIS_BACKEND_URL="$(BACKEND_URL)" AEGIS_API_KEY="$(AEGIS_API_KEY)" ./target/release/aegis-ebpf > /tmp/aegis-ebpf.log 2>&1)
	@pgrep -f "[v]ite" > /dev/null || (cd dashboard && nohup env VITE_AEGIS_API_KEY="$(AEGIS_API_KEY)" npm run dev -- --host > /tmp/aegis-dashboard.log 2>&1 < /dev/null &)
	@echo "All PROJECT AEGIS services started. Run 'make status' or 'make logs' to inspect."

down:
	@sudo pkill -f "[t]arget/release/aegis-ebpf" 2>/dev/null || true
	@pkill -f "[t]arget/release/agent" 2>/dev/null || true
	@pkill -f "[t]arget/release/backend" 2>/dev/null || true
	@pkill -f "[t]arget/debug/backend" 2>/dev/null || true
	@pkill -f "[v]ite" 2>/dev/null || true
	@echo "All PROJECT AEGIS background processes stopped."

status:
	@pgrep -fa "aegis-ebpf|backend|agent|vite" || echo "No AEGIS processes currently running."
	@curl -s $(HEALTH_URL) && echo "" || echo "Backend health check unreachable."

logs:
	tail -n 30 -f /tmp/aegis-*.log

clean:
	cd detection-engine && cargo clean
	cd backend && cargo clean
	cd agent && cargo clean
	cd aegis-sysinfo && cargo clean
	cd aegis-ebpf && cargo clean
	rm -f /tmp/aegis-*.log

install:
	./scripts/install.sh

uninstall:
	./scripts/uninstall.sh
