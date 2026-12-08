import { useEffect, useState } from "react";
import "./App.css";

interface StoredEvent {
  id: number;
  event_type: string;
  timestamp: string;
  payload: Record<string, unknown>;
}

interface StoredAlert {
  id: number;
  rule_id: string;
  title: string;
  severity: string;
  timestamp: string;
  description: string;
  evidence: unknown;
}

const API_BASE = `http://${window.location.hostname}:3001`;

function formatTime(iso: string) {
  const d = new Date(iso);
  return isNaN(d.getTime()) ? iso : d.toLocaleTimeString();
}

function summarizeEvent(ev: StoredEvent): string {
  const p = ev.payload || {};
  if (ev.event_type === "process_started") {
    return `PID ${p.pid} (${p.name}) — ${p.cmdline || "(kernel thread)"}`;
  }
  if (ev.event_type === "process_exited") {
    return `PID ${p.pid} (${p.name}) exited`;
  }
  if (ev.event_type === "network_connection_opened") {
    return `${p.local_addr} -> ${p.remote_addr} [${p.state}] UID ${p.uid}`;
  }
  if (ev.event_type === "network_connection_closed") {
    return `${p.local_addr} -> ${p.remote_addr} closed`;
  }
  return JSON.stringify(p);
}

export default function App() {
  const [events, setEvents] = useState<StoredEvent[]>([]);
  const [alerts, setAlerts] = useState<StoredAlert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<StoredAlert | null>(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    Promise.all([
      fetch(`${API_BASE}/api/events`).then((r) => r.json()),
      fetch(`${API_BASE}/api/alerts`).then((r) => r.json()),
    ])
      .then(([evData, alData]) => {
        setEvents(evData);
        setAlerts(alData);
        if (alData.length > 0) setSelectedAlert(alData[0]);
      })
      .catch((err) => console.error("Initial fetch failed:", err));

    const stream = new EventSource(`${API_BASE}/api/stream`);
    stream.onopen = () => setConnected(true);
    stream.onerror = () => setConnected(false);

    stream.onmessage = (msg) => {
      try {
        const parsed = JSON.parse(msg.data);
        if (parsed.kind === "event") {
          setEvents((prev) => [parsed.data, ...prev].slice(0, 100));
        } else if (parsed.kind === "alert") {
          setAlerts((prev) => [parsed.data, ...prev].slice(0, 100));
          setSelectedAlert((cur) => cur ?? parsed.data);
        }
      } catch (e) {
        console.error("Failed to parse SSE message:", e);
      }
    };

    return () => stream.close();
  }, []);

  const criticalCount = alerts.filter((a) => a.severity === "CRITICAL").length;

  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">
          <h1>PROJECT AEGIS</h1>
          <p>Linux Endpoint Security &amp; Runtime Observability</p>
        </div>
        <div className="status-pill">
          <span className={`dot ${connected ? "live" : ""}`} />
          {connected ? "LIVE STREAM" : "RECONNECTING"}
        </div>
      </header>

      <section className="stats">
        <div className="card">
          <div className="stat-label">Events Observed</div>
          <div className="stat-value">{events.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">Security Alerts</div>
          <div className="stat-value danger">{alerts.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">Critical Findings</div>
          <div className="stat-value danger">{criticalCount}</div>
        </div>
      </section>

      <main className="grid">
        <section className="card">
          <div className="panel-header">
            <h2>Threat Alerts</h2>
            <span className="muted">Click an alert to inspect evidence</span>
          </div>
          <div className="list">
            {alerts.length === 0 ? (
              <p className="muted">No security alerts triggered yet.</p>
            ) : (
              alerts.map((al) => (
                <button
                  key={al.id}
                  className={`alert-item ${al.severity} ${
                    selectedAlert?.id === al.id ? "selected" : ""
                  }`}
                  onClick={() => setSelectedAlert(al)}
                >
                  <div className="alert-top">
                    <span className="mono muted">{al.rule_id}</span>
                    <span className={`badge ${al.severity}`}>{al.severity}</span>
                  </div>
                  <div className="alert-title">{al.title}</div>
                  <div className="alert-desc">{al.description}</div>
                </button>
              ))
            )}
          </div>
        </section>

        <section className="card">
          <div className="panel-header">
            <h2>Live Event Telemetry</h2>
            <span className="muted">Latest 100 kernel &amp; OS events</span>
          </div>
          <div className="list">
            {events.map((ev) => (
              <div key={ev.id} className="event-row">
                <span className="mono muted">{formatTime(ev.timestamp)}</span>
                <span className="mono event-tag">{ev.event_type}</span>
                <span className="mono event-detail" title={summarizeEvent(ev)}>
                  {summarizeEvent(ev)}
                </span>
              </div>
            ))}
          </div>
        </section>
      </main>

      {selectedAlert && (
        <section className="evidence-box">
          <div className="panel-header">
            <h2>
              Investigation Evidence — {selectedAlert.rule_id} ({selectedAlert.title})
            </h2>
            <span className="mono muted">{selectedAlert.timestamp}</span>
          </div>
          <pre className="mono">{JSON.stringify(selectedAlert.evidence, null, 2)}</pre>
        </section>
      )}
    </div>
  );
}
