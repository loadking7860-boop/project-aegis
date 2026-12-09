import { useEffect, useState, useRef } from "react";
import "./App.css";

type AlertStatus = "OPEN" | "ACKNOWLEDGED" | "RESOLVED" | "FALSE_POSITIVE";
type FilterStatus = "ALL" | AlertStatus;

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
  status: AlertStatus;
  updated_at?: string | null;
  analyst_note?: string | null;
}

const API_BASE =
  import.meta.env.VITE_API_BASE !== undefined
    ? String(import.meta.env.VITE_API_BASE)
    : import.meta.env.DEV
      ? `http://${window.location.hostname}:3001`
      : "";
const ENV_API_KEY = String(import.meta.env.VITE_AEGIS_API_KEY ?? "").trim();
const STORAGE_KEY = "aegis_api_key";

const FILTER_TABS: FilterStatus[] = [
  "ALL",
  "OPEN",
  "ACKNOWLEDGED",
  "RESOLVED",
  "FALSE_POSITIVE",
];

function loadInitialApiKey(): string {
  try {
    return window.localStorage.getItem(STORAGE_KEY) ?? ENV_API_KEY;
  } catch {
    return ENV_API_KEY;
  }
}

function formatStatusLabel(status: string): string {
  return status.replace("_", " ");
}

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
  const evidenceRef = useRef<HTMLElement | null>(null);
  const scrollToEvidence = () => {
    requestAnimationFrame(() => {
      evidenceRef.current?.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  };
  const [events, setEvents] = useState<StoredEvent[]>([]);
  const [alerts, setAlerts] = useState<StoredAlert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<StoredAlert | null>(null);
  const [statusFilter, setStatusFilter] = useState<FilterStatus>("ALL");
  const [noteDraft, setNoteDraft] = useState("");
  const [apiKey, setApiKey] = useState<string>(loadInitialApiKey);
  const [triageError, setTriageError] = useState<string | null>(null);
  const [savingId, setSavingId] = useState<number | null>(null);
  const [connected, setConnected] = useState(false);

  useEffect(() => {
    Promise.all([
      fetch(`${API_BASE}/api/events`).then((r) => r.json()),
      fetch(`${API_BASE}/api/alerts`).then((r) => r.json()),
    ])
      .then(([evData, alData]) => {
        setEvents(evData);
        setAlerts(alData);
        if (alData.length > 0) {
          setSelectedAlert(alData[0]);
          setNoteDraft(alData[0].analyst_note ?? "");
        }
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
          const incoming: StoredAlert = {
            status: "OPEN",
            ...parsed.data,
          };
          setAlerts((prev) => [incoming, ...prev].slice(0, 100));
          setSelectedAlert((cur) => {
            if (!cur) {
              setNoteDraft(incoming.analyst_note ?? "");
              return incoming;
            }
            return cur;
          });
        } else if (parsed.kind === "alert_updated") {
          const updated: StoredAlert = parsed.data;
          setAlerts((prev) =>
            prev.map((a) => (a.id === updated.id ? updated : a))
          );
          setSelectedAlert((cur) => {
            if (cur?.id === updated.id) {
              setNoteDraft(updated.analyst_note ?? "");
              return updated;
            }
            return cur;
          });
        }
      } catch (e) {
        console.error("Failed to parse SSE message:", e);
      }
    };

    return () => stream.close();
  }, []);

  function handleApiKeyChange(nextKey: string) {
    setApiKey(nextKey);
    setTriageError(null);
    try {
      if (nextKey.trim()) {
        window.localStorage.setItem(STORAGE_KEY, nextKey.trim());
      } else {
        window.localStorage.removeItem(STORAGE_KEY);
      }
    } catch {
      // Ignore storage quota/privacy mode errors
    }
  }

  function selectAlert(alert: StoredAlert) {
    setSelectedAlert(alert);
    setNoteDraft(alert.analyst_note ?? "");
  }

  async function updateAlertTriage(
    alertId: number,
    nextStatus: AlertStatus,
    analystNote?: string
  ) {
    setSavingId(alertId);
    setTriageError(null);
    try {
      const headers: Record<string, string> = {
        "Content-Type": "application/json",
      };
      if (apiKey.trim()) {
        headers.Authorization = `Bearer ${apiKey.trim()}`;
      }

      const res = await fetch(`${API_BASE}/api/alerts/${alertId}`, {
        method: "PATCH",
        headers,
        body: JSON.stringify({
          status: nextStatus,
          ...(analystNote !== undefined ? { analyst_note: analystNote } : {}),
        }),
      });
      if (res.status === 401) {
        setTriageError(
          "Unauthorized (401): enter a valid AEGIS_API_KEY in the top bar to triage alerts."
        );
        return;
      }
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}`);
      }
      const updated: StoredAlert = await res.json();
      setAlerts((prev) =>
        prev.map((a) => (a.id === updated.id ? updated : a))
      );
      if (selectedAlert?.id === updated.id) {
        setSelectedAlert(updated);
        setNoteDraft(updated.analyst_note ?? "");
      }
    } catch (err) {
      console.error("Failed to update alert status:", err);
      setTriageError("Failed to update alert status. Check backend connectivity.");
    } finally {
      setSavingId(null);
    }
  }

  const openAlerts = alerts.filter((a) => (a.status || "OPEN") === "OPEN");
  const openCriticalCount = openAlerts.filter(
    (a) => a.severity === "CRITICAL"
  ).length;

  const filteredAlerts =
    statusFilter === "ALL"
      ? alerts
      : alerts.filter((a) => (a.status || "OPEN") === statusFilter);

  function countForFilter(tab: FilterStatus): number {
    if (tab === "ALL") return alerts.length;
    return alerts.filter((a) => (a.status || "OPEN") === tab).length;
  }

  return (
    <div className="layout">
      <header className="topbar">
        <div className="brand">
          <h1>PROJECT AEGIS</h1>
          <p>Linux Endpoint Security &amp; Runtime Observability</p>
        </div>
        <div className="topbar-controls">
          <input
            type="password"
            className="api-key-input"
            aria-label="AEGIS API Key"
            placeholder="Bearer API key (optional)"
            value={apiKey}
            onChange={(e) => handleApiKeyChange(e.target.value)}
          />
            {apiKey.trim() ? (
              <span
                title="Bearer API key is saved in this browser for alert triage"
                style={{
                  fontSize: "0.75rem",
                  fontWeight: 600,
                  color: "#34d399",
                  background: "rgba(16, 185, 129, 0.14)",
                  border: "1px solid rgba(16, 185, 129, 0.35)",
                  borderRadius: "999px",
                  padding: "2px 8px",
                  whiteSpace: "nowrap",
                }}
              >
                ✓ Key saved
              </span>
            ) : (
              <span
                title="Enter AEGIS_API_KEY to enable triage actions"
                style={{
                  fontSize: "0.75rem",
                  color: "#94a3b8",
                  whiteSpace: "nowrap",
                }}
              >
                Read-only
              </span>
            )}
          <div className="status-pill">
            <span className={`dot ${connected ? "live" : ""}`} />
            {connected ? "LIVE STREAM" : "RECONNECTING"}
          </div>
        </div>
      </header>

      {triageError && <div className="auth-banner">{triageError}</div>}

      <section className="stats">
        <div className="card">
          <div className="stat-label">Events Observed</div>
          <div className="stat-value">{events.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">Open Alerts</div>
          <div className="stat-value danger">{openAlerts.length}</div>
        </div>
        <div className="card">
          <div className="stat-label">Open Critical Findings</div>
          <div className="stat-value danger">{openCriticalCount}</div>
        </div>
      </section>

      <main className="grid">
        <section className="card">
          <div className="panel-header">
            <h2>Threat Alerts</h2>
            <span className="muted">Triage queue &amp; evidence</span>
          </div>

          <div className="filter-tabs">
            {FILTER_TABS.map((tab) => (
              <button
                key={tab}
                type="button"
                className={`filter-tab ${statusFilter === tab ? "active" : ""}`}
                onClick={() => setStatusFilter(tab)}
              >
                {formatStatusLabel(tab)} ({countForFilter(tab)})
              </button>
            ))}
          </div>

          <div className="list">
            {filteredAlerts.length === 0 ? (
              <p className="muted">
                No {statusFilter === "ALL" ? "" : `${formatStatusLabel(statusFilter).toLowerCase()} `}
                alerts found.
              </p>
            ) : (
              filteredAlerts.map((al) => {
                const currentStatus: AlertStatus = al.status || "OPEN";
                const busy = savingId === al.id;
                return (
                  <div
                    key={al.id}
                    role="button"
                    tabIndex={0}
                    className={`alert-item ${al.severity} ${currentStatus} ${
                      selectedAlert?.id === al.id ? "selected" : ""
                    }`}
                    onClick={() => { selectAlert(al); scrollToEvidence(); }}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        selectAlert(al);
                      }
                    }}
                  >
                    <div className="alert-top">
                      <span className="mono muted">
                        #{al.id} · {al.rule_id}
                      </span>
                      <div className="badge-group">
                        <span className={`triage-badge ${currentStatus}`}>
                          {formatStatusLabel(currentStatus)}
                        </span>
                        <span className={`badge ${al.severity}`}>
                          {al.severity}
                        </span>
                      </div>
                    </div>
                    <div className="alert-title">{al.title}</div>
                    <div className="alert-desc">{al.description}</div>
                    {al.analyst_note && (
                      <div className="alert-note-preview">
                        Note: {al.analyst_note}
                      </div>
                    )}
                    <div
                      className="triage-actions"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {currentStatus !== "ACKNOWLEDGED" && (
                        <button
                          type="button"
                          className="triage-btn ack"
                          disabled={busy}
                          onClick={() =>
                            updateAlertTriage(al.id, "ACKNOWLEDGED")
                          }
                        >
                          Acknowledge
                        </button>
                      )}
                      {currentStatus !== "RESOLVED" && (
                        <button
                          type="button"
                          className="triage-btn resolve"
                          disabled={busy}
                          onClick={() => updateAlertTriage(al.id, "RESOLVED")}
                        >
                          Resolve
                        </button>
                      )}
                      {currentStatus !== "FALSE_POSITIVE" && (
                        <button
                          type="button"
                          className="triage-btn"
                          disabled={busy}
                          onClick={() =>
                            updateAlertTriage(al.id, "FALSE_POSITIVE")
                          }
                        >
                          False Positive
                        </button>
                      )}
                      {currentStatus !== "OPEN" && (
                        <button
                          type="button"
                          className="triage-btn"
                          disabled={busy}
                          onClick={() => updateAlertTriage(al.id, "OPEN")}
                        >
                          Reopen
                        </button>
                      )}
                    </div>
                  </div>
                );
              })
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
        <section ref={evidenceRef} className="evidence-box">
          <div className="panel-header">
            <h2>
              Investigation Evidence — #{selectedAlert.id} {selectedAlert.rule_id} ({selectedAlert.title})
            </h2>
            <span className="mono muted">
              {selectedAlert.updated_at
                ? `Updated ${selectedAlert.updated_at}`
                : selectedAlert.timestamp}
            </span>
          </div>

          <div className="evidence-triage-bar">
            <div className="triage-actions" style={{ marginTop: 0 }}>
              {(
                [
                  "OPEN",
                  "ACKNOWLEDGED",
                  "RESOLVED",
                  "FALSE_POSITIVE",
                ] as AlertStatus[]
              ).map((st) => (
                <button
                  key={st}
                  type="button"
                  className="triage-btn"
                  disabled={
                    savingId === selectedAlert.id ||
                    (selectedAlert.status || "OPEN") === st
                  }
                  onClick={() =>
                    updateAlertTriage(selectedAlert.id, st, noteDraft)
                  }
                >
                  Mark {formatStatusLabel(st)}
                </button>
              ))}
            </div>

            <form
              className="note-form"
              onSubmit={(e) => {
                e.preventDefault();
                updateAlertTriage(
                  selectedAlert.id,
                  selectedAlert.status || "OPEN",
                  noteDraft
                );
              }}
            >
              <input
                type="text"
                className="note-input"
                placeholder="Add analyst triage note..."
                value={noteDraft}
                onChange={(e) => setNoteDraft(e.target.value)}
              />
              <button
                type="submit"
                className="triage-btn ack"
                disabled={savingId === selectedAlert.id}
              >
                Save Note
              </button>
            </form>
          </div>

          <pre className="mono">
            {JSON.stringify(selectedAlert.evidence, null, 2)}
          </pre>
        </section>
      )}
    </div>
  );
}
