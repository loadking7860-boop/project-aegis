use rusqlite::{Connection, Result, params};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Clone, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub event_type: String,
    pub timestamp: String,
    pub payload: Value,
}

#[derive(Debug, Clone, Serialize)]
pub struct StoredAlert {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub timestamp: String,
    pub description: String,
    pub evidence: Value,
    pub status: String,
    pub updated_at: Option<String>,
    pub analyst_note: Option<String>,
}

pub fn init_db(path: &str) -> Result<Connection> {
    let conn = Connection::open(path)?;
    conn.execute_batch(
        "PRAGMA journal_mode = WAL;
         PRAGMA synchronous = NORMAL;

         CREATE TABLE IF NOT EXISTS events (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             event_type TEXT NOT NULL,
             timestamp TEXT NOT NULL,
             payload TEXT NOT NULL
         );

         CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp);

         CREATE TABLE IF NOT EXISTS alerts (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             rule_id TEXT NOT NULL,
             title TEXT NOT NULL,
             severity TEXT NOT NULL,
             timestamp TEXT NOT NULL,
             description TEXT NOT NULL,
             evidence TEXT NOT NULL,
             status TEXT NOT NULL DEFAULT 'OPEN',
             updated_at TEXT,
             analyst_note TEXT
         );",
    )?;

    // Idempotent migration for pre-existing aegis.db databases
    let mut existing_cols = Vec::new();
    {
        let mut stmt = conn.prepare("PRAGMA table_info(alerts)")?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for col in rows {
            existing_cols.push(col?);
        }
    }

    if !existing_cols.iter().any(|c| c == "status") {
        conn.execute(
            "ALTER TABLE alerts ADD COLUMN status TEXT NOT NULL DEFAULT 'OPEN'",
            [],
        )?;
    }
    if !existing_cols.iter().any(|c| c == "updated_at") {
        conn.execute("ALTER TABLE alerts ADD COLUMN updated_at TEXT", [])?;
    }
    if !existing_cols.iter().any(|c| c == "analyst_note") {
        conn.execute("ALTER TABLE alerts ADD COLUMN analyst_note TEXT", [])?;
    }

    Ok(conn)
}

pub fn insert_event(
    conn: &Connection,
    event_type: &str,
    timestamp: &str,
    payload: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO events (event_type, timestamp, payload) VALUES (?1, ?2, ?3)",
        params![event_type, timestamp, payload],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn prune_old_events(conn: &Connection, cutoff_iso: &str) -> Result<usize> {
    let deleted = conn.execute(
        "DELETE FROM events WHERE timestamp < ?1",
        params![cutoff_iso],
    )?;
    Ok(deleted)
}

pub fn insert_alert(
    conn: &Connection,
    rule_id: &str,
    title: &str,
    severity: &str,
    timestamp: &str,
    description: &str,
    evidence: &str,
) -> Result<i64> {
    conn.execute(
        "INSERT INTO alerts (rule_id, title, severity, timestamp, description, evidence, status)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'OPEN')",
        params![rule_id, title, severity, timestamp, description, evidence],
    )?;
    Ok(conn.last_insert_rowid())
}

pub fn list_events(conn: &Connection, limit: i64) -> Result<Vec<StoredEvent>> {
    let mut stmt = conn.prepare(
        "SELECT id, event_type, timestamp, payload FROM events ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |row| {
        let raw_payload: String = row.get(3)?;
        Ok(StoredEvent {
            id: row.get(0)?,
            event_type: row.get(1)?,
            timestamp: row.get(2)?,
            payload: serde_json::from_str(&raw_payload).unwrap_or(Value::Null),
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

fn map_alert_row(row: &rusqlite::Row<'_>) -> Result<StoredAlert> {
    let raw_evidence: String = row.get(6)?;
    Ok(StoredAlert {
        id: row.get(0)?,
        rule_id: row.get(1)?,
        title: row.get(2)?,
        severity: row.get(3)?,
        timestamp: row.get(4)?,
        description: row.get(5)?,
        evidence: serde_json::from_str(&raw_evidence).unwrap_or(Value::Null),
        status: row.get(7)?,
        updated_at: row.get(8)?,
        analyst_note: row.get(9)?,
    })
}

pub fn list_alerts(
    conn: &Connection,
    status_filter: Option<&str>,
    limit: i64,
) -> Result<Vec<StoredAlert>> {
    let mut out = Vec::new();
    match status_filter {
        Some(status) => {
            let mut stmt = conn.prepare(
                "SELECT id, rule_id, title, severity, timestamp, description, evidence, status, updated_at, analyst_note
                 FROM alerts WHERE status = ?1 ORDER BY id DESC LIMIT ?2",
            )?;
            let rows = stmt.query_map(params![status, limit], map_alert_row)?;
            for row in rows {
                out.push(row?);
            }
        }
        None => {
            let mut stmt = conn.prepare(
                "SELECT id, rule_id, title, severity, timestamp, description, evidence, status, updated_at, analyst_note
                 FROM alerts ORDER BY id DESC LIMIT ?1",
            )?;
            let rows = stmt.query_map(params![limit], map_alert_row)?;
            for row in rows {
                out.push(row?);
            }
        }
    }
    Ok(out)
}

pub fn update_alert_triage(
    conn: &Connection,
    id: i64,
    status: &str,
    analyst_note: Option<&str>,
    updated_at: &str,
) -> Result<Option<StoredAlert>> {
    let changed = conn.execute(
        "UPDATE alerts
         SET status = ?1,
             updated_at = ?2,
             analyst_note = COALESCE(?3, analyst_note)
         WHERE id = ?4",
        params![status, updated_at, analyst_note, id],
    )?;

    if changed == 0 {
        return Ok(None);
    }

    let mut stmt = conn.prepare(
        "SELECT id, rule_id, title, severity, timestamp, description, evidence, status, updated_at, analyst_note
         FROM alerts WHERE id = ?1",
    )?;
    let alert = stmt.query_row(params![id], map_alert_row)?;
    Ok(Some(alert))
}

pub fn get_counts(conn: &Connection) -> Result<(i64, i64, i64)> {
    let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    let alerts: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
    let open_alerts: i64 = conn.query_row(
        "SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'",
        [],
        |r| r.get(0),
    )?;
    Ok((events, alerts, open_alerts))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prunes_expired_events_while_preserving_alerts() {
        let conn = init_db(":memory:").unwrap();

        insert_event(
            &conn,
            "process_started",
            "2026-11-01T00:00:00+00:00",
            r#"{"pid":100}"#,
        )
        .unwrap();
        insert_event(
            &conn,
            "process_started",
            "2026-12-09T00:00:00+00:00",
            r#"{"pid":200}"#,
        )
        .unwrap();
        insert_alert(
            &conn,
            "AEGIS-001",
            "Execution from Temporary Directory",
            "HIGH",
            "2026-11-01T00:00:00+00:00",
            "Old alert should remain",
            r#"[{"pid":100}]"#,
        )
        .unwrap();

        let deleted = prune_old_events(&conn, "2026-12-02T00:00:00+00:00").unwrap();
        assert_eq!(deleted, 1);

        let remaining_events = list_events(&conn, 10).unwrap();
        assert_eq!(remaining_events.len(), 1);
        assert_eq!(remaining_events[0].payload["pid"], 200);

        let remaining_alerts = list_alerts(&conn, None, 10).unwrap();
        assert_eq!(remaining_alerts.len(), 1);
    }
}
