use rusqlite::{Connection, Result, params};
use serde::Serialize;
use serde_json::Value;

#[derive(Debug, Serialize)]
pub struct StoredEvent {
    pub id: i64,
    pub event_type: String,
    pub timestamp: String,
    pub payload: Value,
}

#[derive(Debug, Serialize)]
pub struct StoredAlert {
    pub id: i64,
    pub rule_id: String,
    pub title: String,
    pub severity: String,
    pub timestamp: String,
    pub description: String,
    pub evidence: Value,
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

         CREATE TABLE IF NOT EXISTS alerts (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             rule_id TEXT NOT NULL,
             title TEXT NOT NULL,
             severity TEXT NOT NULL,
             timestamp TEXT NOT NULL,
             description TEXT NOT NULL,
             evidence TEXT NOT NULL
         );",
    )?;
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
        "INSERT INTO alerts (rule_id, title, severity, timestamp, description, evidence)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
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

pub fn list_alerts(conn: &Connection, limit: i64) -> Result<Vec<StoredAlert>> {
    let mut stmt = conn.prepare(
        "SELECT id, rule_id, title, severity, timestamp, description, evidence
         FROM alerts ORDER BY id DESC LIMIT ?1",
    )?;
    let rows = stmt.query_map(params![limit], |row| {
        let raw_evidence: String = row.get(6)?;
        Ok(StoredAlert {
            id: row.get(0)?,
            rule_id: row.get(1)?,
            title: row.get(2)?,
            severity: row.get(3)?,
            timestamp: row.get(4)?,
            description: row.get(5)?,
            evidence: serde_json::from_str(&raw_evidence).unwrap_or(Value::Null),
        })
    })?;

    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

pub fn get_counts(conn: &Connection) -> Result<(i64, i64)> {
    let events: i64 = conn.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    let alerts: i64 = conn.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0))?;
    Ok((events, alerts))
}
