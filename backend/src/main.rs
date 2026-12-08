mod db;

use axum::{
    Json, Router,
    extract::State,
    http::StatusCode,
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, post},
};
use chrono::Utc;
use rusqlite::Connection;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
};
use tokio::sync::broadcast;
use tokio_stream::{StreamExt, wrappers::BroadcastStream};
use tower_http::cors::CorsLayer;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    tx: broadcast::Sender<String>,
}

async fn health(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (events_count, alerts_count) =
        db::get_counts(&conn).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(json!({
        "status": "ok",
        "service": "project-aegis-backend",
        "events_count": events_count,
        "alerts_count": alerts_count
    })))
}

async fn get_events(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let events = db::list_events(&conn, 100).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!(events)))
}

async fn get_alerts(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let alerts = db::list_alerts(&conn, 100).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!(alerts)))
}

async fn ingest_event(
    State(state): State<AppState>,
    Json(payload): Json<Value>,
) -> Result<Json<Value>, StatusCode> {
    let event_type = payload
        .get("event_type")
        .and_then(|v| v.as_str())
        .unwrap_or("unknown")
        .to_string();
    let timestamp = payload
        .get("timestamp")
        .and_then(|v| v.as_str())
        .map(String::from)
        .unwrap_or_else(|| Utc::now().to_rfc3339());
    let payload_str = payload.to_string();

    let mut triggered_alerts = Vec::new();
    if event_type == "process_started" {
        let cmdline = payload.get("cmdline").and_then(|v| v.as_str()).unwrap_or("");
        let name = payload.get("name").and_then(|v| v.as_str()).unwrap_or("unknown");
        let pid = payload.get("pid").and_then(|v| v.as_u64()).unwrap_or(0);

        let exe = payload.get("exe").and_then(|v| v.as_str()).unwrap_or("");
        let temp_dirs = ["/tmp/", "/dev/shm/", "/var/tmp/"];

        // Strip trailing " (/path/to/exe)" annotation added by aegis-ebpf before tokenizing argv
        let raw_args = if !exe.is_empty() {
            cmdline
                .strip_suffix(&format!(" ({})", exe))
                .unwrap_or(cmdline)
        } else {
            cmdline
        };
        let mut tokens = raw_args.split_whitespace();
        let argv0 = tokens.next().unwrap_or("");
        let bin_name = std::path::Path::new(if !exe.is_empty() { exe } else { argv0 })
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");

        let is_interpreter = matches!(
            bin_name,
            "sh" | "bash" | "dash" | "zsh" | "python" | "python3" | "perl" | "ruby" | "php" | "node"
        );

        let mut script_in_temp = false;
        if is_interpreter {
            for arg in tokens {
                if arg == "-c" || arg == "-e" {
                    break;
                }
                if !arg.starts_with('-') && temp_dirs.iter().any(|p| arg.starts_with(p)) {
                    script_in_temp = true;
                    break;
                }
            }
        }

        let ran_from_temp =
            temp_dirs.iter().any(|p| exe.starts_with(p) || argv0.starts_with(p)) || script_in_temp;

        if ran_from_temp {
            triggered_alerts.push((
                "AEGIS-001",
                "Execution from Temporary Directory",
                "HIGH",
                format!("Process '{}' (PID {}) ran from temp storage: {}", name, pid, cmdline),
            ));
        }
        if ["/dev/tcp/", "bash -i", "nc -e", "| bash", "| sh"]
            .iter()
            .any(|s| cmdline.contains(s))
        {
            triggered_alerts.push((
                "AEGIS-002",
                "Suspicious Shell / Reverse-Shell Pattern",
                "CRITICAL",
                format!("Process '{}' (PID {}) matched reverse-shell signature: {}", name, pid, cmdline),
            ));
        }
    }

    let event_id = {
        let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let id = db::insert_event(&conn, &event_type, &timestamp, &payload_str)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        for (rule_id, title, severity, desc) in &triggered_alerts {
            let evidence = json!([payload]).to_string();
            let alert_id = db::insert_alert(
                &conn, rule_id, title, severity, &timestamp, desc, &evidence,
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

            let _ = state.tx.send(
                json!({
                    "kind": "alert",
                    "data": {
                        "id": alert_id,
                        "rule_id": rule_id,
                        "title": title,
                        "severity": severity,
                        "timestamp": timestamp,
                        "description": desc,
                        "evidence": [payload]
                    }
                })
                .to_string(),
            );
        }
        id
    };

    let _ = state.tx.send(
        json!({
            "kind": "event",
            "data": {
                "id": event_id,
                "event_type": event_type,
                "timestamp": timestamp,
                "payload": payload
            }
        })
        .to_string(),
    );

    Ok(Json(json!({
        "status": "ingested",
        "event_id": event_id,
        "alerts_triggered": triggered_alerts.len()
    })))
}

async fn stream_events(
    State(state): State<AppState>,
) -> Sse<impl tokio_stream::Stream<Item = Result<Event, Infallible>>> {
    let rx = state.tx.subscribe();
    let stream = BroadcastStream::new(rx).filter_map(|msg| match msg {
        Ok(payload) => Some(Ok(Event::default().data(payload))),
        Err(_) => None,
    });

    Sse::new(stream).keep_alive(KeepAlive::default())
}

#[tokio::main]
async fn main() {
    let conn = db::init_db("aegis.db").expect("Failed to initialize SQLite database");
    let (tx, _rx) = broadcast::channel::<String>(256);

    let state = AppState {
        db: Arc::new(Mutex::new(conn)),
        tx,
    };

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/events", get(get_events))
        .route("/api/alerts", get(get_alerts))
        .route("/api/ingest", post(ingest_event))
        .route("/api/stream", get(stream_events))
        .layer(CorsLayer::permissive())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3001")
        .await
        .expect("Failed to bind port 3001");

    println!("=== PROJECT AEGIS Backend API Listening on http://0.0.0.0:3001 ===");
    axum::serve(listener, app).await.unwrap();
}
