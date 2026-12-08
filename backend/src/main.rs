mod db;

use axum::{
    Json, Router,
    extract::{Path, Query, State},
    http::StatusCode,
    response::sse::{Event, KeepAlive, Sse},
    routing::{get, patch, post},
};
use chrono::Utc;
use detection_engine::{DetectionEngine, SecurityEvent};
use rusqlite::Connection;
use serde::Deserialize;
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
    engine: Arc<Mutex<DetectionEngine>>,
    tx: broadcast::Sender<String>,
}

#[derive(Debug, Deserialize)]
struct AlertFilterQuery {
    status: Option<String>,
}

#[derive(Debug, Deserialize)]
struct TriageRequest {
    status: String,
    analyst_note: Option<String>,
}

fn normalize_triage_status(raw: &str) -> Option<&'static str> {
    match raw.trim().to_uppercase().as_str() {
        "OPEN" => Some("OPEN"),
        "ACKNOWLEDGED" => Some("ACKNOWLEDGED"),
        "RESOLVED" => Some("RESOLVED"),
        "FALSE_POSITIVE" => Some("FALSE_POSITIVE"),
        _ => None,
    }
}

async fn health(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let (events_count, alerts_count, open_alerts_count) =
        db::get_counts(&conn).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(json!({
        "status": "ok",
        "service": "project-aegis-backend",
        "events_count": events_count,
        "alerts_count": alerts_count,
        "open_alerts_count": open_alerts_count
    })))
}

async fn get_events(State(state): State<AppState>) -> Result<Json<Value>, StatusCode> {
    let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let events = db::list_events(&conn, 100).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(json!(events)))
}

async fn get_alerts(
    State(state): State<AppState>,
    Query(query): Query<AlertFilterQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let status_filter = match query.status.as_deref() {
        None => None,
        Some(s) if s.eq_ignore_ascii_case("ALL") || s.trim().is_empty() => None,
        Some(s) => match normalize_triage_status(s) {
            Some(valid) => Some(valid),
            None => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({
                        "error": "Invalid status filter. Expected OPEN, ACKNOWLEDGED, RESOLVED, FALSE_POSITIVE, or ALL."
                    })),
                ));
            }
        },
    };

    let conn = state.db.lock().map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Database lock failed" })),
        )
    })?;
    let alerts = db::list_alerts(&conn, status_filter, 100).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": "Failed to query alerts" })),
        )
    })?;
    Ok(Json(json!(alerts)))
}

async fn triage_alert(
    State(state): State<AppState>,
    Path(id): Path<i64>,
    Json(req): Json<TriageRequest>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let Some(normalized_status) = normalize_triage_status(&req.status) else {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({
                "error": "Invalid status. Expected OPEN, ACKNOWLEDGED, RESOLVED, or FALSE_POSITIVE."
            })),
        ));
    };

    let updated_at = Utc::now().to_rfc3339();
    let updated_alert = {
        let conn = state.db.lock().map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Database lock failed" })),
            )
        })?;
        db::update_alert_triage(
            &conn,
            id,
            normalized_status,
            req.analyst_note.as_deref(),
            &updated_at,
        )
        .map_err(|_| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "Failed to update alert" })),
            )
        })?
    };

    let Some(alert) = updated_alert else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({ "error": format!("Alert {} not found", id) })),
        ));
    };

    let _ = state.tx.send(
        json!({
            "kind": "alert_updated",
            "data": alert
        })
        .to_string(),
    );

    Ok(Json(json!(alert)))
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

    let triggered_alerts = match serde_json::from_value::<SecurityEvent>(payload.clone()) {
        Ok(sec_event) => {
            let mut engine = state
                .engine
                .lock()
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            engine.process_event(sec_event)
        }
        Err(_) => Vec::new(),
    };

    let event_id = {
        let conn = state.db.lock().map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let id = db::insert_event(&conn, &event_type, &timestamp, &payload_str)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

        for alert in &triggered_alerts {
            let alert_ts = alert.timestamp.to_rfc3339();
            let severity_str = alert.severity.as_str();
            let evidence_val =
                serde_json::to_value(&alert.evidence).unwrap_or_else(|_| json!([payload]));
            let evidence_str = evidence_val.to_string();

            let alert_id = db::insert_alert(
                &conn,
                alert.rule_id,
                alert.title,
                severity_str,
                &alert_ts,
                &alert.description,
                &evidence_str,
            )
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

            let _ = state.tx.send(
                json!({
                    "kind": "alert",
                    "data": {
                        "id": alert_id,
                        "rule_id": alert.rule_id,
                        "title": alert.title,
                        "severity": severity_str,
                        "timestamp": alert_ts,
                        "description": alert.description,
                        "evidence": evidence_val,
                        "status": "OPEN",
                        "updated_at": Value::Null,
                        "analyst_note": Value::Null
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
        engine: Arc::new(Mutex::new(DetectionEngine::new(5, 10))),
        tx,
    };

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/events", get(get_events))
        .route("/api/alerts", get(get_alerts))
        .route("/api/alerts/{id}", patch(triage_alert))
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
