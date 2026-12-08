mod db;

use axum::{
    Json, Router,
    body::Body,
    extract::{Path, Query, State},
    http::{Request, StatusCode, header},
    middleware::{self, Next},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
    routing::{get, patch, post},
};
use chrono::{Duration as ChronoDuration, Utc};
use detection_engine::{DetectionEngine, SecurityEvent};
use rusqlite::Connection;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    convert::Infallible,
    sync::{Arc, Mutex},
    time::Duration as StdDuration,
};
use tokio::{sync::broadcast, time};
use tokio_stream::{StreamExt, wrappers::BroadcastStream};
use tower_http::cors::CorsLayer;

const DEFAULT_RETENTION_DAYS: i64 = 7;
const PRUNE_INTERVAL_SECS: u64 = 3600;

#[derive(Clone)]
struct AppState {
    db: Arc<Mutex<Connection>>,
    engine: Arc<Mutex<DetectionEngine>>,
    tx: broadcast::Sender<String>,
    api_key: Option<Arc<String>>,
    retention_days: i64,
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

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

async fn require_bearer_auth(
    State(state): State<AppState>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let Some(expected_key) = state.api_key.as_deref() else {
        return next.run(req).await;
    };

    let provided_token = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .map(str::trim);

    match provided_token {
        Some(token) if constant_time_eq(token.as_bytes(), expected_key.as_bytes()) => {
            next.run(req).await
        }
        _ => (
            StatusCode::UNAUTHORIZED,
            Json(json!({
                "error": "Unauthorized: valid Authorization: Bearer <token> header required"
            })),
        )
            .into_response(),
    }
}

fn parse_retention_days() -> i64 {
    match std::env::var("AEGIS_EVENT_RETENTION_DAYS") {
        Ok(raw) => match raw.trim().parse::<i64>() {
            Ok(days) if days >= 0 => days,
            _ => {
                eprintln!(
                    "Invalid AEGIS_EVENT_RETENTION_DAYS='{}', defaulting to {} days",
                    raw, DEFAULT_RETENTION_DAYS
                );
                DEFAULT_RETENTION_DAYS
            }
        },
        Err(_) => DEFAULT_RETENTION_DAYS,
    }
}

fn run_retention_prune(db: &Arc<Mutex<Connection>>, retention_days: i64) -> Option<usize> {
    if retention_days <= 0 {
        return None;
    }
    let cutoff = (Utc::now() - ChronoDuration::days(retention_days)).to_rfc3339();
    let conn = db.lock().ok()?;
    db::prune_old_events(&conn, &cutoff).ok()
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
        "open_alerts_count": open_alerts_count,
        "retention_days": state.retention_days,
        "auth_enabled": state.api_key.is_some()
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

    let api_key = std::env::var("AEGIS_API_KEY")
        .ok()
        .map(|k| k.trim().to_string())
        .filter(|k| !k.is_empty())
        .map(Arc::new);
    let retention_days = parse_retention_days();

    let db = Arc::new(Mutex::new(conn));

    if retention_days > 0 {
        let initial_pruned = run_retention_prune(&db, retention_days).unwrap_or(0);
        println!(
            "Event retention policy: {} days (pruned {} expired events on startup)",
            retention_days, initial_pruned
        );

        let prune_db = Arc::clone(&db);
        tokio::spawn(async move {
            let mut ticker = time::interval(StdDuration::from_secs(PRUNE_INTERVAL_SECS));
            ticker.tick().await; // skip immediate first tick (already pruned on startup)
            loop {
                ticker.tick().await;
                if let Some(deleted) = run_retention_prune(&prune_db, retention_days)
                    && deleted > 0
                {
                    println!(
                        "Pruned {} expired telemetry events older than {} days",
                        deleted, retention_days
                    );
                }
            }
        });
    } else {
        println!("Event retention policy: disabled (AEGIS_EVENT_RETENTION_DAYS=0)");
    }

    let state = AppState {
        db,
        engine: Arc::new(Mutex::new(DetectionEngine::new(5, 10))),
        tx,
        api_key: api_key.clone(),
        retention_days,
    };

    let protected_routes = Router::new()
        .route("/api/ingest", post(ingest_event))
        .route("/api/alerts/{id}", patch(triage_alert))
        .route_layer(middleware::from_fn_with_state(
            state.clone(),
            require_bearer_auth,
        ));

    let app = Router::new()
        .route("/api/health", get(health))
        .route("/api/events", get(get_events))
        .route("/api/alerts", get(get_alerts))
        .route("/api/stream", get(stream_events))
        .merge(protected_routes)
        .layer(CorsLayer::permissive())
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:3001")
        .await
        .expect("Failed to bind port 3001");

    println!(
        "=== PROJECT AEGIS Backend API Listening on http://0.0.0.0:3001 (auth={}) ===",
        if api_key.is_some() {
            "enabled"
        } else {
            "disabled"
        }
    );
    axum::serve(listener, app).await.unwrap();
}
