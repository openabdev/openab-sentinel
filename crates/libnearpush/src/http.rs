use axum::body::Bytes;
use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post};
use axum::{Extension, Json, Router};
use futures_util::StreamExt;
use serde::Deserialize;
use time::OffsetDateTime;

use crate::auth::{require_trusted_peer, PeerIdentity};
use crate::error::GateError;
use crate::store::GateStore;
use crate::types::{
    EventStatus, PairingCompleteRequest, PairingOptionsRequest, PairingOptionsResponse,
    RevokeDeviceResponse, SignedDecisionRequest, UpdateApnsRequest,
};

/// Maximum body size allowed on `POST /api/v1/pairing/complete` (16 KiB).
pub const PAIRING_COMPLETE_MAX_BYTES: usize = 16 * 1024;

const PLACEHOLDER_SPA_HTML: &str = r#"<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>Sentinel Gate</title></head>
<body data-theme="style-b">
  <main id="sentinel-gate-app">
    <h1>Sentinel Gate</h1>
    <p>Card web app placeholder (Style B default).</p>
  </main>
</body>
</html>"#;

/// Builds the Axum router mounting all frozen v1 Sentinel Gate endpoints.
///
/// Callers must attach a `PeerIdentity` request extension via their tailnet
/// `oab-tailnet-identity` WhoIs Enforce middleware. Requests without a verified
/// `PeerIdentity` fail closed with `403 untrusted_peer` on all `/api/v1/*` routes.
pub fn build_router(store: GateStore) -> Router {
    let pairing_complete_route = Router::new()
        .route("/api/v1/pairing/complete", post(pairing_complete))
        .layer(DefaultBodyLimit::max(PAIRING_COMPLETE_MAX_BYTES));

    Router::new()
        .route("/", get(spa_index))
        .route("/.well-known/sentinel-gate", get(well_known))
        .route("/api/v1/pairing/options", post(pairing_options))
        .merge(pairing_complete_route)
        .route("/api/v1/devices/{device_id}/apns", patch(update_apns))
        .route("/api/v1/devices/{device_id}", delete(revoke_device))
        .route("/api/v1/events/stream", get(events_stream))
        .route("/api/v1/events", get(list_events))
        .route("/api/v1/events/{event_id}", get(get_event))
        .route("/api/v1/decisions", post(submit_decision))
        .with_state(store)
}

async fn spa_index() -> Html<&'static str> {
    Html(PLACEHOLDER_SPA_HTML)
}

async fn well_known(State(store): State<GateStore>) -> impl IntoResponse {
    Json(store.config().well_known())
}

async fn pairing_options(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Option<Json<PairingOptionsRequest>>,
) -> Result<Json<PairingOptionsResponse>, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let _ = body;
    let challenge = store.issue_pairing_challenge(&peer.tailnet_identity);
    Ok(Json(PairingOptionsResponse {
        rp_id: store.config().rp_id.clone(),
        rp_name: store.config().rp_name.clone(),
        challenge,
        tailnet_identity: peer.tailnet_identity.clone(),
    }))
}

async fn pairing_complete(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    raw_body: Result<Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let bytes = raw_body.map_err(|_| {
        GateError::payload_too_large(format!(
            "pairing/complete body exceeds {PAIRING_COMPLETE_MAX_BYTES} bytes"
        ))
    })?;
    if bytes.len() > PAIRING_COMPLETE_MAX_BYTES {
        return Err(GateError::payload_too_large(format!(
            "pairing/complete body exceeds {PAIRING_COMPLETE_MAX_BYTES} bytes"
        )));
    }
    let req: PairingCompleteRequest = serde_json::from_slice(&bytes)
        .map_err(|err| GateError::invalid_request(format!("invalid JSON body: {err}")))?;
    let profile = store.enroll_device(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::CREATED, Json(profile)))
}

async fn update_apns(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
    Json(req): Json<UpdateApnsRequest>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let updated = store.update_apns(
        &device_id,
        &peer.tailnet_identity,
        req.apns_token,
        req.apns_environment,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(updated)))
}

async fn revoke_device(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let revoked = store.revoke_device(&device_id, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((
        StatusCode::OK,
        Json(RevokeDeviceResponse {
            device_id: revoked.device_id,
            revoked: revoked.revoked,
        }),
    ))
}

#[derive(Deserialize)]
struct EventsQuery {
    since: Option<u64>,
    status: Option<EventStatus>,
}

async fn list_events(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Query(query): Query<EventsQuery>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    if !store.is_enrolled_peer(&peer.tailnet_identity) {
        return Err(GateError::unenrolled_device(
            "peer is not enrolled in any active device profile",
        ));
    }
    let events = store.list_events(query.since, query.status, OffsetDateTime::now_utc());
    Ok((StatusCode::OK, Json(events)))
}

async fn get_event(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(event_id): Path<String>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    if !store.is_enrolled_peer(&peer.tailnet_identity) {
        return Err(GateError::unenrolled_device(
            "peer is not enrolled in any active device profile",
        ));
    }
    let event = store.get_event(&event_id, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(event)))
}

#[derive(Deserialize)]
struct StreamQuery {
    since: Option<u64>,
}

async fn events_stream(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Query(query): Query<StreamQuery>,
    ws: WebSocketUpgrade,
) -> Result<Response, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    if !store.is_enrolled_peer(&peer.tailnet_identity) {
        return Err(GateError::unenrolled_device(
            "peer is not enrolled in any active device profile",
        ));
    }
    let identity = peer.tailnet_identity.clone();
    let since = query.since;
    Ok(ws.on_upgrade(move |socket| handle_ws(socket, store, identity, since)))
}

async fn handle_ws(mut socket: WebSocket, store: GateStore, identity: String, since: Option<u64>) {
    // Register presence for the lifetime of this socket (online => suppress APNs).
    let _presence = store.ws_connected(&identity);
    let mut rx = store.subscribe();

    // Send catch-up events with cursor > since.
    let backlog = store.list_events(since, None, OffsetDateTime::now_utc());
    for event in backlog {
        if let Ok(json) = serde_json::to_string(&event) {
            if socket.send(Message::Text(json.into())).await.is_err() {
                return;
            }
        }
    }

    loop {
        tokio::select! {
            recv = rx.recv() => {
                match recv {
                    Ok(event) => {
                        if let Ok(json) = serde_json::to_string(&event) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                    _ => {}
                }
            }
        }
    }
}

async fn submit_decision(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Json(req): Json<SignedDecisionRequest>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let outcome = store.submit_decision(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(outcome)))
}
