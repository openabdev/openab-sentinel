use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::extract::ws::{close_code, CloseFrame, Message, WebSocket, WebSocketUpgrade};
use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, Method, StatusCode};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, patch, post, put};
use axum::{Extension, Json, Router};
use futures_util::StreamExt;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::json;
use time::OffsetDateTime;
use tokio::time::Instant;

use crate::auth::{require_trusted_peer, require_verified_user_peer, PeerIdentity};
use crate::error::GateError;
use crate::store::GateStore;
use crate::sync::{
    normalize_sync_identity, ClientSyncMessage, ServerSyncMessage, SnapshotReason, SyncHandshake,
};
use crate::types::{
    DisplayLocale, EventStatus, PairingCompleteRequest, PairingOptionsRequest,
    PairingOptionsResponse, PasskeyAuthCompleteRequest, PasskeyAuthOptionsRequest,
    PasskeyRegisterCompleteRequest, PasskeyRegisterOptionsRequest, RegisterStepUpKeyRequest,
    RevokeDeviceResponse, SignedAutopilotToggleRequest, SignedDecisionRequest,
    StepUpKeyChallengeRequest, TierOverrideDirection, TierOverrideLevel,
    TierOverridePushNotification, TierOverrideStepUpChallengeRequest, UpdateApnsRequest,
    UpdateAutopilotPreferencesRequest, UpdateFcmRequest, UpdateLocaleRequest,
    UpdateTierOverrideRequest,
};

/// Maximum body size allowed on `POST /api/v1/pairing/complete` (16 KiB).
pub const PAIRING_COMPLETE_MAX_BYTES: usize = 16 * 1024;

/// Maximum body size allowed on Passkey `/complete` endpoints (16 KiB).
pub const PASSKEY_COMPLETE_MAX_BYTES: usize = 16 * 1024;

/// Maximum body size for other JSON API endpoints (64 KiB).
const DEFAULT_JSON_MAX_BYTES: usize = 64 * 1024;

/// Server WebSocket ping interval.
pub const WS_PING_INTERVAL: Duration = Duration::from_secs(30);

/// Server WebSocket idle timeout before closing a zombie connection.
pub const WS_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

/// HTTP response header carrying the store's monotonic high-water cursor on `GET /api/v1/events`.
pub const HEADER_LATEST_CURSOR: &str = "x-sentinel-latest-cursor";

/// HTTP response header carrying the ephemeral `GateStore` boot identifier on `GET /api/v1/events`.
pub const HEADER_INSTANCE_ID: &str = "x-sentinel-instance-id";

/// HTTP response header carrying the persistent SQLite sync `stream_epoch` (`#422`).
pub const HEADER_SYNC_EPOCH: &str = "x-sentinel-sync-epoch";

/// HTTP response header carrying the monotonic global `seq` at response time (`#422`).
pub const HEADER_SYNC_SEQ: &str = "x-sentinel-sync-seq";

/// HTTP response header carrying the minimum `seq` retained for replay (`#422`).
pub const HEADER_OLDEST_RETAINED_SEQ: &str = "x-sentinel-oldest-retained-seq";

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

/// Neutral inventory of every HTTP route mounted by [`build_router`].
///
/// Each variant corresponds to a single `(method, path)` handler. Callers such as
/// `ap-proxy` classify every variant exhaustively so adding a route to [`build_router`]
/// without an explicit allow/deny decision fails to compile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GateRoute {
    SpaIndex,
    WellKnown,
    AppleAppSiteAssociation,
    PairingOptions,
    PairingComplete,
    PasskeyRegisterOptions,
    PasskeyRegisterComplete,
    PasskeyAuthOptions,
    PasskeyAuthComplete,
    UpdateApns,
    DeleteApns,
    UpdateFcm,
    DeleteFcm,
    UpdateLocale,
    RevokeDevice,
    EventsStream,
    ListEvents,
    GetEvent,
    SubmitDecision,
    GetAutopilotStatus,
    SetAutopilotMode,
    UpdateAutopilotPreferences,
    GetTierOverrides,
    TierOverrideStepUpKeyChallenge,
    RegisterTierOverrideStepUpKey,
    TierOverrideStepUpChallenge,
    UpdateTierOverride,
}

impl GateRoute {
    /// Complete ordered list of every route mounted by [`build_router`].
    ///
    /// Hardening note: `ALL` is hand-maintained because `std::mem::variant_count` is unstable
    /// and keeping the plain enum avoids macro indirection for rustdoc/navigation.
    /// `gate_route_catalog_has_unique_method_path_pairs` guards against duplicate entries in
    /// `ALL`, and exhaustive matches in `method()`, `path()`, `build_router()`, and `ap-proxy`'s
    /// `gate_route_policy()` fail to compile when a variant is added. Neither the compiler nor
    /// the catalog test checks that every variant is present in `ALL`, so adding a variant
    /// requires updating `ALL` manually. If route churn increases, generating both the enum and
    /// `ALL` from a `macro_rules!` table would enforce completeness at compile time.
    pub const ALL: &'static [GateRoute] = &[
        Self::SpaIndex,
        Self::WellKnown,
        Self::AppleAppSiteAssociation,
        Self::PairingOptions,
        Self::PairingComplete,
        Self::PasskeyRegisterOptions,
        Self::PasskeyRegisterComplete,
        Self::PasskeyAuthOptions,
        Self::PasskeyAuthComplete,
        Self::UpdateApns,
        Self::DeleteApns,
        Self::UpdateFcm,
        Self::DeleteFcm,
        Self::UpdateLocale,
        Self::RevokeDevice,
        Self::EventsStream,
        Self::ListEvents,
        Self::GetEvent,
        Self::SubmitDecision,
        Self::GetAutopilotStatus,
        Self::SetAutopilotMode,
        Self::UpdateAutopilotPreferences,
        Self::GetTierOverrides,
        Self::TierOverrideStepUpKeyChallenge,
        Self::RegisterTierOverrideStepUpKey,
        Self::TierOverrideStepUpChallenge,
        Self::UpdateTierOverride,
    ];

    /// HTTP method handled by this route.
    pub const fn method(self) -> Method {
        match self {
            Self::SpaIndex
            | Self::WellKnown
            | Self::AppleAppSiteAssociation
            | Self::EventsStream
            | Self::ListEvents
            | Self::GetEvent
            | Self::GetAutopilotStatus
            | Self::GetTierOverrides => Method::GET,
            Self::PairingOptions
            | Self::PairingComplete
            | Self::PasskeyRegisterOptions
            | Self::PasskeyRegisterComplete
            | Self::PasskeyAuthOptions
            | Self::PasskeyAuthComplete
            | Self::SubmitDecision
            | Self::SetAutopilotMode
            | Self::TierOverrideStepUpKeyChallenge
            | Self::RegisterTierOverrideStepUpKey
            | Self::TierOverrideStepUpChallenge => Method::POST,
            Self::UpdateAutopilotPreferences | Self::UpdateTierOverride => Method::PUT,
            Self::UpdateApns | Self::UpdateFcm | Self::UpdateLocale => Method::PATCH,
            Self::DeleteApns | Self::DeleteFcm | Self::RevokeDevice => Method::DELETE,
        }
    }

    /// Axum route path pattern for this route.
    pub const fn path(self) -> &'static str {
        match self {
            Self::SpaIndex => "/",
            Self::WellKnown => "/.well-known/sentinel-gate",
            Self::AppleAppSiteAssociation => "/.well-known/apple-app-site-association",
            Self::PairingOptions => "/api/v1/pairing/options",
            Self::PairingComplete => "/api/v1/pairing/complete",
            Self::PasskeyRegisterOptions => "/api/v1/passkey/register/options",
            Self::PasskeyRegisterComplete => "/api/v1/passkey/register/complete",
            Self::PasskeyAuthOptions => "/api/v1/passkey/auth/options",
            Self::PasskeyAuthComplete => "/api/v1/passkey/auth/complete",
            Self::UpdateApns | Self::DeleteApns => "/api/v1/devices/{device_id}/apns",
            Self::UpdateFcm | Self::DeleteFcm => "/api/v1/devices/{device_id}/fcm",
            Self::UpdateLocale => "/api/v1/devices/{device_id}/locale",
            Self::RevokeDevice => "/api/v1/devices/{device_id}",
            Self::EventsStream => "/api/v1/events/stream",
            Self::ListEvents => "/api/v1/events",
            Self::GetEvent => "/api/v1/events/{event_id}",
            Self::SubmitDecision => "/api/v1/decisions",
            Self::GetAutopilotStatus
            | Self::SetAutopilotMode
            | Self::UpdateAutopilotPreferences => "/api/v1/autopilot",
            Self::GetTierOverrides | Self::UpdateTierOverride => "/api/v1/tier-overrides",
            Self::TierOverrideStepUpKeyChallenge => "/api/v1/tier-overrides/step-up/key/challenge",
            Self::RegisterTierOverrideStepUpKey => "/api/v1/tier-overrides/step-up/key",
            Self::TierOverrideStepUpChallenge => "/api/v1/tier-overrides/step-up/challenge",
        }
    }
}

/// Builds the Axum router mounting all frozen v1 Sentinel Gate endpoints.
///
/// Callers must attach a `PeerIdentity` request extension via their tailnet
/// `oab-tailnet-identity` WhoIs Enforce middleware. Requests without a verified
/// `PeerIdentity` fail closed with `403 untrusted_peer` on all `/api/v1/*` routes.
pub fn build_router(store: GateStore) -> Router {
    let mut router = Router::new();
    for &route in GateRoute::ALL {
        let handler = match route {
            GateRoute::SpaIndex => get(spa_index),
            GateRoute::WellKnown => get(well_known),
            GateRoute::AppleAppSiteAssociation => get(apple_app_site_association),
            GateRoute::PairingOptions => post(pairing_options),
            GateRoute::PairingComplete => post(pairing_complete),
            GateRoute::PasskeyRegisterOptions => post(passkey_register_options),
            GateRoute::PasskeyRegisterComplete => post(passkey_register_complete),
            GateRoute::PasskeyAuthOptions => post(passkey_auth_options),
            GateRoute::PasskeyAuthComplete => post(passkey_auth_complete),
            GateRoute::UpdateApns => patch(update_apns),
            GateRoute::DeleteApns => delete(delete_apns),
            GateRoute::UpdateFcm => patch(update_fcm),
            GateRoute::DeleteFcm => delete(delete_fcm),
            GateRoute::UpdateLocale => patch(update_locale),
            GateRoute::RevokeDevice => delete(revoke_device),
            GateRoute::EventsStream => get(events_stream),
            GateRoute::ListEvents => get(list_events),
            GateRoute::GetEvent => get(get_event),
            GateRoute::SubmitDecision => post(submit_decision),
            GateRoute::GetAutopilotStatus => get(get_autopilot_status),
            GateRoute::SetAutopilotMode => post(set_autopilot_mode),
            GateRoute::UpdateAutopilotPreferences => put(update_autopilot_preferences),
            GateRoute::GetTierOverrides => get(get_tier_overrides),
            GateRoute::TierOverrideStepUpKeyChallenge => post(tier_override_step_up_key_challenge),
            GateRoute::RegisterTierOverrideStepUpKey => post(register_tier_override_step_up_key),
            GateRoute::TierOverrideStepUpChallenge => post(tier_override_step_up_challenge),
            GateRoute::UpdateTierOverride => put(update_tier_override),
        };
        router = router.route(route.path(), handler);
    }
    router.with_state(store)
}

async fn read_json_body<T: DeserializeOwned>(body: Body, max_bytes: usize) -> Result<T, GateError> {
    let bytes = to_bytes(body, max_bytes).await.map_err(|err| {
        if err.into_inner().is::<http_body_util::LengthLimitError>() {
            GateError::payload_too_large(format!("request body exceeds {max_bytes} bytes"))
        } else {
            GateError::invalid_request("failed to read request body")
        }
    })?;
    serde_json::from_slice(&bytes)
        .map_err(|err| GateError::invalid_request(format!("invalid JSON body: {err}")))
}

/// Strict JSON validator rejecting duplicate object keys at any nesting depth (`#460`).
fn parse_json_no_dup_keys(bytes: &[u8]) -> Result<serde_json::Value, String> {
    use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
    use std::fmt;

    struct StrictValue;

    impl<'de> DeserializeSeed<'de> for StrictValue {
        type Value = serde_json::Value;

        fn deserialize<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> Result<Self::Value, D::Error> {
            struct StrictVisitor;

            impl<'de> Visitor<'de> for StrictVisitor {
                type Value = serde_json::Value;

                fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                    f.write_str("any valid JSON value without duplicate object keys")
                }

                fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Bool(v))
                }
                fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }
                fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Number(v.into()))
                }
                fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Self::Value, E> {
                    serde_json::Number::from_f64(v)
                        .map(serde_json::Value::Number)
                        .ok_or_else(|| E::custom("non-finite JSON number"))
                }
                fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v.to_owned()))
                }
                fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::String(v))
                }
                fn visit_none<E>(self) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }
                fn visit_unit<E>(self) -> Result<Self::Value, E> {
                    Ok(serde_json::Value::Null)
                }
                fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(elem) = seq.next_element_seed(StrictValue)? {
                        out.push(elem);
                    }
                    Ok(serde_json::Value::Array(out))
                }
                fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                    let mut out = serde_json::Map::new();
                    while let Some(k) = map.next_key::<String>()? {
                        if out.contains_key(&k) {
                            return Err(serde::de::Error::custom(format!(
                                "duplicate JSON key '{k}'"
                            )));
                        }
                        let v = map.next_value_seed(StrictValue)?;
                        out.insert(k, v);
                    }
                    Ok(serde_json::Value::Object(out))
                }
            }

            deserializer.deserialize_any(StrictVisitor)
        }
    }

    let mut de = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue
        .deserialize(&mut de)
        .map_err(|err| err.to_string())?;
    de.end().map_err(|err| err.to_string())?;
    Ok(value)
}

async fn read_json_body_no_dup_keys<T: DeserializeOwned>(
    body: Body,
    max_bytes: usize,
) -> Result<T, GateError> {
    let bytes = to_bytes(body, max_bytes).await.map_err(|err| {
        if err.into_inner().is::<http_body_util::LengthLimitError>() {
            GateError::payload_too_large(format!("request body exceeds {max_bytes} bytes"))
        } else {
            GateError::invalid_request("failed to read request body")
        }
    })?;
    parse_json_no_dup_keys(&bytes)
        .map_err(|err| GateError::invalid_request(format!("invalid JSON body: {err}")))?;
    serde_json::from_slice(&bytes)
        .map_err(|err| GateError::invalid_request(format!("invalid JSON body: {err}")))
}

async fn spa_index() -> Html<&'static str> {
    Html(PLACEHOLDER_SPA_HTML)
}

async fn well_known(State(store): State<GateStore>) -> impl IntoResponse {
    Json(store.config().well_known())
}

async fn apple_app_site_association(State(store): State<GateStore>) -> impl IntoResponse {
    let app_id = store.config().apple_app_id.clone();
    Json(json!({
        "webcredentials": {
            "apps": [app_id]
        }
    }))
}

async fn pairing_options(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<Json<PairingOptionsResponse>, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    // Accept empty body or valid JSON PairingOptionsRequest.
    let bytes = to_bytes(body, DEFAULT_JSON_MAX_BYTES)
        .await
        .map_err(|_| GateError::invalid_request("failed to read pairing/options body"))?;
    if !bytes.is_empty() {
        let _req: PairingOptionsRequest = serde_json::from_slice(&bytes)
            .map_err(|err| GateError::invalid_request(format!("invalid JSON body: {err}")))?;
    }
    let resp = store.issue_pairing_challenge(&peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok(Json(resp))
}

async fn pairing_complete(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: PairingCompleteRequest = read_json_body(body, PAIRING_COMPLETE_MAX_BYTES).await?;
    let profile = store.enroll_device(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::CREATED, Json(profile)))
}

async fn passkey_register_options(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: PasskeyRegisterOptionsRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let resp = store.issue_passkey_register_options(
        &req.device_id,
        &peer.tailnet_identity,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn passkey_register_complete(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: PasskeyRegisterCompleteRequest =
        read_json_body(body, PASSKEY_COMPLETE_MAX_BYTES).await?;
    let cred = store.complete_passkey_registration(
        &req,
        &peer.tailnet_identity,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::CREATED, Json(cred)))
}

async fn passkey_auth_options(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: PasskeyAuthOptionsRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let resp = store.issue_passkey_auth_options_with_binding(
        &req.device_id,
        &peer.tailnet_identity,
        req.action_binding,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn passkey_auth_complete(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: PasskeyAuthCompleteRequest = read_json_body(body, PASSKEY_COMPLETE_MAX_BYTES).await?;
    let session =
        store.complete_passkey_auth(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(session)))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let token = raw
        .strip_prefix("Bearer ")
        .or_else(|| raw.strip_prefix("bearer "))?;
    let trimmed = token.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

async fn update_apns(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: UpdateApnsRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let updated = store.update_apns(
        &device_id,
        &peer.tailnet_identity,
        req.apns_token,
        req.apns_environment,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(updated)))
}

async fn delete_apns(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let updated = store.clear_apns(
        &device_id,
        &peer.tailnet_identity,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(updated)))
}

async fn update_fcm(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: UpdateFcmRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let updated = store.update_fcm(
        &device_id,
        &peer.tailnet_identity,
        req.fcm_token,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(updated)))
}

async fn delete_fcm(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let updated = store.clear_fcm(
        &device_id,
        &peer.tailnet_identity,
        OffsetDateTime::now_utc(),
    )?;
    Ok((StatusCode::OK, Json(updated)))
}

async fn update_locale(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    Path(device_id): Path<String>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: UpdateLocaleRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let updated = store.update_device_locale(
        &device_id,
        &peer.tailnet_identity,
        &req.locale,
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
    let revoked = store.revoke_device(
        &device_id,
        &peer.tailnet_identity,
        OffsetDateTime::now_utc(),
    )?;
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
    locale: Option<String>,
}

fn resolve_display_locale(
    store: &GateStore,
    device_id: &str,
    query_locale: Option<&str>,
) -> DisplayLocale {
    match query_locale {
        Some(raw) => DisplayLocale::parse_allowlisted(Some(raw)),
        None => store.device_locale(device_id),
    }
}

async fn list_events(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
    query: Result<Query<EventsQuery>, axum::extract::rejection::QueryRejection>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let Query(query) =
        query.map_err(|err| GateError::invalid_request(format!("invalid query params: {err}")))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (device_id, _session_hash) = store.check_peer_feed_access_with_session(
        &peer.tailnet_identity,
        bearer.as_deref(),
        now,
    )?;
    let locale = resolve_display_locale(&store, &device_id, query.locale.as_deref());
    let (events, sync_meta) = store.list_events_with_sync_meta_for_identity(
        &peer.tailnet_identity,
        query.since,
        query.status,
        now,
    );
    let events: Vec<_> = events
        .into_iter()
        .map(|ev| store.localize_event(ev, locale))
        .collect();
    let mut resp = (StatusCode::OK, Json(events)).into_response();
    if let Ok(val) = sync_meta.latest_seq.to_string().parse() {
        resp.headers_mut().insert(HEADER_LATEST_CURSOR, val);
    }
    if let Ok(val) = store.instance_id().parse() {
        resp.headers_mut().insert(HEADER_INSTANCE_ID, val);
    }
    if let Ok(val) = sync_meta.epoch.parse() {
        resp.headers_mut().insert(HEADER_SYNC_EPOCH, val);
    }
    if let Ok(val) = sync_meta.latest_seq.to_string().parse() {
        resp.headers_mut().insert(HEADER_SYNC_SEQ, val);
    }
    if let Ok(val) = sync_meta.oldest_retained_seq.to_string().parse() {
        resp.headers_mut().insert(HEADER_OLDEST_RETAINED_SEQ, val);
    }
    Ok(resp)
}

#[derive(Deserialize)]
struct LocaleQuery {
    locale: Option<String>,
}

async fn get_event(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
    query: Result<Query<LocaleQuery>, axum::extract::rejection::QueryRejection>,
    Path(event_id): Path<String>,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let Query(query) =
        query.map_err(|err| GateError::invalid_request(format!("invalid query params: {err}")))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (device_id, _session_hash) = store.check_peer_feed_access_with_session(
        &peer.tailnet_identity,
        bearer.as_deref(),
        now,
    )?;
    let locale = resolve_display_locale(&store, &device_id, query.locale.as_deref());
    let event = store.localize_event(
        store.get_event_for_identity(&peer.tailnet_identity, &event_id, now)?,
        locale,
    );
    Ok((StatusCode::OK, Json(event)))
}

#[derive(Deserialize)]
struct StreamQuery {
    since: Option<u64>,
    locale: Option<String>,
    protocol: Option<String>,
}

/// Maps a `GateError` code on WebSocket handshake rejection to a static, secret-free reason.
fn ws_rejection_log_reason(code: &str) -> &'static str {
    match code {
        "untrusted_peer" => "peer is not permitted by allowlist",
        "unenrolled_device" => "peer is not enrolled in any active device profile",
        "device_revoked" => "enrolled device for this peer has been revoked",
        "simulated_rejected" => "simulated request rejected",
        _ => "forbidden",
    }
}

async fn events_stream(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
    query: Result<Query<StreamQuery>, axum::extract::rejection::QueryRejection>,
    ws: WebSocketUpgrade,
) -> Result<Response, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0)).inspect_err(|err| {
        if err.status == StatusCode::FORBIDDEN {
            eprintln!(
                "libnearpush: ws handshake rejected status={} code={} reason={}",
                err.status.as_u16(),
                err.code,
                ws_rejection_log_reason(err.code)
            );
        }
    })?;
    let Query(query) =
        query.map_err(|err| GateError::invalid_request(format!("invalid query params: {err}")))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (device_id, session_hash) = store
        .check_peer_feed_access_with_session(&peer.tailnet_identity, bearer.as_deref(), now)
        .inspect_err(|err| {
            if err.status == StatusCode::FORBIDDEN {
                eprintln!(
                    "libnearpush: ws handshake rejected status={} code={} reason={}",
                    err.status.as_u16(),
                    err.code,
                    ws_rejection_log_reason(err.code)
                );
            }
        })?;
    let since = query.since;
    let locale = resolve_display_locale(&store, &device_id, query.locale.as_deref());
    let identity = normalize_sync_identity(&peer.tailnet_identity);
    let use_sync_protocol = matches!(query.protocol.as_deref(), Some("sync") | Some("v2"));
    Ok(ws.on_upgrade(move |socket| async move {
        if use_sync_protocol {
            handle_ws_sync(socket, store, identity, device_id, session_hash, locale).await;
        } else {
            handle_ws(
                socket,
                store,
                identity,
                device_id,
                session_hash,
                since,
                locale,
            )
            .await;
        }
    }))
}

async fn send_sync_msg(
    socket: &mut WebSocket,
    store: &GateStore,
    locale: DisplayLocale,
    msg: ServerSyncMessage<crate::types::GateEvent>,
) -> bool {
    let localized = store.localize_sync_message(msg, locale);
    match crate::sync::serialize_bounded_sync_message(localized) {
        Ok(json) => socket.send(Message::Text(json.into())).await.is_ok(),
        Err(crate::sync::SyncSerializeError::FrameTooLarge { actual, limit }) => {
            eprintln!(
                "WARN: closing sync WebSocket fail-closed: outbound frame exceeded wire cap after compaction ({actual} bytes > {limit} bytes)"
            );
            let _ = socket
                .send(Message::Close(Some(CloseFrame {
                    code: close_code::SIZE,
                    reason: "frame_too_large".into(),
                })))
                .await;
            false
        }
        Err(crate::sync::SyncSerializeError::Serialization(err)) => {
            eprintln!("WARN: closing sync WebSocket: failed to serialize outbound frame: {err}");
            false
        }
    }
}

/// Sync protocol v1 WebSocket handler (`#422`).
///
/// Waits for `ClientSyncMessage::Hello { epoch, last_seen_seq }`, performs an atomic
/// `snapshot(N) + subscribe(N+1)` (or contiguous `replay + subscribe`) handshake against
/// SQLite, and forwards every subsequent committed envelope in strict `seq` order.
/// Device `last_acked_seq` is recorded solely for retention floor protection and observability.
async fn handle_ws_sync(
    mut socket: WebSocket,
    store: GateStore,
    identity: String,
    device_id: String,
    session_hash: Option<String>,
    locale: DisplayLocale,
) {
    let Ok(presence) = store.ws_connected_device(&device_id) else {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: close_code::POLICY,
                reason: "device_revoked".into(),
            })))
            .await;
        return;
    };
    let mut revoke_rx = presence.revoke_receiver();

    // Flush any newly expired pending events before reading the handshake snapshot.
    let _ = store.sweep_expired_payloads_at(OffsetDateTime::now_utc());

    // Wait for the client's authoritative `Hello { epoch, last_seen_seq }`.
    let (client_epoch, last_seen_seq) = loop {
        match tokio::time::timeout(WS_IDLE_TIMEOUT, socket.next()).await {
            Ok(Some(Ok(Message::Text(text)))) => {
                match serde_json::from_str::<ClientSyncMessage>(&text) {
                    Ok(ClientSyncMessage::Hello {
                        epoch,
                        last_seen_seq,
                    }) => break (epoch, last_seen_seq),
                    Ok(ClientSyncMessage::Ack { seq }) => {
                        store.record_device_ack_for_identity(
                            &identity,
                            &device_id,
                            seq,
                            OffsetDateTime::now_utc(),
                        );
                    }
                    Err(_) => {
                        let _ = socket
                            .send(Message::Close(Some(CloseFrame {
                                code: close_code::UNSUPPORTED,
                                reason: "expected_hello".into(),
                            })))
                            .await;
                        return;
                    }
                }
            }
            Ok(Some(Ok(Message::Ping(payload)))) => {
                if socket.send(Message::Pong(payload)).await.is_err() {
                    return;
                }
            }
            Ok(Some(Ok(Message::Pong(_)))) => continue,
            _ => return,
        }
    };

    // Record `last_seen_seq` for retention floor / observability only — never gates delivery.
    if last_seen_seq > 0 {
        store.record_device_ack_for_identity(
            &identity,
            &device_id,
            last_seen_seq,
            OffsetDateTime::now_utc(),
        );
    }

    let Ok(handshake) =
        store.sync_handshake_for_identity(&identity, client_epoch.as_deref(), last_seen_seq)
    else {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: close_code::ERROR,
                reason: "sync_handshake_failed".into(),
            })))
            .await;
        return;
    };

    let (mut rx, mut current_epoch, mut watermark) = match handshake {
        SyncHandshake::Snapshot { snapshot, rx } => {
            let epoch = snapshot.epoch.clone();
            let seq = snapshot.snapshot_seq;
            if !send_sync_msg(
                &mut socket,
                &store,
                locale,
                ServerSyncMessage::Snapshot(snapshot),
            )
            .await
            {
                return;
            }
            (rx, epoch, seq)
        }
        SyncHandshake::Replay {
            epoch,
            events,
            latest_seq,
            rx,
        } => {
            for env in events {
                if !send_sync_msg(&mut socket, &store, locale, ServerSyncMessage::Event(env)).await
                {
                    return;
                }
            }
            if !send_sync_msg(
                &mut socket,
                &store,
                locale,
                ServerSyncMessage::ReplayComplete {
                    epoch: epoch.clone(),
                    latest_seq,
                },
            )
            .await
            {
                return;
            }
            (rx, epoch, latest_seq)
        }
    };

    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.tick().await;
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            _ = revoke_rx.changed() => {
                if *revoke_rx.borrow() {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::POLICY,
                            reason: "device_revoked".into(),
                        })))
                        .await;
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if !store.is_device_active(&device_id) {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::POLICY,
                            reason: "device_revoked".into(),
                        })))
                        .await;
                    break;
                }
                if let Some(ref hash) = session_hash {
                    if !store.is_session_valid(hash, &device_id, OffsetDateTime::now_utc()) {
                        let _ = socket
                            .send(Message::Close(Some(CloseFrame {
                                code: close_code::POLICY,
                                reason: "session_expired".into(),
                            })))
                            .await;
                        break;
                    }
                }
                if last_seen.elapsed() >= WS_IDLE_TIMEOUT {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::NORMAL,
                            reason: "idle_timeout".into(),
                        })))
                        .await;
                    break;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(item) => {
                        // Strict per-identity broadcast filter: never leak another tenant's
                        // events or advance this connection's watermark / trigger false gaps.
                        if item.identity != identity {
                            continue;
                        }
                        let env = item.envelope;
                        if !store.is_device_active(&device_id) {
                            let _ = socket
                                .send(Message::Close(Some(CloseFrame {
                                    code: close_code::POLICY,
                                    reason: "device_revoked".into(),
                                })))
                                .await;
                            break;
                        }
                        if let Some(ref hash) = session_hash {
                            if !store.is_session_valid(hash, &device_id, OffsetDateTime::now_utc()) {
                                let _ = socket
                                    .send(Message::Close(Some(CloseFrame {
                                        code: close_code::POLICY,
                                        reason: "session_expired".into(),
                                    })))
                                    .await;
                                break;
                            }
                        }
                        if env.epoch != current_epoch {
                            if let Ok((snapshot, new_rx)) = store
                                .sync_log()
                                .snapshot_and_subscribe_for_identity(&identity, SnapshotReason::EpochMismatch)
                            {
                                current_epoch = snapshot.epoch.clone();
                                watermark = snapshot.snapshot_seq;
                                rx = new_rx;
                                if !send_sync_msg(
                                    &mut socket,
                                    &store,
                                    locale,
                                    ServerSyncMessage::Snapshot(snapshot),
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            continue;
                        }
                        if env.seq <= watermark {
                            continue;
                        }
                        // Explicit gap detection — never silently skip a missing seq.
                        if env.seq > watermark.saturating_add(1) {
                            let _ = send_sync_msg(
                                &mut socket,
                                &store,
                                locale,
                                ServerSyncMessage::Gap {
                                    epoch: current_epoch.clone(),
                                    expected_seq: watermark.saturating_add(1),
                                    received_seq: env.seq,
                                },
                            )
                            .await;
                            if let Ok((snapshot, new_rx)) = store
                                .sync_log()
                                .snapshot_and_subscribe_for_identity(&identity, SnapshotReason::GapTooLarge)
                            {
                                current_epoch = snapshot.epoch.clone();
                                watermark = snapshot.snapshot_seq;
                                rx = new_rx;
                                if !send_sync_msg(
                                    &mut socket,
                                    &store,
                                    locale,
                                    ServerSyncMessage::Snapshot(snapshot),
                                )
                                .await
                                {
                                    break;
                                }
                            }
                            continue;
                        }
                        let seq = env.seq;
                        if !send_sync_msg(&mut socket, &store, locale, ServerSyncMessage::Event(env)).await {
                            break;
                        }
                        watermark = seq;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        if let Ok((snapshot, new_rx)) = store
                            .sync_log()
                            .snapshot_and_subscribe_for_identity(&identity, SnapshotReason::Lagged)
                        {
                            current_epoch = snapshot.epoch.clone();
                            watermark = snapshot.snapshot_seq;
                            rx = new_rx;
                            if !send_sync_msg(
                                &mut socket,
                                &store,
                                locale,
                                ServerSyncMessage::Snapshot(snapshot),
                            )
                            .await
                            {
                                break;
                            }
                        } else {
                            break;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        last_seen = Instant::now();
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Text(text))) => {
                        last_seen = Instant::now();
                        if let Ok(ClientSyncMessage::Ack { seq }) = serde_json::from_str::<ClientSyncMessage>(&text) {
                            store.record_device_ack_for_identity(&identity, &device_id, seq, OffsetDateTime::now_utc());
                        } else if let Ok(ClientSyncMessage::Hello { epoch, last_seen_seq }) = serde_json::from_str::<ClientSyncMessage>(&text) {
                            if last_seen_seq > 0 {
                                store.record_device_ack_for_identity(&identity, &device_id, last_seen_seq, OffsetDateTime::now_utc());
                            }
                            if let Ok(hs) = store.sync_handshake_for_identity(&identity, epoch.as_deref(), last_seen_seq) {
                                match hs {
                                    SyncHandshake::Snapshot { snapshot, rx: new_rx } => {
                                        current_epoch = snapshot.epoch.clone();
                                        watermark = snapshot.snapshot_seq;
                                        rx = new_rx;
                                        if !send_sync_msg(&mut socket, &store, locale, ServerSyncMessage::Snapshot(snapshot)).await {
                                            break;
                                        }
                                    }
                                    SyncHandshake::Replay { epoch: ep, events, latest_seq, rx: new_rx } => {
                                        current_epoch = ep.clone();
                                        watermark = latest_seq;
                                        rx = new_rx;
                                        for env in events {
                                            if !send_sync_msg(&mut socket, &store, locale, ServerSyncMessage::Event(env)).await {
                                                break;
                                            }
                                        }
                                        if !send_sync_msg(&mut socket, &store, locale, ServerSyncMessage::ReplayComplete { epoch: ep, latest_seq }).await {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Binary(_))) => {
                        last_seen = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
        }
    }
}

/// Legacy WebSocket handler emitting raw `GateEvent` JSON frames.
///
/// No longer uses `sent_display_meta` to suppress transitions (`#422`): every committed
/// event/update/transition with `seq > last_sent_seq` is pushed from the SQLite sync log.
async fn handle_ws(
    mut socket: WebSocket,
    store: GateStore,
    identity: String,
    device_id: String,
    session_hash: Option<String>,
    since: Option<u64>,
    locale: DisplayLocale,
) {
    // Register per-device presence and receive immediate revocation signal.
    let Ok(presence) = store.ws_connected_device(&device_id) else {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: close_code::POLICY,
                reason: "device_revoked".into(),
            })))
            .await;
        return;
    };
    let mut revoke_rx = presence.revoke_receiver();

    // Flush any newly expired pending events before taking the atomic snapshot.
    let _ = store.sweep_expired_payloads_at(OffsetDateTime::now_utc());

    let after_seq = since.unwrap_or(0);
    let current_epoch = store.sync_epoch();
    let Ok(handshake) =
        store.sync_handshake_for_identity(&identity, Some(&current_epoch), after_seq)
    else {
        let _ = socket
            .send(Message::Close(Some(CloseFrame {
                code: close_code::ERROR,
                reason: "sync_handshake_failed".into(),
            })))
            .await;
        return;
    };

    let (mut rx, mut last_sent_seq) = match handshake {
        SyncHandshake::Replay {
            events,
            latest_seq,
            rx,
            ..
        } => {
            for env in events {
                let localized = store.localize_event(env.payload, locale);
                if let Ok(json) = serde_json::to_string(&localized) {
                    if socket.send(Message::Text(json.into())).await.is_err() {
                        return;
                    }
                }
            }
            (rx, latest_seq)
        }
        SyncHandshake::Snapshot { snapshot, rx } => {
            for event in snapshot.pending {
                let localized = store.localize_event(event, locale);
                if let Ok(json) = serde_json::to_string(&localized) {
                    if socket.send(Message::Text(json.into())).await.is_err() {
                        return;
                    }
                }
            }
            (rx, snapshot.snapshot_seq)
        }
    };

    let mut ping_interval = tokio::time::interval(WS_PING_INTERVAL);
    ping_interval.tick().await;
    let mut last_seen = Instant::now();

    loop {
        tokio::select! {
            _ = revoke_rx.changed() => {
                if *revoke_rx.borrow() {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::POLICY,
                            reason: "device_revoked".into(),
                        })))
                        .await;
                    break;
                }
            }
            _ = ping_interval.tick() => {
                if !store.is_device_active(&device_id) {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::POLICY,
                            reason: "device_revoked".into(),
                        })))
                        .await;
                    break;
                }
                if let Some(ref hash) = session_hash {
                    if !store.is_session_valid(hash, &device_id, OffsetDateTime::now_utc()) {
                        let _ = socket
                            .send(Message::Close(Some(CloseFrame {
                                code: close_code::POLICY,
                                reason: "session_expired".into(),
                            })))
                            .await;
                        break;
                    }
                }
                if last_seen.elapsed() >= WS_IDLE_TIMEOUT {
                    let _ = socket
                        .send(Message::Close(Some(CloseFrame {
                            code: close_code::NORMAL,
                            reason: "idle_timeout".into(),
                        })))
                        .await;
                    break;
                }
                if socket.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
            }
            recv = rx.recv() => {
                match recv {
                    Ok(item) => {
                        if item.identity != identity {
                            continue;
                        }
                        let env = item.envelope;
                        if !store.is_device_active(&device_id) {
                            let _ = socket
                                .send(Message::Close(Some(CloseFrame {
                                    code: close_code::POLICY,
                                    reason: "device_revoked".into(),
                                })))
                                .await;
                            break;
                        }
                        if let Some(ref hash) = session_hash {
                            if !store.is_session_valid(hash, &device_id, OffsetDateTime::now_utc()) {
                                let _ = socket
                                    .send(Message::Close(Some(CloseFrame {
                                        code: close_code::POLICY,
                                        reason: "session_expired".into(),
                                    })))
                                    .await;
                                break;
                            }
                        }
                        if env.seq <= last_sent_seq {
                            continue;
                        }
                        if env.seq > last_sent_seq.saturating_add(1) {
                            let resync = json!({
                                "type": "resync",
                                "last_cursor": last_sent_seq,
                                "expected_seq": last_sent_seq.saturating_add(1),
                                "received_seq": env.seq,
                            });
                            let _ = socket.send(Message::Text(resync.to_string().into())).await;
                            let _ = socket
                                .send(Message::Close(Some(CloseFrame {
                                    code: close_code::AGAIN,
                                    reason: "gap_resync".into(),
                                })))
                                .await;
                            break;
                        }
                        let localized = store.localize_event(env.payload, locale);
                        if let Ok(json) = serde_json::to_string(&localized) {
                            if socket.send(Message::Text(json.into())).await.is_err() {
                                break;
                            }
                            last_sent_seq = env.seq;
                        }
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                        let resync = json!({
                            "type": "resync",
                            "last_cursor": last_sent_seq,
                            "skipped": skipped,
                        });
                        let _ = socket.send(Message::Text(resync.to_string().into())).await;
                        let _ = socket
                            .send(Message::Close(Some(CloseFrame {
                                code: close_code::AGAIN,
                                reason: "lagged_resync".into(),
                            })))
                            .await;
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                }
            }
            incoming = socket.next() => {
                match incoming {
                    Some(Ok(Message::Ping(payload))) => {
                        last_seen = Instant::now();
                        if socket.send(Message::Pong(payload)).await.is_err() {
                            break;
                        }
                    }
                    Some(Ok(Message::Pong(_))) | Some(Ok(Message::Text(_))) | Some(Ok(Message::Binary(_))) => {
                        last_seen = Instant::now();
                    }
                    Some(Ok(Message::Close(_))) | None | Some(Err(_)) => break,
                }
            }
        }
    }
}

async fn submit_decision(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: SignedDecisionRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let outcome = store.submit_decision(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(outcome)))
}

async fn get_autopilot_status(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (_device_id, _session_hash) = store.check_peer_feed_access_with_session(
        &peer.tailnet_identity,
        bearer.as_deref(),
        now,
    )?;
    let status = store.get_autopilot_status_for_identity(&peer.tailnet_identity)?;
    Ok((StatusCode::OK, Json(status)))
}

async fn set_autopilot_mode(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let req: SignedAutopilotToggleRequest = read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let status =
        store.set_autopilot_mode(&req, &peer.tailnet_identity, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(status)))
}

async fn update_autopilot_preferences(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_trusted_peer(peer.as_ref().map(|e| &e.0))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (device_id, _session_hash) = store.check_peer_feed_access_with_session(
        &peer.tailnet_identity,
        bearer.as_deref(),
        now,
    )?;
    let req: UpdateAutopilotPreferencesRequest =
        read_json_body(body, DEFAULT_JSON_MAX_BYTES).await?;
    let status =
        store.update_autopilot_preferences(&peer.tailnet_identity, Some(&device_id), &req, now)?;
    Ok((StatusCode::OK, Json(status)))
}

async fn get_tier_overrides(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let bearer = extract_bearer_token(&headers);
    let now = OffsetDateTime::now_utc();
    let (_device_id, _session_hash) = store.check_peer_feed_access_with_session(
        &peer.tailnet_identity,
        bearer.as_deref(),
        now,
    )?;
    let resp = store.get_tier_overrides()?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn tier_override_step_up_key_challenge(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: StepUpKeyChallengeRequest =
        read_json_body_no_dup_keys(body, DEFAULT_JSON_MAX_BYTES).await?;
    let resp = store.issue_step_up_key_challenge(&req, peer, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn register_tier_override_step_up_key(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: RegisterStepUpKeyRequest =
        read_json_body_no_dup_keys(body, DEFAULT_JSON_MAX_BYTES).await?;
    let now = OffsetDateTime::now_utc();
    let mut resp = store.register_step_up_key(&req, peer, now)?;
    // Active security notification to ALL owner devices on every step-up key registration/rotation (#547).
    let category = match resp.rotation_reason {
        crate::types::StepUpKeyRotationReason::Initial => "step_up_key_registered",
        crate::types::StepUpKeyRotationReason::Voluntary => "step_up_key_rotated_voluntary",
        crate::types::StepUpKeyRotationReason::InvalidationRecovery => {
            "step_up_key_rotated_recovery"
        }
    };
    let notification = TierOverridePushNotification {
        change_id: format!("step-up-key:{}", resp.step_up_key_id),
        category: category.to_string(),
        old_tier: TierOverrideLevel::Orange,
        new_tier: TierOverrideLevel::Orange,
        direction: TierOverrideDirection::Downgrade,
        acting_device_id: resp.device_id.clone(),
        acting_device_label: resp.device_id.clone(),
    };
    resp.broadcast = if let Some(broadcaster) = store.tier_override_broadcaster() {
        broadcaster.broadcast_tier_override(notification, now).await
    } else {
        crate::types::BroadcastResult {
            unconfigured: true,
            ..Default::default()
        }
    };
    Ok((StatusCode::OK, Json(resp)))
}

async fn tier_override_step_up_challenge(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: TierOverrideStepUpChallengeRequest =
        read_json_body_no_dup_keys(body, DEFAULT_JSON_MAX_BYTES).await?;
    let resp =
        store.issue_tier_override_step_up_challenge(&req, peer, OffsetDateTime::now_utc())?;
    Ok((StatusCode::OK, Json(resp)))
}

async fn update_tier_override(
    State(store): State<GateStore>,
    peer: Option<Extension<PeerIdentity>>,
    body: Body,
) -> Result<impl IntoResponse, GateError> {
    let peer = require_verified_user_peer(peer.as_ref().map(|e| &e.0))?;
    let req: UpdateTierOverrideRequest =
        read_json_body_no_dup_keys(body, DEFAULT_JSON_MAX_BYTES).await?;
    let now = OffsetDateTime::now_utc();
    let mut result = store.update_tier_override(&req, peer, now)?;
    if !result.replayed {
        if let Some(notification) = result.push_notification.take() {
            let mut broadcast = if let Some(broadcaster) = store.tier_override_broadcaster() {
                broadcaster.broadcast_tier_override(notification, now).await
            } else {
                crate::types::BroadcastResult {
                    unconfigured: true,
                    ..Default::default()
                }
            };
            let mut pending_audit = None;
            if let Some(ctrl) = store.tier_override_control() {
                let mut broadcast_audit = result.audit.clone();
                broadcast_audit.event = "tier_override_broadcast".to_string();
                broadcast_audit.outcome = "broadcast".to_string();
                broadcast_audit.broadcast = broadcast.clone();
                if let Err(err) = ctrl.record_override_audit(&broadcast_audit) {
                    // AC2: The policy mutation (gated by durable audit) and push broadcast have
                    // already completed. Do NOT surface 500/503 as if the change rolled back;
                    // instead mark `broadcast.audit_failed = true` explicitly and retain the
                    // pending receipt in the replay cache so replay retries durable persistence
                    // and never silently loses the receipt.
                    eprintln!(
                        "sentinel-gate: tier_override_broadcast audit write failed for change_id={}: {}",
                        req.change_id, err.message
                    );
                    broadcast.audit_failed = true;
                    pending_audit = Some(broadcast_audit);
                }
            }
            result.response.broadcast = broadcast.clone();
            store.record_tier_override_broadcast_outcome(&req.change_id, broadcast, pending_audit);
        }
    }
    Ok((StatusCode::OK, Json(result.response)))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn gate_route_catalog_has_unique_method_path_pairs() {
        let mut seen_variants = HashSet::new();
        let mut seen_routes = HashSet::new();
        for &route in GateRoute::ALL {
            assert!(
                seen_variants.insert(route),
                "duplicate GateRoute variant in GateRoute::ALL: {route:?}"
            );
            assert!(
                seen_routes.insert((route.method(), route.path())),
                "duplicate (method, path) in GateRoute::ALL: {} {}",
                route.method(),
                route.path()
            );
        }
    }
}
