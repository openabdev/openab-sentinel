use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use time::{Duration, OffsetDateTime};
use tokio::sync::{broadcast, watch};

use crate::crypto::{
    canonical_decision_preimage, canonical_pairing_preimage, decode_x963_p256_public_key,
    format_rfc3339, parse_rfc3339, validate_signed_at, verify_decision_signature,
};
use crate::error::GateError;
use crate::types::{
    AuditRecord, DecisionKind, DecisionOutcome, DeviceProfile, EventStatus, GateEvent,
    PairingCompleteRequest, PairingOptionsResponse, PublishEventInput, SignedDecisionRequest,
    WellKnownConfig,
};

/// Maximum number of events retained in memory (FIFO eviction when exceeded).
pub const MAX_EVENTS: usize = 10_000;

/// Maximum number of decision replay records retained in memory (FIFO eviction when exceeded).
pub const MAX_DECISIONS: usize = 10_000;

/// Maximum number of audit log entries retained in memory (FIFO eviction when exceeded).
pub const MAX_AUDIT_RECORDS: usize = 10_000;

/// Maximum number of pending pairing challenges retained in memory.
pub const MAX_PENDING_CHALLENGES: usize = 1_024;

/// TTL for single-use pairing challenges (seconds).
pub const PAIRING_CHALLENGE_TTL_SECS: i64 = 300;

/// Capacity of the internal WebSocket broadcast channel.
pub const BROADCAST_CAPACITY: usize = 256;

/// Configuration for `GateStore`.
#[derive(Clone, Debug)]
pub struct GateConfig {
    pub rp_id: String,
    pub rp_name: String,
    pub server_public_key_b64: Option<String>,
    pub protocol_version: String,
    /// When `true` (default), `simulated: true` requests are rejected with `403`.
    pub production_mode: bool,
}

impl GateConfig {
    pub fn new(rp_id: impl Into<String>, rp_name: impl Into<String>) -> Self {
        Self {
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
        }
    }

    pub fn well_known(&self) -> WellKnownConfig {
        WellKnownConfig {
            protocol_version: self.protocol_version.clone(),
            rp_id: self.rp_id.clone(),
            rp_name: self.rp_name.clone(),
            server_public_key_b64: self.server_public_key_b64.clone(),
            supported_modes: vec!["apns".to_string(), "websocket".to_string()],
            default_theme: "style-b".to_string(),
            auth_extensions: Vec::new(),
        }
    }
}

/// Result of publishing an event atomically with per-device APNs suppression decisions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedEvent {
    pub event: GateEvent,
    /// Map of active `device_id` -> `should_send_apns` computed atomically under the write lock
    /// when the event was inserted (`false` if that device has an active WebSocket).
    pub should_send_apns: BTreeMap<String, bool>,
}

#[derive(Clone, Debug)]
struct PendingChallenge {
    tailnet_identity: String,
    expires_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedDecision {
    request: SignedDecisionRequest,
    outcome: DecisionOutcome,
}

struct StoreInner {
    rng: SystemRandom,
    next_cursor: u64,
    devices: HashMap<String, DeviceProfile>,
    challenges: HashMap<String, PendingChallenge>,
    challenge_order: VecDeque<String>,
    events: BTreeMap<u64, GateEvent>,
    event_cursors: HashMap<String, u64>,
    decisions: HashMap<String, RecordedDecision>,
    decision_order: VecDeque<String>,
    /// Active WebSocket connection count keyed by `device_id`.
    active_ws: HashMap<String, usize>,
    /// Revocation signal sender keyed by `device_id`.
    revoke_tx: HashMap<String, watch::Sender<bool>>,
    audit_log: VecDeque<AuditRecord>,
    tx: broadcast::Sender<GateEvent>,
}

/// Thread-safe bounded in-memory state store for `libnearpush` (Phase 2-1).
#[derive(Clone)]
pub struct GateStore {
    inner: Arc<RwLock<StoreInner>>,
    tx: broadcast::Sender<GateEvent>,
    config: GateConfig,
}

/// RAII guard that tracks active WebSocket connections per `device_id` for APNs suppression
/// and immediate close on device revocation.
pub struct WsPresenceGuard {
    inner: Arc<RwLock<StoreInner>>,
    device_id: String,
    revoke_rx: watch::Receiver<bool>,
}

impl WsPresenceGuard {
    pub fn revoke_receiver(&self) -> watch::Receiver<bool> {
        self.revoke_rx.clone()
    }
}

impl Drop for WsPresenceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(count) = guard.active_ws.get_mut(&self.device_id) {
                if *count <= 1 {
                    guard.active_ws.remove(&self.device_id);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl GateStore {
    pub fn new(config: GateConfig) -> Self {
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let inner = StoreInner {
            rng: SystemRandom::new(),
            next_cursor: 1,
            devices: HashMap::new(),
            challenges: HashMap::new(),
            challenge_order: VecDeque::new(),
            events: BTreeMap::new(),
            event_cursors: HashMap::new(),
            decisions: HashMap::new(),
            decision_order: VecDeque::new(),
            active_ws: HashMap::new(),
            revoke_tx: HashMap::new(),
            audit_log: VecDeque::new(),
            tx: tx.clone(),
        };
        Self {
            inner: Arc::new(RwLock::new(inner)),
            tx,
            config,
        }
    }

    pub fn config(&self) -> &GateConfig {
        &self.config
    }

    /// Generates a fresh 32-byte single-use CSPRNG pairing challenge bound to `tailnet_identity`.
    /// Fails closed with `500 internal_error` if the CSPRNG fails.
    pub fn issue_pairing_challenge(
        &self,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PairingOptionsResponse, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        if norm_id.is_empty() {
            return Err(GateError::untrusted_peer("tailnet identity is empty"));
        }

        let mut buf = [0u8; 32];
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard
            .rng
            .fill(&mut buf)
            .map_err(|_| GateError::internal_error("CSPRNG failure issuing pairing challenge"))?;
        let challenge = URL_SAFE_NO_PAD.encode(buf);
        let expires_at = now + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS);

        // Prune expired challenges first.
        let inner = &mut *guard;
        inner.challenges.retain(|_, c| c.expires_at >= now);
        inner
            .challenge_order
            .retain(|k| inner.challenges.contains_key(k));
        while guard.challenges.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest) = guard.challenge_order.pop_front() {
                guard.challenges.remove(&oldest);
            } else {
                break;
            }
        }

        guard.challenge_order.push_back(challenge.clone());
        guard.challenges.insert(
            challenge.clone(),
            PendingChallenge {
                tailnet_identity: norm_id.clone(),
                expires_at,
            },
        );

        Ok(PairingOptionsResponse {
            rp_id: self.config.rp_id.clone(),
            rp_name: self.config.rp_name.clone(),
            challenge,
            tailnet_identity: norm_id,
            expires_at: format_rfc3339(expires_at),
        })
    }

    /// Enrolls a device profile keyed by `device_id` and bound to `tailnet_identity`.
    /// Validates:
    /// - `simulated: true` rejected in production mode (`403 simulated_rejected`)
    /// - On-curve uncompressed X9.63 NIST P-256 public key (`400 invalid_public_key`)
    /// - Single-use, unexpired challenge bound to `tailnet_identity` (`401 invalid_challenge`)
    /// - ECDSA-P256-SHA256 ASN.1 DER signature over `canonical_pairing_preimage` (`401 invalid_signature`)
    /// - No silent key overwrite (`409 device_already_enrolled`)
    pub fn enroll_device(
        &self,
        req: &PairingCompleteRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        if norm_id.is_empty() {
            return Err(GateError::untrusted_peer("tailnet identity is empty"));
        }
        if req.simulated && self.config.production_mode {
            self.record_audit(
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("simulated_rejected"),
            );
            return Err(GateError::simulated_rejected(
                "simulated pairing is rejected in production mode",
            ));
        }
        if req.device_id.trim().is_empty() || req.key_id.trim().is_empty() {
            return Err(GateError::invalid_request(
                "device_id and key_id must not be empty",
            ));
        }

        // Validate uncompressed X9.63 P-256 public key AND curve membership.
        decode_x963_p256_public_key(&req.public_key_x963_b64)?;

        let preimage = canonical_pairing_preimage(
            &self.config.rp_id,
            &norm_id,
            &req.device_id,
            &req.key_id,
            &req.challenge,
        )?;

        let mut guard = self.inner.write().expect("store lock poisoned");

        // Consume single-use challenge bound to this tailnet_identity (always fail closed).
        let Some(pending) = guard.challenges.remove(&req.challenge) else {
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "pairing challenge is missing, unknown, or already consumed",
            ));
        };
        guard.challenge_order.retain(|k| k != &req.challenge);

        if pending.tailnet_identity != norm_id || pending.expires_at < now {
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "pairing challenge is expired or bound to a different peer",
            ));
        }

        // Proof-of-possession signature verification over pairing preimage.
        if let Err(err) = verify_decision_signature(
            &req.public_key_x963_b64,
            preimage.as_bytes(),
            &req.challenge_signature_der_b64,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Refuse silent overwrite of an existing device_id.
        if let Some(existing) = guard.devices.get(&req.device_id) {
            let existing_id = existing.device_id.clone();
            let existing_revoked = existing.revoked;
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("device_already_enrolled"),
            );
            return Err(GateError::device_already_enrolled(format!(
                "device '{existing_id}' is already enrolled (revoked={existing_revoked}); silent key overwrite is forbidden"
            )));
        }

        // Refuse silent key overwrite for an active device bound to the same tailnet identity.
        if let Some(existing) = guard
            .devices
            .values()
            .find(|d| !d.revoked && d.tailnet_identity == norm_id)
        {
            let existing_id = existing.device_id.clone();
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("device_already_enrolled"),
            );
            return Err(GateError::device_already_enrolled(format!(
                "tailnet identity '{norm_id}' already has active device '{existing_id}'"
            )));
        }

        let profile = DeviceProfile {
            device_id: req.device_id.clone(),
            tailnet_identity: norm_id.clone(),
            key_id: req.key_id.clone(),
            public_key_x963_b64: req.public_key_x963_b64.trim().to_string(),
            passkey_credential_id: req.passkey_credential_id.clone(),
            apns_token: req.apns_token.clone(),
            apns_environment: req.apns_environment.clone(),
            enrolled_at: format_rfc3339(now),
            revoked: false,
        };
        let (revoke_tx, _rx) = watch::channel(false);
        guard.revoke_tx.insert(profile.device_id.clone(), revoke_tx);
        guard
            .devices
            .insert(profile.device_id.clone(), profile.clone());
        Self::push_audit(
            &mut guard,
            now,
            "pairing_complete",
            Some(&norm_id),
            Some(&profile.device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(profile)
    }

    pub fn update_apns(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        apns_token: String,
        apns_environment: Option<String>,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(device) = guard.devices.get_mut(device_id) else {
            return Err(GateError::device_not_found(format!(
                "device '{device_id}' not found"
            )));
        };
        if device.tailnet_identity != norm_id {
            return Err(GateError::device_identity_mismatch(
                "authenticated peer does not own this device",
            ));
        }
        if device.revoked {
            return Err(GateError::device_revoked("device has been revoked"));
        }
        device.apns_token = Some(apns_token);
        if apns_environment.is_some() {
            device.apns_environment = apns_environment;
        }
        let updated = device.clone();
        Self::push_audit(
            &mut guard,
            now,
            "apns_update",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(updated)
    }

    pub fn revoke_device(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(device) = guard.devices.get_mut(device_id) else {
            return Err(GateError::device_not_found(format!(
                "device '{device_id}' not found"
            )));
        };
        if device.tailnet_identity != norm_id {
            return Err(GateError::device_identity_mismatch(
                "authenticated peer does not own this device",
            ));
        }
        device.revoked = true;
        device.apns_token = None;
        let updated = device.clone();

        // Terminate any active WebSockets for this device immediately.
        if let Some(tx) = guard.revoke_tx.get(device_id) {
            let _ = tx.send(true);
        }

        Self::push_audit(
            &mut guard,
            now,
            "device_revoke",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "revoked",
            None,
        );
        Ok(updated)
    }

    /// Checks whether `tailnet_identity` can access the event feed / WebSocket.
    /// Returns the active `device_id`, or distinguishes `403 device_revoked` from `403 unenrolled_device`.
    pub fn check_peer_feed_access(&self, tailnet_identity: &str) -> Result<String, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let guard = self.inner.read().expect("store lock poisoned");
        if let Some(active) = guard
            .devices
            .values()
            .find(|d| !d.revoked && d.tailnet_identity == norm_id)
        {
            return Ok(active.device_id.clone());
        }
        if guard
            .devices
            .values()
            .any(|d| d.revoked && d.tailnet_identity == norm_id)
        {
            return Err(GateError::device_revoked(
                "enrolled device for this peer has been revoked",
            ));
        }
        Err(GateError::unenrolled_device(
            "peer is not enrolled in any active device profile",
        ))
    }

    /// Returns `true` if `tailnet_identity` has at least one active (non-revoked) enrolled device.
    pub fn is_enrolled_peer(&self, tailnet_identity: &str) -> bool {
        self.check_peer_feed_access(tailnet_identity).is_ok()
    }

    /// Returns `true` if `device_id` exists and is not revoked.
    pub fn is_device_active(&self, device_id: &str) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .devices
            .get(device_id)
            .map(|d| !d.revoked)
            .unwrap_or(false)
    }

    pub fn get_device(&self, device_id: &str) -> Option<DeviceProfile> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.devices.get(device_id).cloned()
    }

    /// Publishes a new `GateEvent` atomically and returns per-device APNs suppression flags
    /// computed under the same write lock as the insert.
    pub fn publish_event_atomic(
        &self,
        input: PublishEventInput,
        _now: OffsetDateTime,
    ) -> Result<PublishedEvent, GateError> {
        if input.id.trim().is_empty() {
            return Err(GateError::invalid_request("event id must not be empty"));
        }
        if input.reason.trim().is_empty() {
            return Err(GateError::invalid_request(
                "event reason is required and must not be empty",
            ));
        }
        parse_rfc3339(&input.expiry)?;

        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.event_cursors.contains_key(&input.id) {
            return Err(GateError::invalid_request(format!(
                "event '{}' already exists",
                input.id
            )));
        }

        // Enforce bounded event retention (FIFO eviction).
        while guard.events.len() >= MAX_EVENTS {
            if let Some((&oldest_cursor, _)) = guard.events.iter().next() {
                if let Some(evicted) = guard.events.remove(&oldest_cursor) {
                    guard.event_cursors.remove(&evicted.id);
                }
            } else {
                break;
            }
        }

        let cursor = guard.next_cursor;
        guard.next_cursor += 1;
        let event = GateEvent {
            id: input.id,
            cursor,
            caller: input.caller,
            target: input.target,
            action: input.action,
            title: input.title,
            payload_ref: input.payload_ref,
            reason: input.reason,
            risk: input.risk,
            scan: input.scan,
            expiry: input.expiry,
            status: EventStatus::Pending,
            resolved_decision: None,
            resolved_decision_id: None,
            resolved_at: None,
        };
        guard.event_cursors.insert(event.id.clone(), cursor);
        guard.events.insert(cursor, event.clone());

        // Atomic APNs suppression decision per active enrolled device.
        let mut should_send_apns = BTreeMap::new();
        for device in guard.devices.values() {
            if !device.revoked {
                let online = guard.active_ws.get(&device.device_id).copied().unwrap_or(0) > 0;
                should_send_apns.insert(device.device_id.clone(), !online);
            }
        }

        let _ = guard.tx.send(event.clone());
        Ok(PublishedEvent {
            event,
            should_send_apns,
        })
    }

    /// Convenience wrapper returning only the published `GateEvent`.
    pub fn publish_event(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<GateEvent, GateError> {
        self.publish_event_atomic(input, now).map(|p| p.event)
    }

    /// Atomically subscribes to the broadcast channel AND snapshots all events with
    /// `cursor > since` under the same write lock so no event can be duplicated or missed
    /// during connect-during-publish.
    pub fn subscribe_and_snapshot(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> (broadcast::Receiver<GateEvent>, Vec<GateEvent>, u64) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let rx = guard.tx.subscribe();
        let after = since.unwrap_or(0);
        let mut out = Vec::new();
        let mut max_cursor = after;
        for event in guard.events.values_mut() {
            Self::refresh_expiry(event, now);
            if event.cursor > max_cursor {
                max_cursor = event.cursor;
            }
            if event.cursor <= after {
                continue;
            }
            if let Some(filter) = status {
                if event.status != filter {
                    continue;
                }
            }
            out.push(event.clone());
        }
        (rx, out, max_cursor)
    }

    /// Lists events with `cursor > since` (if provided) and optional `status` filter.
    pub fn list_events(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> Vec<GateEvent> {
        let (_rx, events, _max) = self.subscribe_and_snapshot(since, status, now);
        events
    }

    pub fn get_event(&self, event_id: &str, now: OffsetDateTime) -> Result<GateEvent, GateError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        };
        let event = guard
            .events
            .get_mut(&cursor)
            .ok_or_else(|| GateError::event_not_found(format!("event '{event_id}' not found")))?;
        Self::refresh_expiry(event, now);
        Ok(event.clone())
    }

    pub fn subscribe(&self) -> broadcast::Receiver<GateEvent> {
        self.tx.subscribe()
    }

    /// Marks `device_id` as connected on WebSocket until the returned guard is dropped.
    /// Returns `Err(device_revoked)` / `Err(unenrolled_device)` if the device is not active.
    pub fn ws_connected_device(&self, device_id: &str) -> Result<WsPresenceGuard, GateError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(device) = guard.devices.get(device_id) else {
            return Err(GateError::unenrolled_device(format!(
                "device '{device_id}' is not enrolled"
            )));
        };
        if device.revoked {
            return Err(GateError::device_revoked(format!(
                "device '{device_id}' has been revoked"
            )));
        }
        let revoke_rx = guard
            .revoke_tx
            .entry(device_id.to_string())
            .or_insert_with(|| watch::channel(false).0)
            .subscribe();
        *guard.active_ws.entry(device_id.to_string()).or_insert(0) += 1;
        Ok(WsPresenceGuard {
            inner: Arc::clone(&self.inner),
            device_id: device_id.to_string(),
            revoke_rx,
        })
    }

    /// Returns `true` when `device_id` currently has at least one active WebSocket.
    pub fn is_device_online(&self, device_id: &str) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.active_ws.get(device_id).copied().unwrap_or(0) > 0
    }

    /// Returns `true` when any active device belonging to `tailnet_identity` has an active WS.
    pub fn is_peer_online(&self, tailnet_identity: &str) -> bool {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let guard = self.inner.read().expect("store lock poisoned");
        guard.devices.values().any(|d| {
            !d.revoked
                && d.tailnet_identity == norm_id
                && guard.active_ws.get(&d.device_id).copied().unwrap_or(0) > 0
        })
    }

    /// Presence policy helper: `true` if APNs push should be sent for `tailnet_identity`.
    pub fn should_send_apns(&self, tailnet_identity: &str) -> bool {
        !self.is_peer_online(tailnet_identity)
    }

    /// Verifies and applies a signed decision. Fail-closed on every error condition.
    ///
    /// `req.owner_presence_verified` is an **unauthenticated client claim** in v1 (not in the
    /// signed preimage) and is never treated as cryptographic proof of owner presence.
    pub fn submit_decision(
        &self,
        req: &SignedDecisionRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DecisionOutcome, GateError> {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        if req.simulated && self.config.production_mode {
            self.record_audit(
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("simulated_rejected"),
            );
            return Err(GateError::simulated_rejected(
                "simulated decision is rejected in production mode",
            ));
        }

        if req.rp_id != self.config.rp_id {
            self.record_audit(
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("rp_id_mismatch"),
            );
            return Err(GateError::rp_id_mismatch(format!(
                "expected rp_id '{}', got '{}'",
                self.config.rp_id, req.rp_id
            )));
        }

        let preimage = canonical_decision_preimage(
            &req.rp_id,
            &req.device_id,
            &req.key_id,
            &req.decision_id,
            &req.event_id,
            req.decision,
            &req.signed_at,
        )?;

        validate_signed_at(&req.signed_at, now)?;

        let mut guard = self.inner.write().expect("store lock poisoned");

        let Some(device) = guard.devices.get(&req.device_id).cloned() else {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("unenrolled_device"),
            );
            return Err(GateError::unenrolled_device(format!(
                "device '{}' is not enrolled",
                req.device_id
            )));
        };

        if device.tailnet_identity != norm_id {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("device_identity_mismatch"),
            );
            return Err(GateError::device_identity_mismatch(
                "authenticated peer does not own the signing device",
            ));
        }

        if device.revoked {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("device_revoked"),
            );
            return Err(GateError::device_revoked("signing device has been revoked"));
        }

        if device.key_id != req.key_id {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("key_id_mismatch"),
            );
            return Err(GateError::key_id_mismatch(
                "key_id does not match enrolled device key",
            ));
        }

        if let Err(err) = verify_decision_signature(
            &device.public_key_x963_b64,
            preimage.as_bytes(),
            &req.signature_der_b64,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        let Some(&cursor) = guard.event_cursors.get(&req.event_id) else {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("event_not_found"),
            );
            return Err(GateError::event_not_found(format!(
                "event '{}' not found",
                req.event_id
            )));
        };

        // Full-field replay / conflict check by decision_id.
        if let Some(prev) = guard.decisions.get(&req.decision_id) {
            if prev.request == *req {
                let mut replay = prev.outcome.clone();
                replay.idempotent_replay = true;
                Self::push_audit(
                    &mut guard,
                    now,
                    "decision",
                    Some(&norm_id),
                    Some(&req.device_id),
                    Some(&req.event_id),
                    Some(&req.decision_id),
                    "idempotent_replay",
                    None,
                );
                return Ok(replay);
            }
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("replay_conflict"),
            );
            return Err(GateError::replay_conflict(format!(
                "decision_id '{}' was already used with different request parameters",
                req.decision_id
            )));
        }

        let Some(event) = guard.events.get_mut(&cursor) else {
            return Err(GateError::event_not_found(format!(
                "event '{}' not found",
                req.event_id
            )));
        };
        Self::refresh_expiry(event, now);

        if event.status == EventStatus::Expired {
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("event_expired"),
            );
            return Err(GateError::event_expired(format!(
                "event '{}' has expired",
                req.event_id
            )));
        }

        if event.status != EventStatus::Pending {
            let status = event.status;
            Self::push_audit(
                &mut guard,
                now,
                "decision",
                Some(&norm_id),
                Some(&req.device_id),
                Some(&req.event_id),
                Some(&req.decision_id),
                "rejected",
                Some("already_resolved"),
            );
            return Err(GateError::already_resolved(format!(
                "event '{}' is already resolved ({:?})",
                req.event_id, status
            )));
        }

        let resolved_at = format_rfc3339(now);
        let new_status = match req.decision {
            DecisionKind::Approve => EventStatus::Approved,
            DecisionKind::Deny => EventStatus::Denied,
        };
        event.status = new_status;
        event.resolved_decision = Some(req.decision);
        event.resolved_decision_id = Some(req.decision_id.clone());
        event.resolved_at = Some(resolved_at.clone());
        let updated_event = event.clone();

        // Echoed unauthenticated client claim (not cryptographically verified in v1).
        let outcome = DecisionOutcome {
            decision_id: req.decision_id.clone(),
            event_id: req.event_id.clone(),
            decision: req.decision,
            status: new_status,
            idempotent_replay: false,
            owner_presence_verified: req.owner_presence_verified,
            resolved_at,
        };

        // Enforce bounded decision replay retention (FIFO eviction).
        while guard.decisions.len() >= MAX_DECISIONS {
            if let Some(oldest) = guard.decision_order.pop_front() {
                guard.decisions.remove(&oldest);
            } else {
                break;
            }
        }
        guard.decision_order.push_back(req.decision_id.clone());
        guard.decisions.insert(
            req.decision_id.clone(),
            RecordedDecision {
                request: req.clone(),
                outcome: outcome.clone(),
            },
        );
        let _ = guard.tx.send(updated_event);

        Self::push_audit(
            &mut guard,
            now,
            "decision",
            Some(&norm_id),
            Some(&req.device_id),
            Some(&req.event_id),
            Some(&req.decision_id),
            req.decision.as_str(),
            None,
        );

        Ok(outcome)
    }

    pub fn audit_log(&self) -> Vec<AuditRecord> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.audit_log.iter().cloned().collect()
    }

    fn refresh_expiry(event: &mut GateEvent, now: OffsetDateTime) {
        if event.status == EventStatus::Pending {
            if let Ok(exp) = parse_rfc3339(&event.expiry) {
                if now > exp {
                    event.status = EventStatus::Expired;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn record_audit(
        &self,
        now: OffsetDateTime,
        kind: &str,
        tailnet_identity: Option<&str>,
        device_id: Option<&str>,
        event_id: Option<&str>,
        decision_id: Option<&str>,
        outcome: &str,
        reason: Option<&str>,
    ) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::push_audit(
            &mut guard,
            now,
            kind,
            tailnet_identity,
            device_id,
            event_id,
            decision_id,
            outcome,
            reason,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn push_audit(
        guard: &mut StoreInner,
        now: OffsetDateTime,
        kind: &str,
        tailnet_identity: Option<&str>,
        device_id: Option<&str>,
        event_id: Option<&str>,
        decision_id: Option<&str>,
        outcome: &str,
        reason: Option<&str>,
    ) {
        while guard.audit_log.len() >= MAX_AUDIT_RECORDS {
            guard.audit_log.pop_front();
        }
        guard.audit_log.push_back(AuditRecord {
            timestamp: format_rfc3339(now),
            kind: kind.to_string(),
            tailnet_identity: tailnet_identity.map(str::to_string),
            device_id: device_id.map(str::to_string),
            event_id: event_id.map(str::to_string),
            decision_id: decision_id.map(str::to_string),
            outcome: outcome.to_string(),
            reason: reason.map(str::to_string),
        });
    }
}
