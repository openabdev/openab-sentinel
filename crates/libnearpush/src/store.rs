use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, RwLock};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use time::OffsetDateTime;
use tokio::sync::broadcast;

use crate::crypto::{
    canonical_decision_preimage, decode_x963_p256_public_key, format_rfc3339, parse_rfc3339,
    validate_signed_at, verify_decision_signature,
};
use crate::error::GateError;
use crate::types::{
    AuditRecord, DecisionKind, DecisionOutcome, DeviceProfile, EventStatus, GateEvent,
    PairingCompleteRequest, PublishEventInput, SignedDecisionRequest, WellKnownConfig,
};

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

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedDecision {
    request: SignedDecisionRequest,
    outcome: DecisionOutcome,
}

struct StoreInner {
    rng: SystemRandom,
    next_cursor: u64,
    devices: HashMap<String, DeviceProfile>,
    events: BTreeMap<u64, GateEvent>,
    event_cursors: HashMap<String, u64>,
    decisions: HashMap<String, RecordedDecision>,
    active_ws: HashMap<String, usize>,
    audit_log: Vec<AuditRecord>,
    tx: broadcast::Sender<GateEvent>,
}

/// Thread-safe in-memory state store for `libnearpush` (Phase 2-1).
#[derive(Clone)]
pub struct GateStore {
    inner: Arc<RwLock<StoreInner>>,
    tx: broadcast::Sender<GateEvent>,
    config: GateConfig,
}

/// RAII guard that tracks active WebSocket connections per tailnet identity for APNs suppression.
pub struct WsPresenceGuard {
    inner: Arc<RwLock<StoreInner>>,
    tailnet_identity: String,
}

impl Drop for WsPresenceGuard {
    fn drop(&mut self) {
        if let Ok(mut guard) = self.inner.write() {
            if let Some(count) = guard.active_ws.get_mut(&self.tailnet_identity) {
                if *count <= 1 {
                    guard.active_ws.remove(&self.tailnet_identity);
                } else {
                    *count -= 1;
                }
            }
        }
    }
}

impl GateStore {
    pub fn new(config: GateConfig) -> Self {
        let (tx, _rx) = broadcast::channel(256);
        let inner = StoreInner {
            rng: SystemRandom::new(),
            next_cursor: 1,
            devices: HashMap::new(),
            events: BTreeMap::new(),
            event_cursors: HashMap::new(),
            decisions: HashMap::new(),
            active_ws: HashMap::new(),
            audit_log: Vec::new(),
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

    /// Generates a fresh 32-byte random pairing challenge (base64url without padding).
    pub fn issue_pairing_challenge(&self, tailnet_identity: &str) -> String {
        let mut buf = [0u8; 32];
        let guard = self.inner.write().expect("store lock poisoned");
        let _ = guard.rng.fill(&mut buf);
        let _ = tailnet_identity;
        URL_SAFE_NO_PAD.encode(buf)
    }

    /// Enrolls a device profile keyed by `device_id` and bound to `tailnet_identity`.
    /// Refuses silent key overwrites (`409 device_already_enrolled`) and `simulated: true`
    /// in production mode (`403 simulated_rejected`).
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
        // Validate uncompressed X9.63 P-256 public key (65 bytes, 0x04 prefix).
        decode_x963_p256_public_key(&req.public_key_x963_b64)?;

        let mut guard = self.inner.write().expect("store lock poisoned");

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
        guard.devices.insert(profile.device_id.clone(), profile.clone());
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

    /// Returns `true` if `tailnet_identity` has at least one active (non-revoked) enrolled device.
    pub fn is_enrolled_peer(&self, tailnet_identity: &str) -> bool {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .devices
            .values()
            .any(|d| !d.revoked && d.tailnet_identity == norm_id)
    }

    pub fn get_device(&self, device_id: &str) -> Option<DeviceProfile> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.devices.get(device_id).cloned()
    }

    /// Publishes a new `GateEvent` into the feed and broadcasts it to connected WebSocket clients.
    pub fn publish_event(
        &self,
        input: PublishEventInput,
        _now: OffsetDateTime,
    ) -> Result<GateEvent, GateError> {
        if input.id.trim().is_empty() {
            return Err(GateError::invalid_request("event id must not be empty"));
        }
        if input.reason.trim().is_empty() {
            return Err(GateError::invalid_request(
                "event reason is required and must not be empty",
            ));
        }
        // Validate RFC 3339 expiry.
        parse_rfc3339(&input.expiry)?;

        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.event_cursors.contains_key(&input.id) {
            return Err(GateError::invalid_request(format!(
                "event '{}' already exists",
                input.id
            )));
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
        let _ = guard.tx.send(event.clone());
        Ok(event)
    }

    /// Lists events with `cursor > since` (if provided) and optional `status` filter.
    pub fn list_events(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> Vec<GateEvent> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let after = since.unwrap_or(0);
        let mut out = Vec::new();
        for event in guard.events.values_mut() {
            Self::refresh_expiry(event, now);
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
        out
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

    /// Marks `tailnet_identity` as connected on WebSocket until the returned guard is dropped.
    pub fn ws_connected(&self, tailnet_identity: &str) -> WsPresenceGuard {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let mut guard = self.inner.write().expect("store lock poisoned");
        *guard.active_ws.entry(norm_id.clone()).or_insert(0) += 1;
        WsPresenceGuard {
            inner: Arc::clone(&self.inner),
            tailnet_identity: norm_id,
        }
    }

    /// Returns `true` when `tailnet_identity` currently has at least one active WebSocket.
    pub fn is_peer_online(&self, tailnet_identity: &str) -> bool {
        let norm_id = tailnet_identity.trim().to_ascii_lowercase();
        let guard = self.inner.read().expect("store lock poisoned");
        guard.active_ws.get(&norm_id).copied().unwrap_or(0) > 0
    }

    /// Presence policy: suppress duplicate APNs pushes while the peer is connected via WebSocket.
    pub fn should_send_apns(&self, tailnet_identity: &str) -> bool {
        !self.is_peer_online(tailnet_identity)
    }

    /// Verifies and applies a signed decision. Fail-closed on every error condition.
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

        // Check replay / conflict by decision_id before checking event expiry/resolution.
        if let Some(prev) = guard.decisions.get(&req.decision_id) {
            if prev.request.rp_id == req.rp_id
                && prev.request.device_id == req.device_id
                && prev.request.key_id == req.key_id
                && prev.request.event_id == req.event_id
                && prev.request.decision == req.decision
                && prev.request.signed_at == req.signed_at
                && prev.request.signature_der_b64 == req.signature_der_b64
            {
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
                "decision_id '{}' was already used with different signed parameters",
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

        // Deny is accepted with owner_presence_verified: false at the protocol level.
        let owner_presence_verified = match req.decision {
            DecisionKind::Approve => req.owner_presence_verified,
            DecisionKind::Deny => req.owner_presence_verified,
        };

        let outcome = DecisionOutcome {
            decision_id: req.decision_id.clone(),
            event_id: req.event_id.clone(),
            decision: req.decision,
            status: new_status,
            idempotent_replay: false,
            owner_presence_verified,
            resolved_at,
        };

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
        guard.audit_log.clone()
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
        guard.audit_log.push(AuditRecord {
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
