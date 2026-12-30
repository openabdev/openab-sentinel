use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use serde::{Deserialize, Serialize};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use ring::rand::{SecureRandom, SystemRandom};
use time::{Duration, OffsetDateTime};
use tokio::sync::{broadcast, watch};

use crate::apns::{validate_apns_environment, validate_apns_token};
use crate::crypto::{
    canonical_autopilot_preimage, canonical_decision_preimage, canonical_pairing_preimage,
    canonical_passkey_register_preimage, canonical_step_up_key_pop_preimage,
    canonical_step_up_key_register_device_preimage, canonical_step_up_key_rotate_prev_preimage,
    canonical_tier_override_preimage, canonical_tier_override_step_up_preimage,
    decode_x963_p256_public_key, format_rfc3339, parse_rfc3339, validate_signed_at,
    verify_decision_signature,
};
use crate::error::GateError;
use crate::fcm::validate_fcm_token;
use crate::sync::{
    normalize_sync_identity, ServerSyncMessage, SyncConfig, SyncError, SyncEventKind,
    SyncHandshake, SyncLog, SyncSnapshot, SyncStreamMeta, DEFAULT_SYNC_IDENTITY,
};
use crate::types::{
    AuditRecord, AutopilotMode, AutopilotStatusResponse, BroadcastResult, DecisionKind,
    DecisionOutcome, DeviceProfile, DeviceStepUpKey, EventStatus, GateEvent,
    PairingCompleteRequest, PairingOptionsResponse, PasskeyAuthCompleteRequest,
    PasskeyAuthOptionsResponse, PasskeyCredentialRecord, PasskeyRegisterCompleteRequest,
    PasskeyRegisterOptionsResponse, PasskeySessionResponse, PublishEventInput,
    RegisterStepUpKeyRequest, RegisterStepUpKeyResponse, RiskLevel, SignedAutopilotToggleRequest,
    SignedDecisionRequest, StepUpKeyChallengeRequest, StepUpKeyChallengeResponse,
    StepUpKeyRotationReason, TierOverrideActionBinding, TierOverrideAuditInput,
    TierOverrideDeviceKeyStepUp, TierOverrideDirection, TierOverrideLevel,
    TierOverridePasskeyAssertion, TierOverridePushNotification, TierOverrideStepUpChallengeRequest,
    TierOverrideStepUpChallengeResponse, TierOverridesResponse, UpdateAutopilotPreferencesRequest,
    UpdateTierOverrideRequest, WellKnownConfig, CANONICAL_TIER_CATEGORIES,
};
use crate::webauthn::{
    decode_b64_flexible, parse_attestation_object, parse_authenticator_data, sha256_hex,
    verify_assertion_signature, verify_client_data, verify_rp_id_hash,
};

/// Maximum number of events retained in memory (FIFO eviction when exceeded).
pub const MAX_EVENTS: usize = 10_000;

/// Maximum number of decision replay records retained in memory (FIFO eviction when exceeded).
pub const MAX_DECISIONS: usize = 10_000;

/// Maximum number of Autopilot mode-change replay records retained in memory.
pub const MAX_AUTOPILOT_CHANGES: usize = 1024;

/// Maximum number of tier-override change replay records retained in memory (`#460`).
pub const MAX_TIER_OVERRIDE_CHANGES: usize = 1024;

/// Maximum age (seconds) of a server-issued WebAuthn Passkey session token accepted as
/// cryptographic step-up proof for a tier downgrade (`#460`).
pub const PASSKEY_STEP_UP_MAX_AGE_SECS: i64 = 60;

/// Short TTL (seconds) for single-use tier-override device-key step-up challenges (`#547`).
pub const TIER_OVERRIDE_STEP_UP_TTL_SECS: i64 = 120;

/// Bridge allowing `sentinel-gate-core` HTTP handlers to read and mutate the live in-memory
/// Autopilot policy mode owned by `ap-proxy` (`#296`).
pub trait AutopilotControl: Send + Sync {
    /// Returns the live Autopilot mode, pending window, policy generation, and active grant scope.
    fn status(&self) -> Result<AutopilotStatusResponse, GateError>;

    /// Switches the live Autopilot mode in memory, bumps `policy_generation`, and writes a
    /// fail-closed audit record before returning the updated status.
    fn set_mode(
        &self,
        mode: AutopilotMode,
        actor_tailnet_identity: &str,
        device_id: &str,
        change_id: &str,
        signed_at: &str,
        owner_presence_verified: bool,
    ) -> Result<AutopilotStatusResponse, GateError>;
}

/// Callback invoked under the policy write lock when a tier override change is classified
/// as a downgrade (`new_tier < old_tier`), returning `Ok(true)` if cryptographic step-up succeeded.
pub type DowngradeAuthorizer<'a> =
    &'a mut (dyn FnMut(TierOverrideLevel, TierOverrideLevel) -> Result<bool, GateError> + 'a);

/// Callback building the structured audit record once `old_tier`, `direction`, `biometric_verified`,
/// and `next_generation` are known inside the policy write lock.
pub type TierOverrideAuditBuilder<'a> = &'a (dyn Fn(
    TierOverrideLevel,
    TierOverrideLevel,
    TierOverrideDirection,
    bool,
    u64,
) -> TierOverrideAuditInput
         + 'a);

/// Atomic outcome returned by [`TierOverrideControl::apply_override_atomic`].
#[derive(Clone, Debug)]
pub struct AppliedTierOverride {
    pub old_tier: TierOverrideLevel,
    pub direction: TierOverrideDirection,
    pub biometric_verified: bool,
    pub response: TierOverridesResponse,
    pub audit: TierOverrideAuditInput,
}

/// Bridge allowing `sentinel-gate-core` HTTP handlers to read, atomically classify/authorize/audit/persist,
/// and hot-apply Layer 2 tier overrides owned by `ap-proxy` (`#460`).
pub trait TierOverrideControl: Send + Sync {
    /// Returns current effective overrides, seeded defaults, known categories, and generation.
    fn status(&self) -> Result<TierOverridesResponse, GateError>;

    /// Executes direction classification, downgrade step-up authorization, durable-before-effect
    /// audit write, atomic sidecar persistence, and live snapshot swap under the policy write lock.
    fn apply_override_atomic(
        &self,
        category: &str,
        target_tier: TierOverrideLevel,
        reset_to_default: bool,
        authorize_downgrade: DowngradeAuthorizer<'_>,
        build_audit: TierOverrideAuditBuilder<'_>,
    ) -> Result<AppliedTierOverride, GateError>;

    /// Writes a structured tier-override audit record (rejection, replay, or broadcast) to `audit.jsonl`.
    /// Must fail closed (return `Err`) if the audit sink write fails.
    fn record_override_audit(&self, rec: &TierOverrideAuditInput) -> Result<(), GateError>;
}

/// Async broadcaster sending zero-secret APNs + FCM push notifications to ALL active registered
/// owner devices on EVERY applied tier-override change (`#460` AC2).
pub trait TierOverrideBroadcaster: Send + Sync {
    fn broadcast_tier_override(
        &self,
        notification: TierOverridePushNotification,
        now: OffsetDateTime,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = BroadcastResult> + Send + '_>>;
}

/// Outcome returned by [`GateStore::update_tier_override`] before async push broadcast.
#[derive(Clone, Debug)]
pub struct TierOverrideUpdateResult {
    pub response: TierOverridesResponse,
    pub audit: TierOverrideAuditInput,
    pub push_notification: Option<TierOverridePushNotification>,
    pub replayed: bool,
}

/// Maximum number of audit log entries retained in memory (FIFO eviction when exceeded).
pub const MAX_AUDIT_RECORDS: usize = 10_000;

/// Maximum number of pending pairing challenges retained in memory.
pub const MAX_PENDING_CHALLENGES: usize = 1_024;

/// TTL for single-use pairing challenges (seconds).
pub const PAIRING_CHALLENGE_TTL_SECS: i64 = 300;

/// Capacity of the internal WebSocket broadcast channel.
pub const BROADCAST_CAPACITY: usize = 256;

/// Short-lived Passkey session bearer TTL (seconds): 15 minutes.
pub const PASSKEY_SESSION_TTL_SECS: i64 = 900;

/// Maximum number of active (non-revoked) devices allowed per tailnet identity.
pub const MAX_DEVICES_PER_IDENTITY: usize = 8;

/// Maximum number of Passkey credentials retained in memory.
pub const MAX_PASSKEY_CREDENTIALS: usize = 1_024;

/// Maximum number of active Passkey sessions retained in memory.
pub const MAX_PASSKEY_SESSIONS: usize = 1_024;

/// Maximum Passkey challenges a single device may request within the rate window.
pub const MAX_PASSKEY_CHALLENGES_PER_DEVICE: usize = 5;

/// Rate-limiting window for per-device Passkey challenge issuance (seconds).
pub const PASSKEY_CHALLENGE_RATE_WINDOW_SECS: i64 = 60;

/// Schema version written into the persistent device registration JSON envelope.
pub const DEVICE_STORE_SCHEMA_VERSION: u32 = 1;

static TMP_WRITE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Stage-1 header used to validate `schema_version` before deserializing the full payload.
#[derive(Deserialize)]
struct PersistedStoreHeader {
    schema_version: u32,
}

fn deserialize_required_option<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Option::<String>::deserialize(deserializer)
}

/// Dedicated on-disk representation of an enrolled device.
///
/// Kept intentionally separate from the HTTP DTO [`DeviceProfile`] so API serde attributes
/// (such as `skip_serializing` on `apns_token` and `fcm_token`) can never silently drop
/// persisted fields.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedDeviceRecord {
    device_id: String,
    tailnet_identity: String,
    key_id: String,
    public_key_x963_b64: String,
    #[serde(deserialize_with = "deserialize_required_option")]
    passkey_credential_id: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    apns_token: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    apns_environment: Option<String>,
    #[serde(deserialize_with = "deserialize_required_option")]
    fcm_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step_up_key: Option<DeviceStepUpKey>,
    enrolled_at: String,
    revoked: bool,
}

impl std::fmt::Debug for PersistedDeviceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PersistedDeviceRecord")
            .field("device_id", &self.device_id)
            .field("tailnet_identity", &self.tailnet_identity)
            .field("key_id", &self.key_id)
            .field("public_key_x963_b64", &self.public_key_x963_b64)
            .field("passkey_credential_id", &self.passkey_credential_id)
            .field(
                "apns_token",
                &self.apns_token.as_ref().map(|_| "<redacted>"),
            )
            .field("apns_environment", &self.apns_environment)
            .field("fcm_token", &self.fcm_token.as_ref().map(|_| "<redacted>"))
            .field("locale", &self.locale)
            .field("step_up_key", &self.step_up_key)
            .field("enrolled_at", &self.enrolled_at)
            .field("revoked", &self.revoked)
            .finish()
    }
}

impl From<&DeviceProfile> for PersistedDeviceRecord {
    fn from(d: &DeviceProfile) -> Self {
        Self {
            device_id: d.device_id.clone(),
            tailnet_identity: d.tailnet_identity.clone(),
            key_id: d.key_id.clone(),
            public_key_x963_b64: d.public_key_x963_b64.clone(),
            passkey_credential_id: d.passkey_credential_id.clone(),
            apns_token: d.apns_token.clone(),
            apns_environment: d.apns_environment.clone(),
            fcm_token: d.fcm_token.clone(),
            locale: d.locale.clone(),
            step_up_key: d.step_up_key.clone(),
            enrolled_at: d.enrolled_at.clone(),
            revoked: d.revoked,
        }
    }
}

impl PersistedDeviceRecord {
    fn into_device_profile(self) -> DeviceProfile {
        DeviceProfile {
            device_id: self.device_id,
            tailnet_identity: self.tailnet_identity,
            key_id: self.key_id,
            public_key_x963_b64: self.public_key_x963_b64,
            passkey_credential_id: self.passkey_credential_id,
            apns_token: self.apns_token,
            apns_environment: self.apns_environment,
            fcm_token: self.fcm_token,
            locale: self.locale,
            step_up_key: self.step_up_key,
            enrolled_at: self.enrolled_at,
            revoked: self.revoked,
        }
    }
}

/// Dedicated on-disk representation of a Passkey credential record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedPasskeyCredentialRecord {
    credential_id: String,
    device_id: String,
    tailnet_identity: String,
    public_key_x963_b64: String,
    sign_count: u32,
    registered_at: String,
}

impl From<&PasskeyCredentialRecord> for PersistedPasskeyCredentialRecord {
    fn from(c: &PasskeyCredentialRecord) -> Self {
        Self {
            credential_id: c.credential_id.clone(),
            device_id: c.device_id.clone(),
            tailnet_identity: c.tailnet_identity.clone(),
            public_key_x963_b64: c.public_key_x963_b64.clone(),
            sign_count: c.sign_count,
            registered_at: c.registered_at.clone(),
        }
    }
}

impl PersistedPasskeyCredentialRecord {
    fn into_credential_record(self) -> PasskeyCredentialRecord {
        PasskeyCredentialRecord {
            credential_id: self.credential_id,
            device_id: self.device_id,
            tailnet_identity: self.tailnet_identity,
            public_key_x963_b64: self.public_key_x963_b64,
            sign_count: self.sign_count,
            registered_at: self.registered_at,
        }
    }
}

/// Dedicated on-disk per-identity preferences (`#513`).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct PersistedIdentityPreferences {
    #[serde(default)]
    ignore_green_notifications: bool,
}

impl PersistedIdentityPreferences {
    fn is_default(&self) -> bool {
        !self.ignore_green_notifications
    }
}

/// Versioned on-disk envelope (v1) for persisted device and Passkey registrations.
///
/// `passkey_credentials` is intentionally required (no `#[serde(default)]`) so a corrupt or
/// truncated v1 file can never silently downgrade registered Passkey devices to tailnet-only.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct PersistedDeviceStore {
    schema_version: u32,
    devices: BTreeMap<String, PersistedDeviceRecord>,
    passkey_credentials: BTreeMap<String, PersistedPasskeyCredentialRecord>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    identity_preferences: BTreeMap<String, PersistedIdentityPreferences>,
}

/// Scrubbed dangling `passkey_credential_id` reference found while loading a persisted store.
struct ScrubbedPasskeyRef {
    tailnet_identity: String,
    device_id: String,
}

impl PersistedDeviceStore {
    fn from_maps(
        devices: &HashMap<String, DeviceProfile>,
        passkey_credentials: &HashMap<String, PasskeyCredentialRecord>,
        identity_preferences: &BTreeMap<String, PersistedIdentityPreferences>,
    ) -> Self {
        Self {
            schema_version: DEVICE_STORE_SCHEMA_VERSION,
            devices: devices
                .iter()
                .map(|(k, v)| (k.clone(), PersistedDeviceRecord::from(v)))
                .collect(),
            passkey_credentials: passkey_credentials
                .iter()
                .map(|(k, v)| (k.clone(), PersistedPasskeyCredentialRecord::from(v)))
                .collect(),
            identity_preferences: identity_preferences
                .iter()
                .filter(|(_, v)| !v.is_default())
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    fn validate_and_scrub(&mut self) -> io::Result<Vec<ScrubbedPasskeyRef>> {
        let mut scrubbed = Vec::new();
        for (key, dev) in &mut self.devices {
            if key != &dev.device_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: device map key mismatch",
                ));
            }
            if dev.revoked
                && (dev.apns_token.is_some()
                    || dev.apns_environment.is_some()
                    || dev.fcm_token.is_some()
                    || dev.passkey_credential_id.is_some())
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: revoked device retains active tokens or passkey reference",
                ));
            }
            // Initial pairing may supply a client `passkey_credential_id` before WebAuthn
            // registration completes. Tolerate and scrub dangling references on load so
            // legitimate pairings are never bricked on restart.
            if let Some(cid) = dev.passkey_credential_id.as_deref() {
                let valid = self
                    .passkey_credentials
                    .get(cid)
                    .is_some_and(|cred| cred.device_id == dev.device_id);
                if !valid {
                    dev.passkey_credential_id = None;
                    scrubbed.push(ScrubbedPasskeyRef {
                        tailnet_identity: dev.tailnet_identity.clone(),
                        device_id: dev.device_id.clone(),
                    });
                }
            }
        }
        for (key, cred) in &self.passkey_credentials {
            if key != &cred.credential_id {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: passkey credential map key mismatch",
                ));
            }
            let Some(dev) = self.devices.get(&cred.device_id) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: passkey credential references unknown device",
                ));
            };
            if dev.revoked {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: revoked device still has passkey credential",
                ));
            }
            if dev.tailnet_identity != cred.tailnet_identity {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "device store invariant violated: passkey credential identity mismatch",
                ));
            }
        }
        Ok(scrubbed)
    }
}

fn validate_store_path(path: &Path) -> io::Result<()> {
    let raw = path.to_string_lossy();
    if raw.trim().is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device store path must not be empty",
        ));
    }
    if raw.ends_with('/') || (cfg!(windows) && raw.ends_with('\\')) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device store path must not end with a directory separator",
        ));
    }
    if path.file_name().is_none() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device store path must reference a file name",
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_existing_parent_permissions(parent: &Path) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    if !parent.exists() {
        return Ok(());
    }
    let meta = fs::metadata(parent)?;
    if !meta.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "device store parent path is not a directory",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o022) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "device store parent directory must not be group- or world-writable",
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_existing_parent_permissions(_parent: &Path) -> io::Result<()> {
    Ok(())
}

fn load_persisted_store(
    path: &Path,
) -> io::Result<Option<(PersistedDeviceStore, Vec<ScrubbedPasskeyRef>)>> {
    validate_store_path(path)?;

    match fs::metadata(path) {
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "device store path is a directory",
            ));
        }
        Ok(meta) => {
            check_existing_parent_permissions(parent_dir(path))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = meta.permissions().mode() & 0o777;
                if (mode & 0o177) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "device store file permissions must be 0600 or stricter",
                    ));
                }
            }
            let _ = meta;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            check_existing_parent_permissions(parent_dir(path))?;
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let bytes = fs::read(path)?;

    // Stage 1: parse only `schema_version` first without echoing raw JSON values on failure.
    let header: PersistedStoreHeader = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt device store JSON or missing schema_version",
        )
    })?;
    if header.schema_version != DEVICE_STORE_SCHEMA_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!(
                "unsupported device store schema_version {} (expected {DEVICE_STORE_SCHEMA_VERSION})",
                header.schema_version
            ),
        ));
    }

    // Stage 2: parse the full v1 envelope strictly (no silent defaults on required fields).
    let mut persisted: PersistedDeviceStore = serde_json::from_slice(&bytes).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "corrupt or incomplete device store v1 payload",
        )
    })?;
    let scrubbed = persisted.validate_and_scrub()?;
    Ok(Some((persisted, scrubbed)))
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn sync_dir_best_effort(dir: &Path, context: &str) {
    match File::open(dir) {
        Ok(handle) => {
            if let Err(e) = handle.sync_all() {
                eprintln!(
                    "sentinel-gate-core: warning: failed to sync device store {context} ({:?})",
                    e.kind()
                );
            }
        }
        Err(e) => {
            eprintln!(
                "sentinel-gate-core: warning: failed to open device store {context} for sync ({:?})",
                e.kind()
            );
        }
    }
}

fn remove_tmp_best_effort(tmp_path: &Path) {
    if let Err(e) = fs::remove_file(tmp_path) {
        if e.kind() != io::ErrorKind::NotFound {
            eprintln!(
                "sentinel-gate-core: warning: failed to remove temporary device store file ({:?})",
                e.kind()
            );
        }
    }
}

fn ensure_parent_dir(parent: &Path) -> io::Result<()> {
    if parent.exists() {
        return Ok(());
    }
    // Collect missing ancestor directories so every newly created directory receives mode 0700.
    let mut missing = Vec::new();
    let mut cur = Some(parent);
    while let Some(dir) = cur {
        if dir.as_os_str().is_empty() || dir.exists() {
            break;
        }
        missing.push(dir.to_path_buf());
        cur = dir.parent();
    }
    for dir in missing.into_iter().rev() {
        match fs::create_dir(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
            sync_dir_best_effort(&dir, "created directory");
        }
    }
    Ok(())
}

fn open_unique_temp_file(path: &Path) -> io::Result<(PathBuf, File)> {
    let parent = parent_dir(path);
    ensure_parent_dir(parent)?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("devices.json");
    let seq = TMP_WRITE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&tmp_path)?;
    Ok((tmp_path, file))
}

fn is_stale_store_tmp_name(store_file_name: &str, candidate: &str) -> bool {
    let prefix = format!(".{store_file_name}.");
    let Some(rest) = candidate
        .strip_prefix(&prefix)
        .and_then(|s| s.strip_suffix(".tmp"))
    else {
        return false;
    };
    let Some((pid, seq)) = rest.split_once('.') else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

fn cleanup_stale_tmp_files(path: &Path) {
    let parent = parent_dir(path);
    let store_file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("devices.json");
    let entries = match fs::read_dir(parent) {
        Ok(e) => e,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            eprintln!(
                "sentinel-gate-core: warning: failed to scan device store directory for stale tmp files ({:?})",
                e.kind()
            );
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(e) => e,
            Err(e) => {
                eprintln!(
                    "sentinel-gate-core: warning: failed to read device store directory entry ({:?})",
                    e.kind()
                );
                continue;
            }
        };
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if !is_stale_store_tmp_name(store_file_name, &name) {
            continue;
        }
        if !entry.file_type().is_ok_and(|t| t.is_file()) {
            continue;
        }
        remove_tmp_best_effort(&entry.path());
    }
}

fn probe_store_path_writable(path: &Path) -> io::Result<()> {
    let (tmp_path, file) = open_unique_temp_file(path)?;
    drop(file);
    remove_tmp_best_effort(&tmp_path);
    Ok(())
}

fn write_persisted_store(path: &Path, snapshot: &PersistedDeviceStore) -> io::Result<()> {
    let parent = parent_dir(path);
    let (tmp_path, mut file) = open_unique_temp_file(path)?;

    let mut payload = match serde_json::to_vec_pretty(snapshot) {
        Ok(p) => p,
        Err(_) => {
            drop(file);
            remove_tmp_best_effort(&tmp_path);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "failed to serialize device store",
            ));
        }
    };
    payload.push(0x0a);

    let write_res = (|| -> io::Result<()> {
        file.write_all(&payload)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if write_res.is_err() {
        remove_tmp_best_effort(&tmp_path);
        return write_res;
    }

    // Rename has already committed on disk. Parent directory sync is best-effort so a
    // post-rename sync error never splits in-memory state from the committed file.
    #[cfg(unix)]
    sync_dir_best_effort(parent, "parent directory");
    Ok(())
}

/// Configuration for `GateStore`.
#[derive(Clone, Debug)]
pub struct GateConfig {
    pub rp_id: String,
    pub rp_name: String,
    /// Exact expected WebAuthn `clientDataJSON.origin` (e.g. `https://sentinel.tailnet.ts.net`).
    pub expected_origin: String,
    /// Apple App ID (`<TEAM_ID>.<BUNDLE_ID>`) served in `/.well-known/apple-app-site-association`.
    pub apple_app_id: String,
    pub server_public_key_b64: Option<String>,
    pub protocol_version: String,
    /// When `true` (default), `simulated: true` requests are rejected with `403`.
    pub production_mode: bool,
    /// When `true`, disables the temporary v1 tailnet-only migration fallback for feed/WS
    /// even before a device registers a Passkey credential.
    pub require_passkey_session: bool,
    /// Explicit allowlist of authorized owner tailnet identities (`#460` AC4).
    ///
    /// Non-owner callers (including any `tag:*` direct-bind agent caller) are rejected with
    /// `403 owner_authorization_required` on pairing, passkey registration, and tier-override
    /// mutation. `PUT /api/v1/tier-overrides` ALWAYS fails closed when this list is empty.
    pub owner_identities: Vec<String>,
}

impl GateConfig {
    pub fn new(rp_id: impl Into<String>, rp_name: impl Into<String>) -> Self {
        let rp_id = rp_id.into();
        let expected_origin = format!("https://{rp_id}");
        Self {
            rp_id,
            rp_name: rp_name.into(),
            expected_origin,
            apple_app_id: "6LPQNY95AQ.com.ttmuse.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "2".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        }
    }

    pub fn with_owner_identities<I, S>(mut self, owners: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.owner_identities = owners
            .into_iter()
            .map(|o| normalize_sync_identity(&o.into()))
            .filter(|o| !o.is_empty() && !o.starts_with("tag:"))
            .collect();
        self
    }

    pub fn with_expected_origin(mut self, origin: impl Into<String>) -> Self {
        self.expected_origin = origin.into();
        self
    }

    pub fn with_apple_app_id(mut self, app_id: impl Into<String>) -> Self {
        self.apple_app_id = app_id.into();
        self
    }

    pub fn with_require_passkey_session(mut self, required: bool) -> Self {
        self.require_passkey_session = required;
        self
    }

    pub fn well_known(&self) -> WellKnownConfig {
        WellKnownConfig {
            protocol_version: self.protocol_version.clone(),
            rp_id: self.rp_id.clone(),
            rp_name: self.rp_name.clone(),
            server_public_key_b64: self.server_public_key_b64.clone(),
            supported_modes: vec![
                "apns".to_string(),
                "fcm".to_string(),
                "websocket".to_string(),
            ],
            default_theme: "style-b".to_string(),
            auth_extensions: vec!["session-bearer-v2".to_string()],
        }
    }
}

/// Result of publishing an event atomically with per-device push eligibility flags.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublishedEvent {
    pub event: GateEvent,
    /// Map of active `device_id` -> `should_send_apns` computed atomically under the write lock
    /// when the event was inserted (always `true` for active devices of `owner_identity`;
    /// clients deduplicate foreground/WS arrivals by `event_id`).
    pub should_send_apns: BTreeMap<String, bool>,
    /// Map of active `device_id` -> `should_send_fcm` computed atomically under the write lock
    /// when the event was inserted (always `true` for active devices of `owner_identity`;
    /// clients deduplicate foreground/WS arrivals by `event_id`).
    pub should_send_fcm: BTreeMap<String, bool>,
}

#[derive(Clone, Debug)]
struct PendingChallenge {
    tailnet_identity: String,
    expires_at: OffsetDateTime,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PasskeyChallengePurpose {
    Register,
    Auth,
    StepUpKeyRegister,
    TierOverrideStepUp,
}

#[derive(Clone, Debug)]
struct PendingPasskeyChallenge {
    purpose: PasskeyChallengePurpose,
    device_id: String,
    tailnet_identity: String,
    action_binding: Option<TierOverrideActionBinding>,
    /// Bound step-up key ID for `TierOverrideStepUp` challenges (`#547`).
    step_up_key_id: Option<String>,
    expires_at: OffsetDateTime,
}

/// Server-side session record. Stores ONLY SHA-256 hash of the bearer token.
#[derive(Clone, Debug)]
struct SessionRecord {
    device_id: String,
    tailnet_identity: String,
    #[allow(dead_code)]
    credential_id: String,
    expires_at: OffsetDateTime,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RecordedDecision {
    request: SignedDecisionRequest,
    outcome: DecisionOutcome,
}

struct RecordedAutopilotChange {
    request: SignedAutopilotToggleRequest,
    status: AutopilotStatusResponse,
}

struct RecordedTierOverrideChange {
    request: UpdateTierOverrideRequest,
    response: TierOverridesResponse,
    /// Pending `tier_override_broadcast` audit receipt retained when initial durable persistence
    /// failed after the mutation and push already completed; retried on idempotent replay.
    pending_broadcast_audit: Option<TierOverrideAuditInput>,
}

struct StoreInner {
    rng: SystemRandom,
    next_cursor: u64,
    devices: HashMap<String, DeviceProfile>,
    challenges: HashMap<String, PendingChallenge>,
    challenge_order: VecDeque<String>,
    events: BTreeMap<u64, GateEvent>,
    event_cursors: HashMap<String, u64>,
    /// Owning normalized tailnet identity keyed by `event_id` for per-identity sync isolation (`#422`).
    event_identities: HashMap<String, String>,
    /// Display-only localized English action headlines keyed by `event_id` (`#311`).
    /// Never enters authorization, signing, risk, or decision canonicalization.
    event_localized_actions: HashMap<String, String>,
    decisions: HashMap<String, RecordedDecision>,
    decision_order: VecDeque<String>,
    autopilot_control: Option<Arc<dyn AutopilotControl>>,
    autopilot_changes: HashMap<String, RecordedAutopilotChange>,
    autopilot_change_order: VecDeque<String>,
    /// Per-identity persisted preferences (e.g. `ignore_green_notifications`, `#513`).
    identity_preferences: BTreeMap<String, PersistedIdentityPreferences>,
    tier_override_control: Option<Arc<dyn TierOverrideControl>>,
    tier_override_broadcaster: Option<Arc<dyn TierOverrideBroadcaster>>,
    owner_identities: Vec<String>,
    tier_override_changes: HashMap<String, RecordedTierOverrideChange>,
    tier_override_change_order: VecDeque<String>,
    /// Active WebSocket connection count keyed by `device_id`.
    active_ws: HashMap<String, usize>,
    /// Revocation signal sender keyed by `device_id`.
    revoke_tx: HashMap<String, watch::Sender<bool>>,
    /// Passkey credentials keyed by `credential_id` (public key + sign_count only).
    passkey_credentials: HashMap<String, PasskeyCredentialRecord>,
    /// Single-use WebAuthn challenges keyed by base64url challenge string.
    passkey_challenges: HashMap<String, PendingPasskeyChallenge>,
    passkey_challenge_order: VecDeque<String>,
    /// Recent Passkey challenge issuance timestamps per `device_id` for rate limiting.
    passkey_challenge_rates: HashMap<String, VecDeque<OffsetDateTime>>,
    /// Active short-lived session records keyed by SHA-256 hex digest of bearer token.
    sessions: HashMap<String, SessionRecord>,
    session_order: VecDeque<String>,
    audit_log: VecDeque<AuditRecord>,
    tx: broadcast::Sender<GateEvent>,
    sync_log: SyncLog<GateEvent>,
}

/// Thread-safe bounded state store for `sentinel-gate-core` with optional durable device persistence.
#[derive(Clone)]
pub struct GateStore {
    inner: Arc<RwLock<StoreInner>>,
    /// Serializes `set_autopilot_mode` across replay-cache check, controller mutation, and
    /// cache insertion so concurrent identical/conflicting `change_id`s are handled atomically.
    autopilot_mutation_lock: Arc<std::sync::Mutex<()>>,
    tier_override_mutation_lock: Arc<std::sync::Mutex<()>>,
    tx: broadcast::Sender<GateEvent>,
    sync_log: SyncLog<GateEvent>,
    config: GateConfig,
    instance_id: String,
    persistence_path: Option<PathBuf>,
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

/// Default interval for the proactive expired-payload sweep (`#292`).
pub const DEFAULT_EXPIRY_SWEEP_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);

impl GateStore {
    /// Creates an in-memory-only `GateStore` (used by unit tests and unconfigured deployments).
    pub fn new(config: GateConfig) -> Self {
        let sync_log = SyncLog::in_memory(SyncConfig::default())
            .expect("in-memory SQLite sync log initialization failed");
        Self::build(
            config,
            None,
            HashMap::new(),
            HashMap::new(),
            BTreeMap::new(),
            sync_log,
        )
    }

    /// Opens a `GateStore` backed by a versioned JSON device store and an explicit WAL-mode
    /// SQLite sync log at `sync_db_path`.
    pub fn open_with_sync_db(
        config: GateConfig,
        path: impl Into<PathBuf>,
        sync_db_path: impl AsRef<Path>,
        sync_config: SyncConfig,
    ) -> io::Result<Self> {
        let path = path.into();
        let (devices, passkey_credentials, identity_preferences, scrubbed) =
            match load_persisted_store(&path)? {
                Some((persisted, scrubbed)) => (
                    persisted
                        .devices
                        .into_iter()
                        .map(|(k, v)| (k, v.into_device_profile()))
                        .collect(),
                    persisted
                        .passkey_credentials
                        .into_iter()
                        .map(|(k, v)| (k, v.into_credential_record()))
                        .collect(),
                    persisted.identity_preferences,
                    scrubbed,
                ),
                None => {
                    probe_store_path_writable(&path)?;
                    (HashMap::new(), HashMap::new(), BTreeMap::new(), Vec::new())
                }
            };
        cleanup_stale_tmp_files(&path);
        let sync_log = SyncLog::open(sync_db_path, sync_config)
            .map_err(|e| io::Error::other(format!("failed to open sync sqlite db: {e}")))?;
        let store = Self::build(
            config,
            Some(path),
            devices,
            passkey_credentials,
            identity_preferences,
            sync_log,
        );
        if !scrubbed.is_empty() {
            let now = OffsetDateTime::now_utc();
            let mut guard = store.inner.write().expect("store lock poisoned");
            for item in scrubbed {
                Self::push_audit(
                    &mut guard,
                    now,
                    "store_load_scrub",
                    Some(&item.tailnet_identity),
                    Some(&item.device_id),
                    None,
                    None,
                    "scrubbed",
                    Some("dangling_passkey_credential_id"),
                );
            }
        }
        Ok(store)
    }

    /// Opens a `GateStore` backed by a versioned JSON file at `path`.
    ///
    /// - If `path` does not exist yet, verifies the parent directory is usable/writable and
    ///   starts empty, creating the file on the first mutation.
    /// - If `path` is a directory, unreadable, corrupt, has an unsupported `schema_version`, or
    ///   violates internal invariants, returns an explicit error without modifying or wiping it.
    pub fn open(config: GateConfig, path: impl Into<PathBuf>) -> io::Result<Self> {
        let path = path.into();
        let (devices, passkey_credentials, identity_preferences, scrubbed) =
            match load_persisted_store(&path)? {
                Some((persisted, scrubbed)) => (
                    persisted
                        .devices
                        .into_iter()
                        .map(|(k, v)| (k, v.into_device_profile()))
                        .collect(),
                    persisted
                        .passkey_credentials
                        .into_iter()
                        .map(|(k, v)| (k, v.into_credential_record()))
                        .collect(),
                    persisted.identity_preferences,
                    scrubbed,
                ),
                None => {
                    probe_store_path_writable(&path)?;
                    (HashMap::new(), HashMap::new(), BTreeMap::new(), Vec::new())
                }
            };
        cleanup_stale_tmp_files(&path);
        let sync_log = SyncLog::in_memory(SyncConfig::default())
            .map_err(|e| io::Error::other(format!("failed to initialize sync log: {e}")))?;
        let store = Self::build(
            config,
            Some(path),
            devices,
            passkey_credentials,
            identity_preferences,
            sync_log,
        );
        if !scrubbed.is_empty() {
            let now = OffsetDateTime::now_utc();
            let mut guard = store.inner.write().expect("store lock poisoned");
            for item in scrubbed {
                Self::push_audit(
                    &mut guard,
                    now,
                    "store_load_scrub",
                    Some(&item.tailnet_identity),
                    Some(&item.device_id),
                    None,
                    None,
                    "scrubbed",
                    Some("dangling_passkey_credential_id"),
                );
            }
        }
        Ok(store)
    }

    fn build(
        config: GateConfig,
        persistence_path: Option<PathBuf>,
        devices: HashMap<String, DeviceProfile>,
        passkey_credentials: HashMap<String, PasskeyCredentialRecord>,
        identity_preferences: BTreeMap<String, PersistedIdentityPreferences>,
        sync_log: SyncLog<GateEvent>,
    ) -> Self {
        let rng = SystemRandom::new();
        let mut id_bytes = [0u8; 16];
        rng.fill(&mut id_bytes)
            .expect("CSPRNG failure generating GateStore instance_id");
        let instance_id = id_bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let (tx, _rx) = broadcast::channel(BROADCAST_CAPACITY);
        let revoke_tx = devices
            .iter()
            .map(|(id, profile)| (id.clone(), watch::channel(profile.revoked).0))
            .collect();
        let next_cursor = sync_log
            .meta()
            .map(|m| m.latest_seq.saturating_add(1))
            .unwrap_or(1);
        let inner = StoreInner {
            rng,
            next_cursor,
            devices,
            challenges: HashMap::new(),
            challenge_order: VecDeque::new(),
            events: BTreeMap::new(),
            event_cursors: HashMap::new(),
            event_identities: HashMap::new(),
            event_localized_actions: HashMap::new(),
            decisions: HashMap::new(),
            decision_order: VecDeque::new(),
            autopilot_control: None,
            autopilot_changes: HashMap::new(),
            autopilot_change_order: VecDeque::new(),
            identity_preferences,
            tier_override_control: None,
            tier_override_broadcaster: None,
            owner_identities: config.owner_identities.clone(),
            tier_override_changes: HashMap::new(),
            tier_override_change_order: VecDeque::new(),
            active_ws: HashMap::new(),
            revoke_tx,
            passkey_credentials,
            passkey_challenges: HashMap::new(),
            passkey_challenge_order: VecDeque::new(),
            passkey_challenge_rates: HashMap::new(),
            sessions: HashMap::new(),
            session_order: VecDeque::new(),
            audit_log: VecDeque::new(),
            tx: tx.clone(),
            sync_log: sync_log.clone(),
        };
        Self {
            inner: Arc::new(RwLock::new(inner)),
            autopilot_mutation_lock: Arc::new(std::sync::Mutex::new(())),
            tier_override_mutation_lock: Arc::new(std::sync::Mutex::new(())),
            tx,
            sync_log,
            config,
            instance_id,
            persistence_path,
        }
    }

    /// Returns the configured persistent device store path, if any.
    pub fn persistence_path(&self) -> Option<&Path> {
        self.persistence_path.as_deref()
    }

    fn persist_snapshot(&self, snapshot: &PersistedDeviceStore) -> Result<(), GateError> {
        let Some(path) = self.persistence_path.as_deref() else {
            return Ok(());
        };
        write_persisted_store(path, snapshot).map_err(|e| {
            eprintln!(
                "sentinel-gate-core: failed to persist device store ({:?})",
                e.kind()
            );
            GateError::internal_error("failed to persist device store")
        })
    }

    pub fn config(&self) -> &GateConfig {
        &self.config
    }

    /// Ephemeral random hex identifier generated once per `GateStore` instance.
    /// Changes on every daemon restart so clients can detect cursor resets unambiguously.
    pub fn instance_id(&self) -> &str {
        &self.instance_id
    }

    /// Monotonic high-water sequence number of the SQLite sync log (`0` before any commit).
    pub fn latest_cursor(&self) -> u64 {
        self.latest_seq()
    }

    /// Returns a handle to the underlying SQLite [`SyncLog`].
    pub fn sync_log(&self) -> &SyncLog<GateEvent> {
        &self.sync_log
    }

    /// Reads stream metadata (`epoch`, `latest_seq`, `oldest_retained_seq`) for `identity`.
    pub fn sync_meta_for_identity(&self, identity: &str) -> SyncStreamMeta {
        self.sync_log
            .meta_for_identity(identity)
            .expect("sync log meta read failed")
    }

    /// Reads the current sync stream metadata (`epoch`, `latest_seq`, `oldest_retained_seq`).
    pub fn sync_meta(&self) -> SyncStreamMeta {
        let guard = self.inner.read().expect("store lock poisoned");
        let id = Self::resolve_publish_identity(&guard, None);
        guard
            .sync_log
            .meta_for_identity(&id)
            .expect("sync log meta read failed")
    }

    /// Returns the persistent `stream_epoch` identifier for this store's sync log.
    pub fn sync_epoch(&self) -> String {
        self.sync_meta().epoch
    }

    /// Monotonic high-water per-identity `seq` allocated on commit (`0` before first commit).
    pub fn latest_seq_for_identity(&self, identity: &str) -> u64 {
        self.sync_meta_for_identity(identity).latest_seq
    }

    /// Monotonic high-water global `seq` allocated on commit (`0` before any event commits).
    pub fn latest_seq(&self) -> u64 {
        self.sync_meta().latest_seq
    }

    /// Minimum `seq` guaranteed still retained for delta replay for `identity` (starts at `1`).
    pub fn oldest_retained_seq_for_identity(&self, identity: &str) -> u64 {
        self.sync_meta_for_identity(identity).oldest_retained_seq
    }

    /// Minimum `seq` guaranteed still retained for delta replay (starts at `1`).
    pub fn oldest_retained_seq(&self) -> u64 {
        self.sync_meta().oldest_retained_seq
    }

    /// Records a device's `last_acked_seq` and `last_seen_at` scoped to `identity` solely for
    /// retention floor protection and observability (never gates delivery semantics).
    pub fn record_device_ack_for_identity(
        &self,
        identity: &str,
        device_id: &str,
        last_acked_seq: u64,
        now: OffsetDateTime,
    ) {
        if let Err(e) =
            self.sync_log
                .record_device_ack_for_identity(identity, device_id, last_acked_seq, now)
        {
            eprintln!("sentinel-gate-core: failed to record device ack in sync log: {e}");
        }
    }

    /// Records a device's `last_acked_seq` and `last_seen_at` solely for retention floor
    /// protection and observability (never gates delivery semantics).
    pub fn record_device_ack(&self, device_id: &str, last_acked_seq: u64, now: OffsetDateTime) {
        self.record_device_ack_for_identity(DEFAULT_SYNC_IDENTITY, device_id, last_acked_seq, now);
    }

    /// Executes an atomic per-identity `snapshot(N) + subscribe(N+1)` (or `replay + subscribe`)
    /// handshake against the SQLite sync log.
    pub fn sync_handshake_for_identity(
        &self,
        identity: &str,
        client_epoch: Option<&str>,
        last_seen_seq: u64,
    ) -> Result<SyncHandshake<GateEvent>, SyncError> {
        self.sync_log
            .handshake_for_identity(identity, client_epoch, last_seen_seq)
    }

    /// Executes an atomic `snapshot(N) + subscribe(N+1)` (or `replay + subscribe`) handshake
    /// against the SQLite sync log.
    pub fn sync_handshake(
        &self,
        client_epoch: Option<&str>,
        last_seen_seq: u64,
    ) -> Result<SyncHandshake<GateEvent>, SyncError> {
        let id = {
            let guard = self.inner.read().expect("store lock poisoned");
            Self::resolve_publish_identity(&guard, None)
        };
        self.sync_log
            .handshake_for_identity(&id, client_epoch, last_seen_seq)
    }

    fn resolve_publish_identity(guard: &StoreInner, explicit: Option<&str>) -> String {
        if let Some(id) = explicit {
            return normalize_sync_identity(id);
        }
        let mut unique: Option<&str> = None;
        for dev in guard.devices.values() {
            if dev.revoked {
                continue;
            }
            match unique {
                None => unique = Some(dev.tailnet_identity.as_str()),
                Some(prev) if prev == dev.tailnet_identity.as_str() => {}
                Some(_) => return DEFAULT_SYNC_IDENTITY.to_string(),
            }
        }
        unique
            .map(normalize_sync_identity)
            .unwrap_or_else(|| DEFAULT_SYNC_IDENTITY.to_string())
    }

    fn event_identity(guard: &StoreInner, event_id: &str) -> String {
        guard
            .event_identities
            .get(event_id)
            .cloned()
            .unwrap_or_else(|| DEFAULT_SYNC_IDENTITY.to_string())
    }

    /// Applies display-only localization across a [`ServerSyncMessage`] without altering any
    /// sequence, epoch, or status metadata.
    pub fn localize_sync_message(
        &self,
        msg: ServerSyncMessage<GateEvent>,
        locale: crate::types::DisplayLocale,
    ) -> ServerSyncMessage<GateEvent> {
        match msg {
            ServerSyncMessage::Snapshot(snap) => ServerSyncMessage::Snapshot(SyncSnapshot {
                epoch: snap.epoch,
                snapshot_seq: snap.snapshot_seq,
                oldest_retained_seq: snap.oldest_retained_seq,
                reason: snap.reason,
                pending: snap
                    .pending
                    .into_iter()
                    .map(|ev| self.localize_event(ev, locale))
                    .collect(),
            }),
            ServerSyncMessage::Event(mut env) => {
                env.payload = self.localize_event(env.payload, locale);
                ServerSyncMessage::Event(env)
            }
            other => other,
        }
    }

    /// Generates a fresh 32-byte single-use CSPRNG pairing challenge bound to `tailnet_identity`.
    /// Fails closed with `500 internal_error` if the CSPRNG fails.
    pub fn issue_pairing_challenge(
        &self,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PairingOptionsResponse, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        if norm_id.is_empty() || norm_id.chars().any(char::is_control) {
            return Err(GateError::untrusted_peer(
                "tailnet identity is empty or contains invalid characters",
            ));
        }

        let mut buf = [0u8; 32];
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::require_owner_for_enrollment(&guard, &norm_id)?;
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
    /// - No silent `device_id` overwrite (`409 device_already_enrolled`); multiple distinct active
    ///   `device_id`s may share the same `tailnet_identity` up to [`MAX_DEVICES_PER_IDENTITY`]
    ///   (`409 device_limit_reached`, fail-closed, never evicts an existing device)
    pub fn enroll_device(
        &self,
        req: &PairingCompleteRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        if norm_id.is_empty() || norm_id.chars().any(char::is_control) {
            return Err(GateError::untrusted_peer(
                "tailnet identity is empty or contains invalid characters",
            ));
        }
        {
            let guard = self.inner.read().expect("store lock poisoned");
            Self::require_owner_for_enrollment(&guard, &norm_id)?;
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

        // Validate optional APNs fields with the same rules as PATCH /apns.
        let validated_apns_token = match req.apns_token.as_deref() {
            Some(tok) => Some(validate_apns_token(tok)?),
            None => None,
        };
        let validated_apns_env = match req.apns_environment.as_deref() {
            Some(env) => Some(validate_apns_environment(env)?),
            None => None,
        };
        let validated_fcm_token = match req.fcm_token.as_deref() {
            Some(tok) => Some(validate_fcm_token(tok)?),
            None => None,
        };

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

        // Enforce per-identity cap on active (non-revoked) devices (fail-closed; never evict).
        let active_for_identity = guard
            .devices
            .values()
            .filter(|d| !d.revoked && d.tailnet_identity == norm_id)
            .count();
        if active_for_identity >= MAX_DEVICES_PER_IDENTITY {
            Self::push_audit(
                &mut guard,
                now,
                "pairing_complete",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("device_limit_reached"),
            );
            return Err(GateError::device_limit_reached(format!(
                "active device limit ({MAX_DEVICES_PER_IDENTITY}) reached for this identity; revoke an unused device before enrolling another"
            )));
        }

        let normalized_locale = req.locale.as_deref().map(|raw| {
            crate::types::DisplayLocale::parse_allowlisted(Some(raw))
                .as_str()
                .to_string()
        });
        let profile = DeviceProfile {
            device_id: req.device_id.clone(),
            tailnet_identity: norm_id.clone(),
            key_id: req.key_id.clone(),
            public_key_x963_b64: req.public_key_x963_b64.trim().to_string(),
            passkey_credential_id: req.passkey_credential_id.clone(),
            apns_token: validated_apns_token,
            apns_environment: validated_apns_env,
            fcm_token: validated_fcm_token,
            locale: normalized_locale,
            step_up_key: None,
            enrolled_at: format_rfc3339(now),
            revoked: false,
        };
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                profile.device_id.clone(),
                PersistedDeviceRecord::from(&profile),
            );
            self.persist_snapshot(&snapshot)?;
        }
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

    /// Updates the display-only locale preference for `device_id` (owner-authenticated).
    ///
    /// Out-of-allowlist or malformed values normalize cleanly to `"zh-Hant"`.
    /// Never participates in authorization, signing, risk, or decision canonicalization.
    pub fn update_device_locale(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        locale: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let normalized = crate::types::DisplayLocale::parse_allowlisted(Some(locale))
            .as_str()
            .to_string();
        let mut updated = device.clone();
        updated.locale = Some(normalized);
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());
        Self::push_audit(
            &mut guard,
            now,
            "locale_update",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(updated)
    }

    /// Returns the persisted display-only locale for `device_id`, defaulting to `ZhHant`.
    pub fn device_locale(&self, device_id: &str) -> crate::types::DisplayLocale {
        let guard = self.inner.read().expect("store lock poisoned");
        let raw = guard
            .devices
            .get(device_id)
            .and_then(|d| d.locale.as_deref());
        crate::types::DisplayLocale::parse_allowlisted(raw)
    }

    /// Applies display-only localization to a `GateEvent` for the given `DisplayLocale`.
    ///
    /// For `ZhHant`, returns `event` untouched (byte-for-byte identical).
    /// For `En`, swaps `event.action` with the server-rendered English headline (if available)
    /// and translates the default missing-reason sentinel (`"未提供理由"` -> `"No reason provided"`).
    /// Never alters any non-display field (`id`, `cursor`, `risk`, `scan`, `payload_ref`, `expiry`,
    /// `status`, `resolved_*`, `raw_action`).
    pub fn localize_event(
        &self,
        mut event: GateEvent,
        locale: crate::types::DisplayLocale,
    ) -> GateEvent {
        if locale != crate::types::DisplayLocale::En {
            return event;
        }
        let action_en = {
            let guard = self.inner.read().expect("store lock poisoned");
            guard.event_localized_actions.get(&event.id).cloned()
        };
        if let Some(en) = action_en {
            event.action = en;
        }
        if event.reason == crate::types::MISSING_REASON_ZH_HANT {
            event.reason = crate::types::MISSING_REASON_EN.to_string();
        }
        event
    }

    pub fn update_apns(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        apns_token: String,
        apns_environment: Option<String>,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let validated_token = validate_apns_token(&apns_token)?;
        let validated_env = match apns_environment {
            Some(env) => Some(validate_apns_environment(&env)?),
            None => None,
        };
        let mut updated = device.clone();
        updated.apns_token = Some(validated_token);
        if validated_env.is_some() {
            updated.apns_environment = validated_env;
        }
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());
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

    /// Unregisters the APNs device token for `device_id` (owner-authenticated).
    pub fn clear_apns(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let mut updated = device.clone();
        updated.apns_token = None;
        updated.apns_environment = None;
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());
        Self::push_audit(
            &mut guard,
            now,
            "apns_unregister",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(updated)
    }

    /// Removes `failing_token` from `device_id` only if it still matches the currently
    /// stored token (prevents clobbering a concurrent token rotation).
    ///
    /// Returns `true` if a token was removed. Never logs the raw token.
    pub fn invalidate_apns_token(
        &self,
        device_id: &str,
        failing_token: &str,
        now: OffsetDateTime,
    ) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(device) = guard.devices.get_mut(device_id) else {
            return false;
        };
        let matches = device
            .apns_token
            .as_deref()
            .map(|t| t.eq_ignore_ascii_case(failing_token))
            .unwrap_or(false);
        if !matches {
            return false;
        }
        let mut updated = device.clone();
        updated.apns_token = None;
        let tailnet_identity = updated.tailnet_identity.clone();
        let _ = device;
        if let Some(path) = self.persistence_path.as_deref() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            if let Err(e) = write_persisted_store(path, &snapshot) {
                eprintln!(
                    "sentinel-gate-core: failed to persist apns invalidation ({:?})",
                    e.kind()
                );
                return false;
            }
        }
        guard.devices.insert(updated.device_id.clone(), updated);
        Self::push_audit(
            &mut guard,
            now,
            "apns_invalidated",
            Some(&tailnet_identity),
            Some(device_id),
            None,
            None,
            "removed",
            Some("apns_unregistered"),
        );
        true
    }

    /// Records an APNs push dispatch outcome in the bounded audit log (never logs tokens).
    pub fn record_apns_audit(
        &self,
        now: OffsetDateTime,
        tailnet_identity: &str,
        device_id: &str,
        event_id: &str,
        outcome: &str,
        reason: Option<&str>,
    ) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::push_audit(
            &mut guard,
            now,
            "apns_push",
            Some(tailnet_identity),
            Some(device_id),
            Some(event_id),
            None,
            outcome,
            reason,
        );
    }

    /// Updates the FCM registration token for `device_id` (owner-authenticated).
    pub fn update_fcm(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        fcm_token: String,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let validated_token = validate_fcm_token(&fcm_token)?;
        let mut updated = device.clone();
        updated.fcm_token = Some(validated_token);
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());
        Self::push_audit(
            &mut guard,
            now,
            "fcm_update",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(updated)
    }

    /// Unregisters the FCM registration token for `device_id` (owner-authenticated).
    pub fn clear_fcm(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let mut updated = device.clone();
        updated.fcm_token = None;
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());
        Self::push_audit(
            &mut guard,
            now,
            "fcm_unregister",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "accepted",
            None,
        );
        Ok(updated)
    }

    /// Removes `failing_token` from `device_id` only if it still matches the currently
    /// stored token (prevents clobbering a concurrent token rotation).
    ///
    /// Returns `true` if a token was removed. Never logs the raw token.
    pub fn invalidate_fcm_token(
        &self,
        device_id: &str,
        failing_token: &str,
        now: OffsetDateTime,
    ) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(device) = guard.devices.get_mut(device_id) else {
            return false;
        };
        let matches = device
            .fcm_token
            .as_deref()
            .map(|t| t == failing_token)
            .unwrap_or(false);
        if !matches {
            return false;
        }
        let mut updated = device.clone();
        updated.fcm_token = None;
        let tailnet_identity = updated.tailnet_identity.clone();
        let _ = device;
        if let Some(path) = self.persistence_path.as_deref() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            if let Err(e) = write_persisted_store(path, &snapshot) {
                eprintln!(
                    "sentinel-gate-core: failed to persist fcm invalidation ({:?})",
                    e.kind()
                );
                return false;
            }
        }
        guard.devices.insert(updated.device_id.clone(), updated);
        Self::push_audit(
            &mut guard,
            now,
            "fcm_invalidated",
            Some(&tailnet_identity),
            Some(device_id),
            None,
            None,
            "removed",
            Some("fcm_unregistered"),
        );
        true
    }

    /// Records an FCM push dispatch outcome in the bounded audit log (never logs tokens).
    pub fn record_fcm_audit(
        &self,
        now: OffsetDateTime,
        tailnet_identity: &str,
        device_id: &str,
        event_id: &str,
        outcome: &str,
        reason: Option<&str>,
    ) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::push_audit(
            &mut guard,
            now,
            "fcm_push",
            Some(tailnet_identity),
            Some(device_id),
            Some(event_id),
            None,
            outcome,
            reason,
        );
    }

    pub fn revoke_device(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<DeviceProfile, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        let mut updated = device.clone();
        updated.revoked = true;
        updated.apns_token = None;
        updated.apns_environment = None;
        updated.fcm_token = None;
        updated.passkey_credential_id = None;
        let _ = device;
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            snapshot
                .passkey_credentials
                .retain(|_, c| c.device_id != device_id);
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .devices
            .insert(updated.device_id.clone(), updated.clone());

        // Invalidate all Passkey credentials and sessions for this revoked device.
        guard
            .passkey_credentials
            .retain(|_, c| c.device_id != device_id);
        guard.sessions.retain(|_, s| s.device_id != device_id);
        {
            let inner = &mut *guard;
            inner
                .session_order
                .retain(|k| inner.sessions.contains_key(k));
            inner
                .passkey_challenges
                .retain(|_, c| c.device_id != device_id);
            inner
                .passkey_challenge_order
                .retain(|k| inner.passkey_challenges.contains_key(k));
        }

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

    /// Checks whether `tailnet_identity` has at least one active enrolled device.
    /// For device-scoped feed/WS/session resolution, use [`Self::check_peer_feed_access_with_session`].
    pub fn check_peer_feed_access(&self, tailnet_identity: &str) -> Result<String, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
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

    /// Returns all active (non-revoked) registered devices (`#460`).
    ///
    /// Single-owner assumption (documented per B11-F3): Sentinel Gate enforces an explicit
    /// owner allowlist (`owner_identities`) on enrollment; all active devices belong to the
    /// owner plane and receive tier-override broadcasts.
    pub fn active_devices_all(&self) -> Vec<DeviceProfile> {
        let guard = self.inner.read().expect("store lock poisoned");
        let mut devices: Vec<DeviceProfile> = guard
            .devices
            .values()
            .filter(|d| !d.revoked)
            .cloned()
            .collect();
        devices.sort_by(|a, b| a.device_id.cmp(&b.device_id));
        devices
    }

    /// Returns the recorded [`DecisionOutcome`] for a previously submitted `decision_id`.
    pub fn get_decision(&self, decision_id: &str) -> Option<DecisionOutcome> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.decisions.get(decision_id).map(|d| d.outcome.clone())
    }

    /// Publishes a new `GateEvent` atomically scoped to an explicit `tailnet_identity`
    /// (`#422` per-identity contiguous `seq` isolation).
    pub fn publish_event_atomic_for_identity(
        &self,
        identity: &str,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<PublishedEvent, GateError> {
        let norm = normalize_sync_identity(identity);
        if norm.is_empty() || norm.chars().any(char::is_control) {
            return Err(GateError::invalid_request(
                "publish tailnet_identity must be non-empty and must not contain control characters",
            ));
        }
        self.publish_event_atomic_inner(Some(&norm), input, now)
    }

    /// Publishes a new `GateEvent` atomically and returns per-device APNs suppression flags
    /// computed under the same write lock as the insert.
    pub fn publish_event_atomic(
        &self,
        input: PublishEventInput,
        now: OffsetDateTime,
    ) -> Result<PublishedEvent, GateError> {
        self.publish_event_atomic_inner(None, input, now)
    }

    fn publish_event_atomic_inner(
        &self,
        explicit_identity: Option<&str>,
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

        // Query live Autopilot mode BEFORE taking `self.inner.write()` so we never hold
        // the store write lock across `AutopilotControl::status()`.
        let autopilot_enabled = {
            let ctrl = {
                let guard = self.inner.read().expect("store lock poisoned");
                guard.autopilot_control.clone()
            };
            ctrl.and_then(|c| c.status().ok())
                .is_some_and(|s| s.mode != AutopilotMode::Off)
        };

        let mut guard = self.inner.write().expect("store lock poisoned");
        if guard.event_cursors.contains_key(&input.id) {
            return Err(GateError::invalid_request(format!(
                "event '{}' already exists",
                input.id
            )));
        }

        // Enforce bounded event retention without EVER evicting `Pending` events.
        while guard.events.len() >= MAX_EVENTS {
            let evict_cursor = guard
                .events
                .iter()
                .find(|(_, ev)| ev.status != EventStatus::Pending)
                .map(|(&c, _)| c);
            if let Some(oldest_cursor) = evict_cursor {
                if let Some(evicted) = guard.events.remove(&oldest_cursor) {
                    guard.event_cursors.remove(&evicted.id);
                    guard.event_localized_actions.remove(&evicted.id);
                }
            } else {
                break;
            }
        }

        let action_en = input
            .action_en
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let event = GateEvent {
            id: input.id,
            cursor: 0,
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
            visibility: input.visibility,
            raw_action: input.raw_action,
            github_login: input.github_login,
            payload: input.payload,
            autopilot_deadline_at: input.autopilot_deadline_at,
            tier_source: input.tier_source,
        };

        let owner_identity = Self::resolve_publish_identity(&guard, explicit_identity);
        let envelope = guard
            .sync_log
            .append_with_seq_for_identity(
                &owner_identity,
                &event.id.clone(),
                SyncEventKind::Created,
                "pending",
                false,
                event,
                _now,
                |ev, seq| ev.cursor = seq,
            )
            .map_err(|e| {
                eprintln!("sentinel-gate-core: sync log append failed: {e}");
                GateError::internal_error("failed to persist event to sync log")
            })?;
        let internal_key = guard.next_cursor;
        guard.next_cursor = internal_key.saturating_add(1);
        let event = envelope.payload;
        guard.event_cursors.insert(event.id.clone(), internal_key);
        guard
            .event_identities
            .insert(event.id.clone(), owner_identity.clone());
        if let Some(en) = action_en {
            guard.event_localized_actions.insert(event.id.clone(), en);
        }
        guard.events.insert(internal_key, event.clone());

        // Atomic APNs/FCM push eligibility strictly scoped to active enrolled devices of
        // `owner_identity` (zero cross-tenant wakeup leakage, even if unscoped publish fell back
        // to `DEFAULT_SYNC_IDENTITY` when multiple identities are registered).
        // Silence banner pushes (both APNs and FCM) ONLY when Autopilot is enabled AND the
        // owner enabled `ignore_green_notifications` AND `event.risk == RiskLevel::None` (Green).
        // Orange and Red always push; Green always pushes when Autopilot is off or the option is off.
        let ignore_green = guard
            .identity_preferences
            .get(&owner_identity)
            .is_some_and(|prefs| prefs.ignore_green_notifications);
        let silence_green_push = autopilot_enabled && ignore_green && event.risk == RiskLevel::None;

        let mut should_send_apns = BTreeMap::new();
        let mut should_send_fcm = BTreeMap::new();
        for device in guard.devices.values() {
            if !device.revoked && device.tailnet_identity == owner_identity {
                let send = !silence_green_push;
                should_send_apns.insert(device.device_id.clone(), send);
                should_send_fcm.insert(device.device_id.clone(), send);
            }
        }

        let _ = guard.tx.send(event.clone());
        Ok(PublishedEvent {
            event,
            should_send_apns,
            should_send_fcm,
        })
    }

    /// Transitions a still-pending event to `EventStatus::Approved`, attaching the
    /// autopilot status marker (e.g. `"已由 autopilot 放行"`) while **preserving** the
    /// original title when non-empty, and broadcasts the update so clients leave pending state.
    pub fn resolve_autopilot_event(&self, event_id: &str, status_marker: &str) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return false;
        };
        if !guard.events.contains_key(&cursor) {
            return false;
        }
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, OffsetDateTime::now_utc());
        let Some(event) = guard.events.get(&cursor) else {
            return false;
        };
        if event.status != EventStatus::Pending {
            return false;
        }
        let mut updated = event.clone();
        updated.status = EventStatus::Approved;
        // Hold-only retention (#274): clear decoded payload immediately on autopilot decision.
        updated.payload = None;
        updated.autopilot_deadline_at = None;
        let marker = status_marker.trim();
        if !marker.is_empty() && !updated.title.contains(marker) {
            if updated.title.trim().is_empty() {
                updated.title = marker.to_string();
            } else {
                updated.title = format!("{}（{}）", updated.title, marker);
            }
        }
        let now = OffsetDateTime::now_utc();
        let event_identity = Self::event_identity(&guard, &updated.id);
        if let Err(e) = guard.sync_log.append_for_identity(
            &event_identity,
            &updated.id,
            SyncEventKind::Transition,
            "approved",
            true,
            &updated,
            now,
        ) {
            eprintln!(
                "sentinel-gate-core: failed to commit autopilot approval for '{}' to sync log: {e}",
                updated.id
            );
            return false;
        }
        if let Some(event_mut) = guard.events.get_mut(&cursor) {
            *event_mut = updated.clone();
        }
        let _ = guard.tx.send(updated);
        true
    }

    /// Clears `autopilot_deadline_at` on a still-pending event (e.g. when an Autopilot
    /// pending window is cancelled mid-flight) and broadcasts the update to subscribers.
    /// Returns `true` if a deadline was cleared and broadcast.
    pub fn clear_autopilot_deadline(&self, event_id: &str) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return false;
        };
        let now = OffsetDateTime::now_utc();
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, now);
        let Some(event) = guard.events.get(&cursor) else {
            return false;
        };
        if event.status != EventStatus::Pending || event.autopilot_deadline_at.is_none() {
            return false;
        }
        let mut updated = event.clone();
        updated.autopilot_deadline_at = None;
        let event_identity = Self::event_identity(&guard, &updated.id);
        if let Err(e) = guard.sync_log.append_for_identity(
            &event_identity,
            &updated.id,
            SyncEventKind::Updated,
            "pending",
            false,
            &updated,
            now,
        ) {
            eprintln!(
                "sentinel-gate-core: failed to commit autopilot deadline clear for '{}' to sync log: {e}",
                updated.id
            );
            return false;
        }
        if let Some(event_mut) = guard.events.get_mut(&cursor) {
            *event_mut = updated.clone();
        }
        let _ = guard.tx.send(updated);
        true
    }

    /// Updates display-only metadata (`title`, `visibility`, `github_login`) on a still-pending
    /// event and broadcasts the updated event to subscribers. Never modifies `risk`, `scan`,
    /// `status`, `decision`, `cursor`, `expiry`, or `raw_action`.
    pub fn update_event_display_metadata(
        &self,
        event_id: &str,
        title: Option<String>,
        visibility: Option<String>,
        github_login: Option<String>,
    ) -> bool {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return false;
        };
        if !guard.events.contains_key(&cursor) {
            return false;
        }
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, OffsetDateTime::now_utc());
        let Some(event) = guard.events.get(&cursor) else {
            return false;
        };
        if event.status != EventStatus::Pending {
            return false;
        }
        let mut updated = event.clone();
        let mut changed = false;
        if let Some(t) = title.filter(|s| !s.trim().is_empty()) {
            if updated.title != t {
                updated.title = t;
                changed = true;
            }
        }
        if let Some(v) = visibility.filter(|s| !s.trim().is_empty()) {
            if updated.visibility.as_deref() != Some(v.as_str()) {
                updated.visibility = Some(v);
                changed = true;
            }
        }
        if let Some(login) = github_login.filter(|s| !s.trim().is_empty()) {
            if updated.github_login.as_deref() != Some(login.as_str()) {
                updated.github_login = Some(login);
                changed = true;
            }
        }
        if changed {
            let now = OffsetDateTime::now_utc();
            let event_identity = Self::event_identity(&guard, &updated.id);
            if let Err(e) = guard.sync_log.append_for_identity(
                &event_identity,
                &updated.id,
                SyncEventKind::Updated,
                "pending",
                false,
                &updated,
                now,
            ) {
                eprintln!(
                    "sentinel-gate-core: failed to commit display metadata update for '{}' to sync log: {e}",
                    updated.id
                );
                return false;
            }
            if let Some(event_mut) = guard.events.get_mut(&cursor) {
                *event_mut = updated.clone();
            }
            let _ = guard.tx.send(updated);
        }
        changed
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
        let mut transitioned = Vec::new();
        for event in guard.events.values() {
            let mut candidate = event.clone();
            if Self::refresh_expiry(&mut candidate, now) {
                transitioned.push((event.cursor, candidate));
            }
        }
        Self::commit_expired_transitions(&mut guard, transitioned, now);
        for event in guard.events.values() {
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

    /// Lists events scoped to `identity` with `cursor > since` and optional `status` filter,
    /// returning both the matching events and that identity's SQLite [`SyncStreamMeta`]
    /// (`epoch`, `latest_seq`, `oldest_retained_seq`) captured under the **same write lock**
    /// after committing any newly expired pending events.
    pub fn list_events_with_sync_meta_for_identity(
        &self,
        identity: &str,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> (Vec<GateEvent>, SyncStreamMeta) {
        let norm_id = normalize_sync_identity(identity);
        let mut guard = self.inner.write().expect("store lock poisoned");
        let after = since.unwrap_or(0);
        let mut transitioned = Vec::new();
        for (&internal_key, event) in guard.events.iter() {
            if Self::event_identity(&guard, &event.id) != norm_id {
                continue;
            }
            let mut candidate = event.clone();
            if Self::refresh_expiry(&mut candidate, now) {
                transitioned.push((internal_key, candidate));
            }
        }
        Self::commit_expired_transitions(&mut guard, transitioned, now);
        let sync_meta = guard
            .sync_log
            .meta_for_identity(&norm_id)
            .expect("sync log meta read failed");
        let mut out = Vec::new();
        for event in guard.events.values() {
            if Self::event_identity(&guard, &event.id) != norm_id {
                continue;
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
        (out, sync_meta)
    }

    /// Lists events with `cursor > since` (if provided) and optional `status` filter,
    /// returning both the matching events and the SQLite [`SyncStreamMeta`] (`epoch`,
    /// `latest_seq`, `oldest_retained_seq`) captured under the **same write lock** after
    /// committing any newly expired pending events.
    pub fn list_events_with_sync_meta(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> (Vec<GateEvent>, SyncStreamMeta) {
        let id = {
            let guard = self.inner.read().expect("store lock poisoned");
            Self::resolve_publish_identity(&guard, None)
        };
        self.list_events_with_sync_meta_for_identity(&id, since, status, now)
    }

    /// Lists events with `cursor > since` (if provided) and optional `status` filter,
    /// returning both the matching events and the store's monotonic `latest_cursor`
    /// captured under the same lock.
    pub fn list_events_with_latest_cursor(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> (Vec<GateEvent>, u64) {
        let (events, meta) = self.list_events_with_sync_meta(since, status, now);
        (events, meta.latest_seq)
    }

    /// Lists events with `cursor > since` (if provided) and optional `status` filter.
    pub fn list_events(
        &self,
        since: Option<u64>,
        status: Option<EventStatus>,
        now: OffsetDateTime,
    ) -> Vec<GateEvent> {
        self.list_events_with_latest_cursor(since, status, now).0
    }

    /// Returns an event scoped to `identity`, failing with `event_not_found` on cross-tenant lookup.
    pub fn get_event_for_identity(
        &self,
        identity: &str,
        event_id: &str,
        now: OffsetDateTime,
    ) -> Result<GateEvent, GateError> {
        let norm_id = normalize_sync_identity(identity);
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        };
        if Self::event_identity(&guard, event_id) != norm_id {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        }
        if !guard.events.contains_key(&cursor) {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        }
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, now);
        guard
            .events
            .get(&cursor)
            .cloned()
            .ok_or_else(|| GateError::event_not_found(format!("event '{event_id}' not found")))
    }

    pub fn get_event(&self, event_id: &str, now: OffsetDateTime) -> Result<GateEvent, GateError> {
        let mut guard = self.inner.write().expect("store lock poisoned");
        let Some(&cursor) = guard.event_cursors.get(event_id) else {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        };
        if !guard.events.contains_key(&cursor) {
            return Err(GateError::event_not_found(format!(
                "event '{event_id}' not found"
            )));
        }
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, now);
        guard
            .events
            .get(&cursor)
            .cloned()
            .ok_or_else(|| GateError::event_not_found(format!("event '{event_id}' not found")))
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
        let norm_id = normalize_sync_identity(tailnet_identity);
        let guard = self.inner.read().expect("store lock poisoned");
        guard.devices.values().any(|d| {
            !d.revoked
                && d.tailnet_identity == norm_id
                && guard.active_ws.get(&d.device_id).copied().unwrap_or(0) > 0
        })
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
        let norm_id = normalize_sync_identity(tailnet_identity);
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
        if Self::event_identity(&guard, &req.event_id) != norm_id {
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
        }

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

        if !guard.events.contains_key(&cursor) {
            return Err(GateError::event_not_found(format!(
                "event '{}' not found",
                req.event_id
            )));
        }
        Self::refresh_expiry_and_broadcast(&mut guard, cursor, now);
        let Some(event) = guard.events.get_mut(&cursor) else {
            return Err(GateError::event_not_found(format!(
                "event '{}' not found",
                req.event_id
            )));
        };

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
        let mut updated_event = event.clone();
        updated_event.status = new_status;
        updated_event.resolved_decision = Some(req.decision);
        updated_event.resolved_decision_id = Some(req.decision_id.clone());
        updated_event.resolved_at = Some(resolved_at.clone());
        // Hold-only retention (#274): clear decoded payload immediately once decided.
        updated_event.payload = None;
        updated_event.autopilot_deadline_at = None;

        let status_str = match new_status {
            EventStatus::Approved => "approved",
            EventStatus::Denied => "denied",
            EventStatus::Expired => "expired",
            EventStatus::Pending => "pending",
        };
        // Commit SQLite sync log BEFORE mutating in-memory state or recording decision replay.
        guard
            .sync_log
            .append_for_identity(
                &norm_id,
                &updated_event.id,
                SyncEventKind::Transition,
                status_str,
                true,
                &updated_event,
                now,
            )
            .map_err(|e| {
                eprintln!(
                    "sentinel-gate-core: failed to commit decision '{}' for '{}' to sync log: {e}",
                    req.decision_id, req.event_id
                );
                GateError::internal_error("failed to persist decision to sync log")
            })?;

        if let Some(event_mut) = guard.events.get_mut(&cursor) {
            *event_mut = updated_event.clone();
        }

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

    /// Attaches the live Autopilot policy controller (called by `ap-proxy` during startup wiring).
    pub fn set_autopilot_control(&self, control: Arc<dyn AutopilotControl>) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.autopilot_control = Some(control);
    }

    /// Attaches the live Tier Override policy controller (`#460`).
    pub fn set_tier_override_control(&self, control: Arc<dyn TierOverrideControl>) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.tier_override_control = Some(control);
    }

    /// Returns the attached Tier Override policy controller, if configured.
    pub fn tier_override_control(&self) -> Option<Arc<dyn TierOverrideControl>> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.tier_override_control.clone()
    }

    /// Sets the explicit owner tailnet identity allowlist (`#460` AC4).
    /// Any `tag:*` identity is stripped so tagged agent callers can never become owners.
    pub fn set_owner_identities(&self, owners: Vec<String>) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.owner_identities = owners
            .into_iter()
            .map(|o| normalize_sync_identity(&o))
            .filter(|o| !o.is_empty() && !o.starts_with("tag:"))
            .collect();
    }

    fn require_owner_for_enrollment(guard: &StoreInner, norm_id: &str) -> Result<(), GateError> {
        if norm_id.starts_with("tag:") {
            return Err(GateError::owner_authorization_required(
                "tagged caller nodes are not authorized on the owner enrollment plane",
            ));
        }
        if guard.owner_identities.is_empty() || !guard.owner_identities.iter().any(|o| o == norm_id)
        {
            return Err(GateError::owner_authorization_required(
                "explicit owner authorization is required on the owner enrollment plane",
            ));
        }
        Ok(())
    }

    fn require_strict_owner(guard: &StoreInner, norm_id: &str) -> Result<(), GateError> {
        if norm_id.starts_with("tag:") {
            return Err(GateError::owner_authorization_required(
                "tagged caller nodes are not authorized to mutate tier overrides",
            ));
        }
        if guard.owner_identities.is_empty() || !guard.owner_identities.iter().any(|o| o == norm_id)
        {
            return Err(GateError::owner_authorization_required(
                "explicit owner authorization is required to mutate tier overrides",
            ));
        }
        Ok(())
    }

    /// Attaches the async APNs + FCM broadcaster invoked on EVERY applied tier-override change (`#460` AC2).
    pub fn set_tier_override_broadcaster(&self, broadcaster: Arc<dyn TierOverrideBroadcaster>) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        guard.tier_override_broadcaster = Some(broadcaster);
    }

    /// Returns the attached tier-override broadcaster, if configured.
    pub fn tier_override_broadcaster(&self) -> Option<Arc<dyn TierOverrideBroadcaster>> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.tier_override_broadcaster.clone()
    }

    /// Updates the cached `BroadcastResult` and optional pending broadcast-audit receipt for an
    /// already-applied `change_id` (`#460` AC2).
    pub fn record_tier_override_broadcast_outcome(
        &self,
        change_id: &str,
        broadcast: BroadcastResult,
        pending_audit: Option<TierOverrideAuditInput>,
    ) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Some(entry) = guard.tier_override_changes.get_mut(change_id) {
            entry.response.broadcast = broadcast;
            entry.pending_broadcast_audit = pending_audit;
        }
    }

    /// Issues a single-use, short-TTL challenge for registering or rotating a dedicated
    /// biometric-bound step-up key (`POST /api/v1/tier-overrides/step-up/key/challenge`, `#547`).
    pub fn issue_step_up_key_challenge(
        &self,
        req: &StepUpKeyChallengeRequest,
        peer: &crate::auth::PeerIdentity,
        now: OffsetDateTime,
    ) -> Result<StepUpKeyChallengeResponse, GateError> {
        let norm_id = normalize_sync_identity(&peer.tailnet_identity);
        if !peer.is_verified_user() {
            self.record_audit(
                now,
                "tier_override_step_up_key_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("owner_authorization_required"),
            );
            return Err(GateError::owner_authorization_required(
                "verified tailnet user principal is required to request step-up key registration challenge",
            ));
        }

        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Err(err) = Self::require_strict_owner(&guard, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        if let Err(err) = Self::require_owned_active_device(&guard, &req.device_id, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        if let Err(err) = Self::check_and_record_challenge_rate(&mut guard, &req.device_id, now) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        let mut buf = [0u8; 32];
        guard.rng.fill(&mut buf).map_err(|_| {
            GateError::internal_error("CSPRNG failure issuing step-up key challenge")
        })?;
        let challenge = URL_SAFE_NO_PAD.encode(buf);
        let expires_at = now + Duration::seconds(TIER_OVERRIDE_STEP_UP_TTL_SECS);

        Self::insert_passkey_challenge(
            &mut guard,
            challenge.clone(),
            PendingPasskeyChallenge {
                purpose: PasskeyChallengePurpose::StepUpKeyRegister,
                device_id: req.device_id.clone(),
                tailnet_identity: norm_id.clone(),
                action_binding: None,
                step_up_key_id: None,
                expires_at,
            },
            now,
        );
        Self::push_audit(
            &mut guard,
            now,
            "tier_override_step_up_key_challenge",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            None,
            "issued",
            None,
        );

        Ok(StepUpKeyChallengeResponse {
            rp_id: self.config.rp_id.clone(),
            device_id: req.device_id.clone(),
            challenge,
            expires_at: format_rfc3339(expires_at),
        })
    }

    /// Registers or rotates a dedicated biometric-bound step-up P-256 key for an enrolled device
    /// (`POST /api/v1/tier-overrides/step-up/key`, `#547`).
    ///
    /// Requires a single-use server-issued challenge from `/step-up/key/challenge` (prevents
    /// rollback replay), authorization signature from the existing enrolled device key, and
    /// proof-of-possession signature from the new step-up key. Voluntary rotation additionally
    /// requires co-signature from the previous active step-up key. Rejects reusing the exact
    /// same public key as the legacy non-biometric device key.
    pub fn register_step_up_key(
        &self,
        req: &RegisterStepUpKeyRequest,
        peer: &crate::auth::PeerIdentity,
        now: OffsetDateTime,
    ) -> Result<RegisterStepUpKeyResponse, GateError> {
        let norm_id = normalize_sync_identity(&peer.tailnet_identity);
        if !peer.is_verified_user() {
            self.record_audit(
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("owner_authorization_required"),
            );
            return Err(GateError::owner_authorization_required(
                "verified tailnet user principal is required to register step-up key",
            ));
        }

        if req.rp_id != self.config.rp_id {
            self.record_audit(
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("rp_id_mismatch"),
            );
            return Err(GateError::rp_id_mismatch(format!(
                "expected rp_id '{}', got '{}'",
                self.config.rp_id, req.rp_id
            )));
        }

        validate_signed_at(&req.signed_at, now)?;

        let new_pub_bytes = decode_x963_p256_public_key(&req.step_up_public_key_x963_b64)?;

        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Err(err) = Self::require_strict_owner(&guard, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        let Some(existing_device) = guard.devices.get(&req.device_id).cloned() else {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("unenrolled_device"),
            );
            return Err(GateError::unenrolled_device(format!(
                "device '{}' is not enrolled",
                req.device_id
            )));
        };
        if existing_device.tailnet_identity != norm_id {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("device_identity_mismatch"),
            );
            return Err(GateError::device_identity_mismatch(
                "authenticated peer does not own the signing device",
            ));
        }
        if existing_device.revoked {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("device_revoked"),
            );
            return Err(GateError::device_revoked("signing device has been revoked"));
        }
        if existing_device.key_id != req.key_id {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("key_id_mismatch"),
            );
            return Err(GateError::key_id_mismatch(
                "key_id does not match enrolled device key",
            ));
        }

        // Consume single-use registration challenge atomically (even if later checks fail)
        // so replaying an old registration request can never roll back the step-up key.
        let Some(pending) = guard.passkey_challenges.remove(&req.challenge) else {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("challenge_invalid"),
            );
            return Err(GateError::invalid_request(
                "step-up key registration challenge missing or already used",
            ));
        };
        guard
            .passkey_challenge_order
            .retain(|k| k != &req.challenge);
        if pending.purpose != PasskeyChallengePurpose::StepUpKeyRegister
            || pending.device_id != req.device_id
            || pending.tailnet_identity != norm_id
            || now > pending.expires_at
        {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("challenge_expired_or_mismatched"),
            );
            return Err(GateError::invalid_request(
                "step-up key registration challenge expired or mismatched",
            ));
        }

        // Resolve & validate rotation_reason explicitly against current key state.
        let rotation_reason = match (&existing_device.step_up_key, req.rotation_reason) {
            (None, None) | (None, Some(StepUpKeyRotationReason::Initial)) => {
                if req.previous_step_up_signature_der_b64.is_some() {
                    Self::push_audit(
                        &mut guard,
                        now,
                        "tier_override_step_up_key_register",
                        Some(&norm_id),
                        Some(&req.device_id),
                        None,
                        None,
                        "rejected",
                        Some("previous_step_up_signature_unexpected"),
                    );
                    return Err(GateError::invalid_request(
                        "previous_step_up_signature_der_b64 must be omitted on initial registration",
                    ));
                }
                StepUpKeyRotationReason::Initial
            }
            (None, Some(_)) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_step_up_key_register",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some("invalid_rotation_reason"),
                );
                return Err(GateError::invalid_request(
                    "rotation_reason must be 'initial' (or omitted) when no step-up key is registered",
                ));
            }
            (Some(_), Some(StepUpKeyRotationReason::Voluntary)) => {
                StepUpKeyRotationReason::Voluntary
            }
            (Some(_), Some(StepUpKeyRotationReason::InvalidationRecovery)) => {
                StepUpKeyRotationReason::InvalidationRecovery
            }
            (Some(_), None) | (Some(_), Some(StepUpKeyRotationReason::Initial)) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_step_up_key_register",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some("rotation_reason_required"),
                );
                return Err(GateError::invalid_request(
                    "rotation_reason ('voluntary' or 'invalidation_recovery') is required when rotating an existing step-up key",
                ));
            }
        };

        // Prevent accidentally reusing the legacy non-biometric device key as the step-up key.
        let device_pub_bytes = decode_x963_p256_public_key(&existing_device.public_key_x963_b64)?;
        if new_pub_bytes == device_pub_bytes {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("step_up_key_reuses_device_key"),
            );
            return Err(GateError::invalid_request(
                "step-up key must be distinct from the enrolled device key",
            ));
        }

        let device_preimage = canonical_step_up_key_register_device_preimage(
            &req.rp_id,
            &req.device_id,
            &req.key_id,
            &req.step_up_key_id,
            &req.step_up_public_key_x963_b64,
            &req.challenge,
            rotation_reason.as_str(),
            &req.signed_at,
        )?;
        let pop_preimage = canonical_step_up_key_pop_preimage(
            &req.rp_id,
            &req.device_id,
            &req.step_up_key_id,
            &req.step_up_public_key_x963_b64,
            &req.challenge,
            &req.signed_at,
        )?;

        // Verify authorization signature from the existing enrolled device key.
        if let Err(err) = verify_decision_signature(
            &existing_device.public_key_x963_b64,
            device_preimage.as_bytes(),
            &req.device_signature_der_b64,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Verify proof-of-possession signature from the NEW dedicated step-up key.
        if verify_decision_signature(
            &req.step_up_public_key_x963_b64,
            pop_preimage.as_bytes(),
            &req.step_up_pop_signature_der_b64,
        )
        .is_err()
        {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_key_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_step_up_pop"),
            );
            return Err(GateError::invalid_signature(
                "step-up key proof-of-possession signature verification failed",
            ));
        }

        // On voluntary rotation, require co-signature from the PREVIOUS active step-up key.
        if rotation_reason == StepUpKeyRotationReason::Voluntary {
            let prev_key = existing_device
                .step_up_key
                .as_ref()
                .expect("checked Some above");
            let Some(ref prev_sig) = req.previous_step_up_signature_der_b64 else {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_step_up_key_register",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some("previous_step_up_signature_required"),
                );
                return Err(GateError::invalid_signature(
                    "voluntary step-up key rotation requires previous_step_up_signature_der_b64 from the current step-up key",
                ));
            };
            let prev_preimage = canonical_step_up_key_rotate_prev_preimage(
                &req.rp_id,
                &req.device_id,
                &prev_key.key_id,
                &req.step_up_key_id,
                &req.step_up_public_key_x963_b64,
                &req.challenge,
                &req.signed_at,
            )?;
            if verify_decision_signature(
                &prev_key.public_key_x963_b64,
                prev_preimage.as_bytes(),
                prev_sig,
            )
            .is_err()
            {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_step_up_key_register",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some("invalid_previous_step_up_signature"),
                );
                return Err(GateError::invalid_signature(
                    "previous step-up key co-signature verification failed",
                ));
            }
        }

        let rotated = existing_device.step_up_key.is_some();
        let registered_at = format_rfc3339(now);
        let mut updated = existing_device;
        updated.step_up_key = Some(DeviceStepUpKey {
            key_id: req.step_up_key_id.clone(),
            public_key_x963_b64: req.step_up_public_key_x963_b64.clone(),
            registered_at: registered_at.clone(),
        });

        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.devices.insert(
                updated.device_id.clone(),
                PersistedDeviceRecord::from(&updated),
            );
            self.persist_snapshot(&snapshot)?;
        }

        guard.devices.insert(updated.device_id.clone(), updated);
        Self::push_audit(
            &mut guard,
            now,
            "tier_override_step_up_key_register",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            Some(&req.step_up_key_id),
            if rotated { "rotated" } else { "applied" },
            Some(rotation_reason.as_str()),
        );

        Ok(RegisterStepUpKeyResponse {
            rp_id: self.config.rp_id.clone(),
            device_id: req.device_id.clone(),
            step_up_key_id: req.step_up_key_id.clone(),
            registered_at,
            rotated,
            rotation_reason,
            broadcast: BroadcastResult::default(),
        })
    }

    /// Issues a single-use, short-TTL challenge bound to a specific tier-override action for
    /// enrolled device-key signature step-up (`POST /api/v1/tier-overrides/step-up/challenge`, `#547`).
    pub fn issue_tier_override_step_up_challenge(
        &self,
        req: &TierOverrideStepUpChallengeRequest,
        peer: &crate::auth::PeerIdentity,
        now: OffsetDateTime,
    ) -> Result<TierOverrideStepUpChallengeResponse, GateError> {
        let norm_id = normalize_sync_identity(&peer.tailnet_identity);
        if !peer.is_verified_user() {
            self.record_audit(
                now,
                "tier_override_step_up_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.action_binding.change_id),
                "rejected",
                Some("owner_authorization_required"),
            );
            return Err(GateError::owner_authorization_required(
                "verified tailnet user principal is required to request tier-override step-up challenge",
            ));
        }

        if !CANONICAL_TIER_CATEGORIES.contains(&req.action_binding.category.as_str()) {
            return Err(GateError::invalid_request(format!(
                "unknown tier override category '{}'",
                req.action_binding.category
            )));
        }
        if req.action_binding.change_id.trim().is_empty()
            || req.action_binding.change_id.contains('\n')
            || req.action_binding.change_id.contains('\r')
        {
            return Err(GateError::invalid_request(
                "action_binding.change_id must be non-empty and single-line",
            ));
        }
        if !matches!(
            req.action_binding.target.as_str(),
            "green" | "orange" | "red" | "default"
        ) {
            return Err(GateError::invalid_request(format!(
                "invalid tier override target '{}'",
                req.action_binding.target
            )));
        }

        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Err(err) = Self::require_strict_owner(&guard, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.action_binding.change_id),
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        if let Err(err) = Self::require_owned_active_device(&guard, &req.device_id, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.action_binding.change_id),
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        let step_up_key_id = {
            let Some(dev) = guard.devices.get(&req.device_id) else {
                return Err(GateError::unenrolled_device(format!(
                    "device '{}' is not enrolled",
                    req.device_id
                )));
            };
            let Some(ref su_key) = dev.step_up_key else {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_step_up_challenge",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.action_binding.change_id),
                    "rejected",
                    Some("step_up_key_not_registered"),
                );
                return Err(GateError::step_up_key_not_registered(
                    "no dedicated biometric step-up key registered for this device",
                ));
            };
            su_key.key_id.clone()
        };

        if let Err(err) = Self::check_and_record_challenge_rate(&mut guard, &req.device_id, now) {
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_step_up_challenge",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.action_binding.change_id),
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        let mut buf = [0u8; 32];
        guard
            .rng
            .fill(&mut buf)
            .map_err(|_| GateError::internal_error("CSPRNG failure issuing step-up challenge"))?;
        let challenge = URL_SAFE_NO_PAD.encode(buf);
        let expires_at = now + Duration::seconds(TIER_OVERRIDE_STEP_UP_TTL_SECS);

        Self::insert_passkey_challenge(
            &mut guard,
            challenge.clone(),
            PendingPasskeyChallenge {
                purpose: PasskeyChallengePurpose::TierOverrideStepUp,
                device_id: req.device_id.clone(),
                tailnet_identity: norm_id.clone(),
                action_binding: Some(req.action_binding.clone()),
                step_up_key_id: Some(step_up_key_id.clone()),
                expires_at,
            },
            now,
        );
        Self::push_audit(
            &mut guard,
            now,
            "tier_override_step_up_challenge",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            Some(&req.action_binding.change_id),
            "issued",
            None,
        );

        Ok(TierOverrideStepUpChallengeResponse {
            rp_id: self.config.rp_id.clone(),
            device_id: req.device_id.clone(),
            step_up_key_id,
            challenge,
            action_binding: req.action_binding.clone(),
            expires_at: format_rfc3339(expires_at),
        })
    }

    /// Returns current effective overrides, seeded defaults, and canonical categories (`GET /api/v1/tier-overrides`).
    pub fn get_tier_overrides(&self) -> Result<TierOverridesResponse, GateError> {
        let ctrl = {
            let guard = self.inner.read().expect("store lock poisoned");
            guard.tier_override_control.clone()
        };
        let Some(ctrl) = ctrl else {
            return Err(GateError::service_unavailable(
                "tier override control is not configured on this server",
            ));
        };
        ctrl.status()
    }

    /// Verifies and applies a signed tier-override update (`PUT /api/v1/tier-overrides`, `#460`).
    pub fn update_tier_override(
        &self,
        req: &UpdateTierOverrideRequest,
        peer: &crate::auth::PeerIdentity,
        now: OffsetDateTime,
    ) -> Result<TierOverrideUpdateResult, GateError> {
        let norm_id = normalize_sync_identity(&peer.tailnet_identity);
        if !peer.is_verified_user() {
            self.record_audit(
                now,
                "tier_override_update",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("owner_authorization_required"),
            );
            return Err(GateError::owner_authorization_required(
                "verified tailnet user principal is required to mutate tier overrides",
            ));
        }

        if !CANONICAL_TIER_CATEGORIES.contains(&req.category.as_str()) {
            self.record_audit(
                now,
                "tier_override_update",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("unknown_category"),
            );
            return Err(GateError::invalid_request(format!(
                "unknown tier override category '{}'",
                req.category
            )));
        }

        let (target_str, target_tier) = match (req.reset_to_default, req.tier) {
            (true, None) => {
                let seeded = TierOverrideLevel::seeded_default_for(&req.category)
                    .ok_or_else(|| GateError::invalid_request("unknown category"))?;
                ("default", seeded)
            }
            (false, Some(t)) => (t.as_str(), t),
            (true, Some(_)) => {
                return Err(GateError::invalid_request(
                    "tier must be omitted when reset_to_default is true",
                ));
            }
            (false, None) => {
                return Err(GateError::invalid_request(
                    "tier is required when reset_to_default is false",
                ));
            }
        };

        if req.rp_id != self.config.rp_id {
            self.record_audit(
                now,
                "tier_override_update",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("rp_id_mismatch"),
            );
            return Err(GateError::rp_id_mismatch(format!(
                "expected rp_id '{}', got '{}'",
                self.config.rp_id, req.rp_id
            )));
        }

        let preimage = canonical_tier_override_preimage(
            &req.rp_id,
            &req.device_id,
            &req.key_id,
            &req.change_id,
            &req.category,
            target_str,
            &req.signed_at,
        )?;

        let _mutation_guard = self
            .tier_override_mutation_lock
            .lock()
            .expect("tier override mutation lock poisoned");

        let (ctrl, device) = {
            let mut guard = self.inner.write().expect("store lock poisoned");

            // AC4: Owner-plane authorization MUST pass before device lookup/mutation.
            if let Err(err) = Self::require_strict_owner(&guard, &norm_id) {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }

            let Some(device) = guard.devices.get(&req.device_id).cloned() else {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some("device_revoked"),
                );
                return Err(GateError::device_revoked("signing device has been revoked"));
            }

            if device.key_id != req.key_id {
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }

            let Some(ctrl) = guard.tier_override_control.clone() else {
                return Err(GateError::service_unavailable(
                    "tier override control is not configured on this server",
                ));
            };

            // B2-F4: Check idempotent replay cache BEFORE signed_at freshness check so a delayed
            // network retry of an already-applied change_id returns the idempotent result and
            // emits a replay audit record (AC3).
            if let Some(existing) = guard.tier_override_changes.get(&req.change_id) {
                if existing.request == *req {
                    let mut resp = existing.response.clone();
                    let pending_broadcast = existing.pending_broadcast_audit.clone();
                    let cur_tier = resp
                        .effective
                        .get(&req.category)
                        .copied()
                        .unwrap_or(target_tier);
                    drop(guard);

                    // AC2: If the initial broadcast audit receipt failed to persist, retry it on
                    // replay so the receipt is never silently lost.
                    if let Some(pending) = pending_broadcast {
                        if ctrl.record_override_audit(&pending).is_ok() {
                            resp.broadcast.audit_failed = false;
                            let mut w = self.inner.write().expect("store lock poisoned");
                            if let Some(entry) = w.tier_override_changes.get_mut(&req.change_id) {
                                entry.pending_broadcast_audit = None;
                                entry.response.broadcast.audit_failed = false;
                            }
                        }
                    }

                    let replay_audit = TierOverrideAuditInput {
                        event: "tier_override_replayed".to_string(),
                        tailnet_identity: norm_id,
                        device_id: req.device_id.clone(),
                        change_id: req.change_id.clone(),
                        category: req.category.clone(),
                        old_tier: cur_tier,
                        new_tier: cur_tier,
                        direction: TierOverrideDirection::Noop,
                        biometric_verified: false,
                        step_up_method: None,
                        step_up_key_id: None,
                        broadcast: resp.broadcast.clone(),
                        policy_generation: resp.policy_generation,
                        outcome: "replayed".to_string(),
                        reason: None,
                        timestamp: format_rfc3339(now),
                    };
                    ctrl.record_override_audit(&replay_audit)?;
                    return Ok(TierOverrideUpdateResult {
                        response: resp,
                        audit: replay_audit,
                        push_notification: None,
                        replayed: true,
                    });
                }
                Self::push_audit(
                    &mut guard,
                    now,
                    "tier_override_update",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some("replay_conflict"),
                );
                return Err(GateError::replay_conflict(
                    "change_id already used with different tier override payload",
                ));
            }

            (ctrl, device)
        };

        validate_signed_at(&req.signed_at, now)?;

        let expected_binding = TierOverrideActionBinding {
            change_id: req.change_id.clone(),
            category: req.category.clone(),
            target: target_str.to_string(),
        };
        let ts = format_rfc3339(now);
        let step_up_method_cell: std::cell::Cell<Option<&'static str>> = std::cell::Cell::new(None);
        let step_up_key_id_cell: std::cell::RefCell<Option<String>> = std::cell::RefCell::new(None);

        let mut authorize_downgrade = |old_tier: TierOverrideLevel, new_tier: TierOverrideLevel| {
            let verify_res: Result<(&'static str, bool, Option<String>), GateError> = match (
                req.passkey_assertion.as_ref(),
                req.device_key_step_up.as_ref(),
            ) {
                (Some(_), Some(_)) => Err(GateError::invalid_request(
                    "provide either passkey_assertion or device_key_step_up, not both",
                )),
                (Some(assertion), None) => self
                    .verify_inline_passkey_assertion(
                        assertion,
                        &req.device_id,
                        &norm_id,
                        &expected_binding,
                        now,
                    )
                    .map(|()| ("passkey", true, None)),
                (None, Some(step_up)) => self
                    .verify_inline_device_key_step_up(
                        step_up,
                        &req.device_id,
                        &norm_id,
                        &expected_binding,
                        now,
                    )
                    .map(|kid| ("device_key_step_up", false, Some(kid))),
                (None, None) => Err(GateError::biometric_step_up_required(
                    "tier downgrade requires a single-use, action-bound step-up proof (device_key_step_up or passkey_assertion)",
                )),
            };
            match verify_res {
                Ok((method, bio_verified, kid)) => {
                    step_up_method_cell.set(Some(method));
                    *step_up_key_id_cell.borrow_mut() = kid;
                    Ok(bio_verified)
                }
                Err(err) => {
                    self.record_audit(
                        now,
                        "tier_override_update",
                        Some(&norm_id),
                        Some(&req.device_id),
                        None,
                        Some(&req.change_id),
                        "rejected",
                        Some(err.code),
                    );
                    let rejected_audit = TierOverrideAuditInput {
                        event: "tier_override_rejected".to_string(),
                        tailnet_identity: norm_id.clone(),
                        device_id: req.device_id.clone(),
                        change_id: req.change_id.clone(),
                        category: req.category.clone(),
                        old_tier,
                        new_tier,
                        direction: TierOverrideDirection::Downgrade,
                        biometric_verified: false,
                        step_up_method: None,
                        step_up_key_id: None,
                        broadcast: BroadcastResult::default(),
                        policy_generation: 0,
                        outcome: "rejected".to_string(),
                        reason: Some(err.code.to_string()),
                        timestamp: ts.clone(),
                    };
                    // AC3: Never silently swallow rejection audit failures — fail closed!
                    ctrl.record_override_audit(&rejected_audit)?;
                    Err(err)
                }
            }
        };

        let build_audit =
            |old_tier: TierOverrideLevel,
             new_tier: TierOverrideLevel,
             direction: TierOverrideDirection,
             biometric_verified: bool,
             policy_generation: u64| TierOverrideAuditInput {
                event: "tier_override_changed".to_string(),
                tailnet_identity: norm_id.clone(),
                device_id: req.device_id.clone(),
                change_id: req.change_id.clone(),
                category: req.category.clone(),
                old_tier,
                new_tier,
                direction,
                biometric_verified,
                step_up_method: step_up_method_cell.get().map(str::to_string),
                step_up_key_id: step_up_key_id_cell.borrow().clone(),
                broadcast: BroadcastResult::default(),
                policy_generation,
                outcome: "applied".to_string(),
                reason: None,
                timestamp: ts.clone(),
            };

        let applied = ctrl.apply_override_atomic(
            &req.category,
            target_tier,
            req.reset_to_default,
            &mut authorize_downgrade,
            &build_audit,
        )?;

        {
            let mut guard = self.inner.write().expect("store lock poisoned");
            while guard.tier_override_changes.len() >= MAX_TIER_OVERRIDE_CHANGES {
                if let Some(oldest) = guard.tier_override_change_order.pop_front() {
                    guard.tier_override_changes.remove(&oldest);
                } else {
                    break;
                }
            }
            guard
                .tier_override_change_order
                .push_back(req.change_id.clone());
            guard.tier_override_changes.insert(
                req.change_id.clone(),
                RecordedTierOverrideChange {
                    request: req.clone(),
                    response: applied.response.clone(),
                    pending_broadcast_audit: None,
                },
            );
            Self::push_audit(
                &mut guard,
                now,
                "tier_override_update",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "applied",
                Some(applied.direction.as_str()),
            );
        }

        // AC2: Broadcast push notification on EVERY applied override change (upgrades AND downgrades).
        let push_notification = if applied.direction != TierOverrideDirection::Noop {
            Some(TierOverridePushNotification {
                change_id: req.change_id.clone(),
                category: req.category.clone(),
                old_tier: applied.old_tier,
                new_tier: target_tier,
                direction: applied.direction,
                acting_device_id: device.device_id.clone(),
                acting_device_label: device.device_id.clone(),
            })
        } else {
            None
        };

        Ok(TierOverrideUpdateResult {
            response: applied.response,
            audit: applied.audit,
            push_notification,
            replayed: false,
        })
    }

    fn verify_inline_device_key_step_up(
        &self,
        step_up: &TierOverrideDeviceKeyStepUp,
        device_id: &str,
        norm_id: &str,
        expected_binding: &TierOverrideActionBinding,
        now: OffsetDateTime,
    ) -> Result<String, GateError> {
        // Look up first so wrong-device / wrong-purpose callers cannot burn another device's or
        // another purpose's challenge; then IMMEDIATELY consume the challenge BEFORE checking
        // current-device state (missing/revoked/identity-mismatch/missing step_up_key) so a
        // matching-device failure always guarantees strict single-use consumption.
        let (pending, current_step_up_key) = {
            let mut guard = self.inner.write().expect("store lock poisoned");
            let Some(pending_ref) = guard.passkey_challenges.get(&step_up.challenge) else {
                return Err(GateError::biometric_step_up_required(
                    "tier-override step-up challenge missing or already used",
                ));
            };
            if pending_ref.purpose != PasskeyChallengePurpose::TierOverrideStepUp
                || pending_ref.device_id != device_id
            {
                return Err(GateError::biometric_step_up_required(
                    "tier-override step-up challenge expired or mismatched",
                ));
            }
            let pending = guard
                .passkey_challenges
                .remove(&step_up.challenge)
                .expect("checked present above");
            guard
                .passkey_challenge_order
                .retain(|k| k != &step_up.challenge);

            let Some(current_device) = guard.devices.get(device_id) else {
                return Err(GateError::unenrolled_device(format!(
                    "device '{device_id}' is not enrolled"
                )));
            };
            if current_device.tailnet_identity != norm_id {
                return Err(GateError::device_identity_mismatch(
                    "authenticated peer does not own the signing device",
                ));
            }
            if current_device.revoked {
                return Err(GateError::device_revoked("signing device has been revoked"));
            }
            let Some(current_step_up_key) = current_device.step_up_key.clone() else {
                return Err(GateError::step_up_key_not_registered(
                    "no dedicated biometric step-up key registered for this device",
                ));
            };
            (pending, current_step_up_key)
        };

        if pending.tailnet_identity != norm_id || now > pending.expires_at {
            return Err(GateError::biometric_step_up_required(
                "tier-override step-up challenge expired or mismatched",
            ));
        }

        if pending.action_binding.as_ref() != Some(expected_binding) {
            return Err(GateError::biometric_step_up_required(
                "tier-override step-up challenge is not bound to this action",
            ));
        }

        if pending.step_up_key_id.as_deref() != Some(current_step_up_key.key_id.as_str()) {
            return Err(GateError::biometric_step_up_required(
                "tier-override step-up challenge is not bound to the current step-up key",
            ));
        }

        let preimage = canonical_tier_override_step_up_preimage(
            &self.config.rp_id,
            device_id,
            &current_step_up_key.key_id,
            &expected_binding.change_id,
            &expected_binding.category,
            &expected_binding.target,
            &step_up.challenge,
        )?;
        // Strictly verify against the current registered dedicated step-up key (never the legacy device key).
        verify_decision_signature(
            &current_step_up_key.public_key_x963_b64,
            preimage.as_bytes(),
            &step_up.signature_der_b64,
        )
        .map_err(|_| {
            GateError::biometric_step_up_required(
                "tier-override step-up signature verification failed",
            )
        })?;
        Ok(current_step_up_key.key_id)
    }

    fn verify_inline_passkey_assertion(
        &self,
        assertion: &TierOverridePasskeyAssertion,
        device_id: &str,
        norm_id: &str,
        expected_binding: &TierOverrideActionBinding,
        now: OffsetDateTime,
    ) -> Result<(), GateError> {
        let mut guard = self.inner.write().expect("store lock poisoned");

        let Some(pending) = guard.passkey_challenges.remove(&assertion.challenge) else {
            return Err(GateError::biometric_step_up_required(
                "passkey step-up challenge missing or already used",
            ));
        };
        guard
            .passkey_challenge_order
            .retain(|k| k != &assertion.challenge);
        if pending.purpose != PasskeyChallengePurpose::Auth
            || pending.device_id != device_id
            || pending.tailnet_identity != norm_id
            || now > pending.expires_at
        {
            return Err(GateError::biometric_step_up_required(
                "passkey step-up challenge expired or mismatched",
            ));
        }

        if pending.action_binding.as_ref() != Some(expected_binding) {
            return Err(GateError::biometric_step_up_required(
                "passkey step-up challenge is not bound to this tier override action",
            ));
        }

        let Some(cred_snapshot) = guard
            .passkey_credentials
            .get(&assertion.credential_id)
            .cloned()
        else {
            return Err(GateError::biometric_step_up_required(
                "unknown passkey credential for step-up",
            ));
        };
        if cred_snapshot.device_id != device_id || cred_snapshot.tailnet_identity != norm_id {
            return Err(GateError::biometric_step_up_required(
                "passkey credential not bound to this device/peer",
            ));
        }

        let client_data_raw = verify_client_data(
            &assertion.client_data_json_b64,
            "webauthn.get",
            &assertion.challenge,
            &self.config.expected_origin,
        )?;
        let auth_data_raw = decode_b64_flexible(&assertion.authenticator_data_b64)?;
        let auth_data = parse_authenticator_data(&auth_data_raw)?;
        verify_rp_id_hash(&auth_data.rp_id_hash, &self.config.rp_id)?;
        if !auth_data.user_present() || !auth_data.user_verified() {
            return Err(GateError::biometric_step_up_required(
                "WebAuthn step-up assertion requires both UP and UV flags",
            ));
        }
        verify_assertion_signature(
            &cred_snapshot.public_key_x963_b64,
            &auth_data_raw,
            &client_data_raw,
            &assertion.signature_b64,
        )?;
        if auth_data.sign_count < cred_snapshot.sign_count
            || (cred_snapshot.sign_count > 0 && auth_data.sign_count <= cred_snapshot.sign_count)
        {
            return Err(GateError::counter_regression(
                "passkey sign counter regression detected",
            ));
        }
        let sign_count_changed = guard
            .passkey_credentials
            .get(&assertion.credential_id)
            .is_some_and(|c| c.sign_count != auth_data.sign_count);
        if sign_count_changed && self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            if let Some(cred) = snapshot
                .passkey_credentials
                .get_mut(&assertion.credential_id)
            {
                cred.sign_count = auth_data.sign_count;
            }
            self.persist_snapshot(&snapshot)?;
        }
        if let Some(cred) = guard.passkey_credentials.get_mut(&assertion.credential_id) {
            cred.sign_count = auth_data.sign_count;
        }
        Ok(())
    }

    /// Returns the persisted `ignore_green_notifications` preference for `tailnet_identity`
    /// (defaults to `false`).
    pub fn ignore_green_notifications(&self, tailnet_identity: &str) -> bool {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .identity_preferences
            .get(&norm_id)
            .is_some_and(|p| p.ignore_green_notifications)
    }

    fn write_ignore_green_notifications(
        &self,
        tailnet_identity: &str,
        device_id: Option<&str>,
        ignore_green_notifications: bool,
        now: OffsetDateTime,
    ) -> Result<bool, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        if norm_id.is_empty() || norm_id.chars().any(char::is_control) {
            return Err(GateError::invalid_request(
                "tailnet_identity must be non-empty and must not contain control characters",
            ));
        }
        let mut guard = self.inner.write().expect("store lock poisoned");
        let mut next_prefs = guard.identity_preferences.clone();
        if ignore_green_notifications {
            next_prefs.insert(
                norm_id.clone(),
                PersistedIdentityPreferences {
                    ignore_green_notifications: true,
                },
            );
        } else {
            next_prefs.remove(&norm_id);
        }
        if self.persistence_path.is_some() {
            let snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &next_prefs,
            );
            self.persist_snapshot(&snapshot)?;
        }
        guard.identity_preferences = next_prefs;
        Self::push_audit(
            &mut guard,
            now,
            "autopilot_preferences_update",
            Some(&norm_id),
            device_id,
            None,
            None,
            if ignore_green_notifications {
                "ignore_green_on"
            } else {
                "ignore_green_off"
            },
            None,
        );
        Ok(ignore_green_notifications)
    }

    /// Persists the per-identity `ignore_green_notifications` preference (`#513`).
    pub fn set_ignore_green_notifications(
        &self,
        tailnet_identity: &str,
        ignore_green_notifications: bool,
        now: OffsetDateTime,
    ) -> Result<bool, GateError> {
        self.write_ignore_green_notifications(
            tailnet_identity,
            None,
            ignore_green_notifications,
            now,
        )
    }

    /// Returns the live Autopilot mode and active grant scope (`GET /api/v1/autopilot`).
    pub fn get_autopilot_status(&self) -> Result<AutopilotStatusResponse, GateError> {
        let ctrl = {
            let guard = self.inner.read().expect("store lock poisoned");
            guard.autopilot_control.clone()
        };
        let Some(ctrl) = ctrl else {
            return Err(GateError::service_unavailable(
                "autopilot control is not configured on this server",
            ));
        };
        ctrl.status()
    }

    /// Returns the live Autopilot mode, active grant scope, and per-identity preferences
    /// (`GET /api/v1/autopilot`, `#513`).
    pub fn get_autopilot_status_for_identity(
        &self,
        tailnet_identity: &str,
    ) -> Result<AutopilotStatusResponse, GateError> {
        let mut status = self.get_autopilot_status()?;
        status.ignore_green_notifications = self.ignore_green_notifications(tailnet_identity);
        Ok(status)
    }

    /// Updates persisted per-identity Autopilot preferences (`PUT /api/v1/autopilot`, `#513`)
    /// and returns the updated [`AutopilotStatusResponse`].
    pub fn update_autopilot_preferences(
        &self,
        tailnet_identity: &str,
        device_id: Option<&str>,
        req: &UpdateAutopilotPreferencesRequest,
        now: OffsetDateTime,
    ) -> Result<AutopilotStatusResponse, GateError> {
        let ctrl = {
            let guard = self.inner.read().expect("store lock poisoned");
            guard.autopilot_control.clone()
        };
        let Some(ctrl) = ctrl else {
            return Err(GateError::service_unavailable(
                "autopilot control is not configured on this server",
            ));
        };

        let updated = self.write_ignore_green_notifications(
            tailnet_identity,
            device_id,
            req.ignore_green_notifications,
            now,
        )?;
        let mut status = ctrl.status()?;
        status.ignore_green_notifications = updated;
        Ok(status)
    }

    /// Verifies and applies a signed, biometric-gated Autopilot mode change (`POST /api/v1/autopilot`).
    ///
    /// Fail-closed checks:
    /// - Rejects `AutopilotMode::Orange` (locked off per MVP lock).
    /// - Requires `owner_presence_verified == true`.
    /// - Validates `rp_id`, canonical preimage, and `signed_at` freshness window.
    /// - Verifies enrolled, non-revoked device owned by `tailnet_identity` and `key_id`.
    /// - Verifies ECDSA-P256-SHA256 ASN.1 DER signature over `canonical_autopilot_preimage`.
    /// - Enforces idempotent replay / conflict detection by `change_id`.
    pub fn set_autopilot_mode(
        &self,
        req: &SignedAutopilotToggleRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<AutopilotStatusResponse, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);

        if req.mode == AutopilotMode::Orange {
            self.record_audit(
                now,
                "autopilot_toggle",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("autopilot_tier_locked"),
            );
            return Err(GateError::autopilot_tier_locked(
                "orange autopilot mode is locked off (MVP lock)",
            ));
        }

        if !req.owner_presence_verified {
            self.record_audit(
                now,
                "autopilot_toggle",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("owner_presence_required"),
            );
            return Err(GateError::owner_presence_required(
                "biometric owner-presence verification is required to change autopilot mode",
            ));
        }

        if req.rp_id != self.config.rp_id {
            self.record_audit(
                now,
                "autopilot_toggle",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                Some(&req.change_id),
                "rejected",
                Some("rp_id_mismatch"),
            );
            return Err(GateError::rp_id_mismatch(format!(
                "expected rp_id '{}', got '{}'",
                self.config.rp_id, req.rp_id
            )));
        }

        let preimage = canonical_autopilot_preimage(
            &req.rp_id,
            &req.device_id,
            &req.key_id,
            &req.change_id,
            req.mode,
            &req.signed_at,
        )?;
        validate_signed_at(&req.signed_at, now)?;

        // Serialize check-mutate-record atomically without holding `self.inner` across `ctrl.set_mode`.
        let _mutation_guard = self
            .autopilot_mutation_lock
            .lock()
            .expect("autopilot mutation lock poisoned");

        let ctrl = {
            let mut guard = self.inner.write().expect("store lock poisoned");

            let Some(device) = guard.devices.get(&req.device_id).cloned() else {
                Self::push_audit(
                    &mut guard,
                    now,
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some("device_revoked"),
                );
                return Err(GateError::device_revoked("signing device has been revoked"));
            }

            if device.key_id != req.key_id {
                Self::push_audit(
                    &mut guard,
                    now,
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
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
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }

            if let Some(prev) = guard.autopilot_changes.get(&req.change_id) {
                if prev.request == *req {
                    let replay = prev.status.clone();
                    Self::push_audit(
                        &mut guard,
                        now,
                        "autopilot_toggle",
                        Some(&norm_id),
                        Some(&req.device_id),
                        None,
                        Some(&req.change_id),
                        "idempotent_replay",
                        None,
                    );
                    return Ok(replay);
                }
                Self::push_audit(
                    &mut guard,
                    now,
                    "autopilot_toggle",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    Some(&req.change_id),
                    "rejected",
                    Some("replay_conflict"),
                );
                return Err(GateError::replay_conflict(format!(
                    "change_id '{}' was already used with different request parameters",
                    req.change_id
                )));
            }

            let Some(ctrl) = guard.autopilot_control.clone() else {
                return Err(GateError::service_unavailable(
                    "autopilot control is not configured on this server",
                ));
            };
            ctrl
        };

        let mut status = ctrl.set_mode(
            req.mode,
            &norm_id,
            &req.device_id,
            &req.change_id,
            &req.signed_at,
            req.owner_presence_verified,
        )?;

        let mut guard = self.inner.write().expect("store lock poisoned");
        status.ignore_green_notifications = guard
            .identity_preferences
            .get(&norm_id)
            .is_some_and(|p| p.ignore_green_notifications);
        while guard.autopilot_changes.len() >= MAX_AUTOPILOT_CHANGES {
            if let Some(oldest) = guard.autopilot_change_order.pop_front() {
                guard.autopilot_changes.remove(&oldest);
            } else {
                break;
            }
        }
        guard
            .autopilot_change_order
            .push_back(req.change_id.clone());
        guard.autopilot_changes.insert(
            req.change_id.clone(),
            RecordedAutopilotChange {
                request: req.clone(),
                status: status.clone(),
            },
        );
        Self::push_audit(
            &mut guard,
            now,
            "autopilot_toggle",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            Some(&req.change_id),
            req.mode.as_str(),
            None,
        );
        Ok(status)
    }

    /// Issues a single-use 300s WebAuthn registration challenge for an active enrolled device.
    pub fn issue_passkey_register_options(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PasskeyRegisterOptionsResponse, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::require_owner_for_enrollment(&guard, &norm_id)?;
        Self::require_owned_active_device(&guard, device_id, &norm_id)?;

        let mut buf = [0u8; 32];
        guard
            .rng
            .fill(&mut buf)
            .map_err(|_| GateError::internal_error("CSPRNG failure issuing passkey challenge"))?;
        let challenge = URL_SAFE_NO_PAD.encode(buf);
        let expires_at = now + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS);
        let user_id = URL_SAFE_NO_PAD.encode(sha256_hex(norm_id.as_bytes()).as_bytes());

        if let Err(err) = Self::check_and_record_challenge_rate(&mut guard, device_id, now) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register_options",
                Some(&norm_id),
                Some(device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        Self::insert_passkey_challenge(
            &mut guard,
            challenge.clone(),
            PendingPasskeyChallenge {
                purpose: PasskeyChallengePurpose::Register,
                device_id: device_id.to_string(),
                tailnet_identity: norm_id.clone(),
                action_binding: None,
                step_up_key_id: None,
                expires_at,
            },
            now,
        );
        Self::push_audit(
            &mut guard,
            now,
            "passkey_register_options",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "issued",
            None,
        );

        Ok(PasskeyRegisterOptionsResponse {
            rp_id: self.config.rp_id.clone(),
            rp_name: self.config.rp_name.clone(),
            device_id: device_id.to_string(),
            user_id,
            user_name: norm_id,
            challenge,
            expires_at: format_rfc3339(expires_at),
        })
    }

    /// Completes WebAuthn Passkey registration and stores public key + sign counter ONLY.
    pub fn complete_passkey_registration(
        &self,
        req: &PasskeyRegisterCompleteRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PasskeyCredentialRecord, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::require_owner_for_enrollment(&guard, &norm_id)?;

        if let Err(err) = Self::require_owned_active_device(&guard, &req.device_id, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Consume single-use register challenge.
        let Some(pending) = guard.passkey_challenges.remove(&req.challenge) else {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "passkey registration challenge missing or already used",
            ));
        };
        guard
            .passkey_challenge_order
            .retain(|k| k != &req.challenge);
        if pending.purpose != PasskeyChallengePurpose::Register
            || pending.device_id != req.device_id
            || pending.tailnet_identity != norm_id
            || now > pending.expires_at
        {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "passkey registration challenge expired or mismatched",
            ));
        }

        // Verify clientDataJSON (type, challenge, origin matches rp_id).
        if let Err(err) = verify_client_data(
            &req.client_data_json_b64,
            "webauthn.create",
            &req.challenge,
            &self.config.expected_origin,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Parse CBOR attestationObject and extract credential_id + COSE ES256 public key.
        let parsed = match parse_attestation_object(&req.attestation_object_b64) {
            Ok(p) => p,
            Err(err) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "passkey_register",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }
        };

        // Verify rpIdHash against configured rp_id.
        if let Err(err) = verify_rp_id_hash(&parsed.auth_data.rp_id_hash, &self.config.rp_id) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Require User Present (UP) and User Verified (UV — biometric / Face ID).
        if !parsed.auth_data.user_present() || !parsed.auth_data.user_verified() {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("user_verification_required"),
            );
            return Err(GateError::user_verification_required(
                "WebAuthn registration requires both UP and UV flags",
            ));
        }

        // B11 trust root: verify enrolled device-key PoP over sentinel-gate-passkey-register-v1
        // binding rp_id, tailnet_identity, device_id, key_id, challenge, and SHA-256(attestationObject).
        let device_snapshot = match guard.devices.get(&req.device_id) {
            Some(d) => (d.key_id.clone(), d.public_key_x963_b64.clone()),
            None => {
                return Err(GateError::unenrolled_device("device is not enrolled"));
            }
        };
        if req.key_id != device_snapshot.0 {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("key_id_mismatch"),
            );
            return Err(GateError::key_id_mismatch(
                "passkey registration key_id does not match enrolled device key_id",
            ));
        }
        let attestation_sha256_hex = sha256_hex(&parsed.raw_attestation_bytes);
        let pop_preimage = canonical_passkey_register_preimage(
            &self.config.rp_id,
            &norm_id,
            &req.device_id,
            &req.key_id,
            &req.challenge,
            &attestation_sha256_hex,
        )?;
        if let Err(err) = verify_decision_signature(
            &device_snapshot.1,
            pop_preimage.as_bytes(),
            &req.device_signature_der_b64,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Prevent silent credential overwrite.
        if guard
            .passkey_credentials
            .contains_key(&parsed.credential_id_b64url)
        {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_register",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("credential_already_registered"),
            );
            return Err(GateError::credential_already_registered(
                "passkey credential is already registered",
            ));
        }

        if guard.passkey_credentials.len() >= MAX_PASSKEY_CREDENTIALS {
            return Err(GateError::internal_error(
                "passkey credential store capacity reached",
            ));
        }

        let record = PasskeyCredentialRecord {
            credential_id: parsed.credential_id_b64url.clone(),
            device_id: req.device_id.clone(),
            tailnet_identity: norm_id.clone(),
            public_key_x963_b64: parsed.public_key_x963_b64,
            sign_count: parsed.auth_data.sign_count,
            registered_at: format_rfc3339(now),
        };
        if self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            snapshot.passkey_credentials.insert(
                record.credential_id.clone(),
                PersistedPasskeyCredentialRecord::from(&record),
            );
            if let Some(device) = snapshot.devices.get_mut(&req.device_id) {
                device.passkey_credential_id = Some(record.credential_id.clone());
            }
            self.persist_snapshot(&snapshot)?;
        }
        guard
            .passkey_credentials
            .insert(record.credential_id.clone(), record.clone());
        if let Some(device) = guard.devices.get_mut(&req.device_id) {
            device.passkey_credential_id = Some(record.credential_id.clone());
        }
        Self::push_audit(
            &mut guard,
            now,
            "passkey_register",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            None,
            "registered",
            None,
        );
        Ok(record)
    }

    /// Issues a single-use 300s WebAuthn assertion challenge for an active device with a Passkey.
    pub fn issue_passkey_auth_options(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PasskeyAuthOptionsResponse, GateError> {
        self.issue_passkey_auth_options_with_binding(device_id, tailnet_identity, None, now)
    }

    /// Issues a single-use 300s WebAuthn assertion challenge optionally bound to a specific
    /// tier-override action (`change_id`, `category`, `target`) (`#460` AC1).
    pub fn issue_passkey_auth_options_with_binding(
        &self,
        device_id: &str,
        tailnet_identity: &str,
        action_binding: Option<TierOverrideActionBinding>,
        now: OffsetDateTime,
    ) -> Result<PasskeyAuthOptionsResponse, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let mut guard = self.inner.write().expect("store lock poisoned");
        Self::require_owned_active_device(&guard, device_id, &norm_id)?;

        let allow_credentials: Vec<String> = guard
            .passkey_credentials
            .values()
            .filter(|c| c.device_id == device_id && c.tailnet_identity == norm_id)
            .map(|c| c.credential_id.clone())
            .collect();
        if allow_credentials.is_empty() {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth_options",
                Some(&norm_id),
                Some(device_id),
                None,
                None,
                "rejected",
                Some("passkey_not_registered"),
            );
            return Err(GateError::passkey_not_registered(
                "no passkey credential registered for this device",
            ));
        }

        let mut buf = [0u8; 32];
        guard
            .rng
            .fill(&mut buf)
            .map_err(|_| GateError::internal_error("CSPRNG failure issuing passkey challenge"))?;
        let challenge = URL_SAFE_NO_PAD.encode(buf);
        let expires_at = now + Duration::seconds(PAIRING_CHALLENGE_TTL_SECS);

        if let Err(err) = Self::check_and_record_challenge_rate(&mut guard, device_id, now) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth_options",
                Some(&norm_id),
                Some(device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        Self::insert_passkey_challenge(
            &mut guard,
            challenge.clone(),
            PendingPasskeyChallenge {
                purpose: PasskeyChallengePurpose::Auth,
                device_id: device_id.to_string(),
                tailnet_identity: norm_id.clone(),
                action_binding,
                step_up_key_id: None,
                expires_at,
            },
            now,
        );
        Self::push_audit(
            &mut guard,
            now,
            "passkey_auth_options",
            Some(&norm_id),
            Some(device_id),
            None,
            None,
            "issued",
            None,
        );

        Ok(PasskeyAuthOptionsResponse {
            rp_id: self.config.rp_id.clone(),
            device_id: device_id.to_string(),
            challenge,
            allow_credentials,
            expires_at: format_rfc3339(expires_at),
        })
    }

    /// Verifies a WebAuthn assertion (RP ID, UP+UV, signature, sign counter regression)
    /// and issues a short-lived feed/WS session bearer token (stored hashed only).
    pub fn complete_passkey_auth(
        &self,
        req: &PasskeyAuthCompleteRequest,
        tailnet_identity: &str,
        now: OffsetDateTime,
    ) -> Result<PasskeySessionResponse, GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let mut guard = self.inner.write().expect("store lock poisoned");

        if let Err(err) = Self::require_owned_active_device(&guard, &req.device_id, &norm_id) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Consume single-use auth challenge.
        let Some(pending) = guard.passkey_challenges.remove(&req.challenge) else {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "passkey auth challenge missing or already used",
            ));
        };
        guard
            .passkey_challenge_order
            .retain(|k| k != &req.challenge);
        if pending.purpose != PasskeyChallengePurpose::Auth
            || pending.action_binding.is_some()
            || pending.device_id != req.device_id
            || pending.tailnet_identity != norm_id
            || now > pending.expires_at
        {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("invalid_challenge"),
            );
            return Err(GateError::invalid_challenge(
                "passkey auth challenge expired or mismatched",
            ));
        }

        // Look up credential bound to this device + tailnet identity.
        let Some(cred_snapshot) = guard.passkey_credentials.get(&req.credential_id).cloned() else {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("unknown_credential"),
            );
            return Err(GateError::unknown_credential("unknown passkey credential"));
        };
        if cred_snapshot.device_id != req.device_id || cred_snapshot.tailnet_identity != norm_id {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("unknown_credential"),
            );
            return Err(GateError::unknown_credential(
                "passkey credential not bound to this device/peer",
            ));
        }

        // Verify clientDataJSON (type, challenge, origin matches rp_id).
        let client_data_raw = match verify_client_data(
            &req.client_data_json_b64,
            "webauthn.get",
            &req.challenge,
            &self.config.expected_origin,
        ) {
            Ok(bytes) => bytes,
            Err(err) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "passkey_auth",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }
        };

        // Parse & verify authenticatorData.
        let auth_data_raw = match decode_b64_flexible(&req.authenticator_data_b64) {
            Ok(b) => b,
            Err(err) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "passkey_auth",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }
        };
        let auth_data = match parse_authenticator_data(&auth_data_raw) {
            Ok(ad) => ad,
            Err(err) => {
                Self::push_audit(
                    &mut guard,
                    now,
                    "passkey_auth",
                    Some(&norm_id),
                    Some(&req.device_id),
                    None,
                    None,
                    "rejected",
                    Some(err.code),
                );
                return Err(err);
            }
        };
        if let Err(err) = verify_rp_id_hash(&auth_data.rp_id_hash, &self.config.rp_id) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }
        if !auth_data.user_present() || !auth_data.user_verified() {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("user_verification_required"),
            );
            return Err(GateError::user_verification_required(
                "WebAuthn assertion requires both UP and UV flags",
            ));
        }

        // Verify assertion signature over authData || SHA256(clientDataJSON).
        if let Err(err) = verify_assertion_signature(
            &cred_snapshot.public_key_x963_b64,
            &auth_data_raw,
            &client_data_raw,
            &req.signature_b64,
        ) {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some(err.code),
            );
            return Err(err);
        }

        // Sign counter regression check.
        // Note: Apple synced passkeys keep sign_count at 0 (0 -> 0 accepted by platform design);
        // regression is only enforced when a non-zero counter is reported.
        if auth_data.sign_count < cred_snapshot.sign_count
            || (cred_snapshot.sign_count > 0 && auth_data.sign_count <= cred_snapshot.sign_count)
        {
            Self::push_audit(
                &mut guard,
                now,
                "passkey_auth",
                Some(&norm_id),
                Some(&req.device_id),
                None,
                None,
                "rejected",
                Some("counter_regression"),
            );
            return Err(GateError::counter_regression(
                "passkey sign counter regression detected",
            ));
        }

        let sign_count_changed = guard
            .passkey_credentials
            .get(&req.credential_id)
            .is_some_and(|c| c.sign_count != auth_data.sign_count);
        if sign_count_changed && self.persistence_path.is_some() {
            let mut snapshot = PersistedDeviceStore::from_maps(
                &guard.devices,
                &guard.passkey_credentials,
                &guard.identity_preferences,
            );
            if let Some(cred) = snapshot.passkey_credentials.get_mut(&req.credential_id) {
                cred.sign_count = auth_data.sign_count;
            }
            self.persist_snapshot(&snapshot)?;
        }
        if let Some(cred) = guard.passkey_credentials.get_mut(&req.credential_id) {
            cred.sign_count = auth_data.sign_count;
        }

        // Issue short-lived CSPRNG session bearer; store only its SHA-256 hash.
        let mut token_bytes = [0u8; 32];
        guard
            .rng
            .fill(&mut token_bytes)
            .map_err(|_| GateError::internal_error("CSPRNG failure issuing session token"))?;
        let session_token = URL_SAFE_NO_PAD.encode(token_bytes);
        let token_hash = sha256_hex(session_token.as_bytes());
        let expires_at = now + Duration::seconds(PASSKEY_SESSION_TTL_SECS);

        // Prune expired sessions and cap total sessions FIFO.
        guard.sessions.retain(|_, s| s.expires_at >= now);
        {
            let inner = &mut *guard;
            inner
                .session_order
                .retain(|k| inner.sessions.contains_key(k));
        }
        while guard.sessions.len() >= MAX_PASSKEY_SESSIONS {
            if let Some(oldest) = guard.session_order.pop_front() {
                guard.sessions.remove(&oldest);
            } else {
                break;
            }
        }
        guard.session_order.push_back(token_hash.clone());
        guard.sessions.insert(
            token_hash,
            SessionRecord {
                device_id: req.device_id.clone(),
                tailnet_identity: norm_id.clone(),
                credential_id: req.credential_id.clone(),
                expires_at,
            },
        );

        Self::push_audit(
            &mut guard,
            now,
            "session_issued",
            Some(&norm_id),
            Some(&req.device_id),
            None,
            None,
            "issued",
            None,
        );

        Ok(PasskeySessionResponse {
            session_token,
            expires_at: format_rfc3339(expires_at),
            ttl_secs: PASSKEY_SESSION_TTL_SECS,
            device_id: req.device_id.clone(),
            rp_id: self.config.rp_id.clone(),
        })
    }

    /// Feed/WS access check with optional short-lived Passkey session bearer.
    /// - If the device has NO Passkey credential registered AND no bearer token was sent:
    ///   preserves v1 tailnet + enrolled-device binding fallback.
    /// - Once a Passkey credential exists for the device (OR a bearer token is presented):
    ///   requires a valid, unexpired, matching session bearer (fail-closed + audit).
    ///
    /// Returns `(device_id, optional_session_token_hash)`.
    pub fn check_peer_feed_access_with_session(
        &self,
        tailnet_identity: &str,
        session_token: Option<&str>,
        now: OffsetDateTime,
    ) -> Result<(String, Option<String>), GateError> {
        let norm_id = normalize_sync_identity(tailnet_identity);
        let mut guard = self.inner.write().expect("store lock poisoned");

        // Resolve device_id from the presented session bearer first so multi-device
        // identities never bind a request or socket to an arbitrary sibling device.
        if let Some(raw_token) = session_token.map(str::trim).filter(|t| !t.is_empty()) {
            let token_hash = sha256_hex(raw_token.as_bytes());
            let Some(session) = guard.sessions.get(&token_hash).cloned() else {
                let has_active = guard
                    .devices
                    .values()
                    .any(|d| !d.revoked && d.tailnet_identity == norm_id);
                let has_revoked = guard
                    .devices
                    .values()
                    .any(|d| d.revoked && d.tailnet_identity == norm_id);
                if !has_active && has_revoked {
                    Self::push_audit(
                        &mut guard,
                        now,
                        "session_rejected",
                        Some(&norm_id),
                        None,
                        None,
                        None,
                        "rejected",
                        Some("device_revoked"),
                    );
                    return Err(GateError::device_revoked(
                        "enrolled device for this peer has been revoked",
                    ));
                }
                Self::push_audit(
                    &mut guard,
                    now,
                    "session_rejected",
                    Some(&norm_id),
                    None,
                    None,
                    None,
                    "rejected",
                    Some("invalid_session"),
                );
                return Err(GateError::invalid_session(
                    "invalid or unknown session bearer",
                ));
            };

            if session.tailnet_identity != norm_id {
                Self::push_audit(
                    &mut guard,
                    now,
                    "session_rejected",
                    Some(&norm_id),
                    Some(&session.device_id),
                    None,
                    None,
                    "rejected",
                    Some("invalid_session"),
                );
                return Err(GateError::invalid_session(
                    "session bearer does not match enrolled device/peer",
                ));
            }

            let device_id = session.device_id;
            match guard.devices.get(&device_id) {
                Some(device) if device.tailnet_identity == norm_id && !device.revoked => {}
                Some(device) if device.tailnet_identity == norm_id && device.revoked => {
                    Self::push_audit(
                        &mut guard,
                        now,
                        "session_rejected",
                        Some(&norm_id),
                        Some(&device_id),
                        None,
                        None,
                        "rejected",
                        Some("device_revoked"),
                    );
                    return Err(GateError::device_revoked(
                        "enrolled device for this peer has been revoked",
                    ));
                }
                _ => {
                    Self::push_audit(
                        &mut guard,
                        now,
                        "session_rejected",
                        Some(&norm_id),
                        Some(&device_id),
                        None,
                        None,
                        "rejected",
                        Some("invalid_session"),
                    );
                    return Err(GateError::invalid_session(
                        "session bearer does not match enrolled device/peer",
                    ));
                }
            }

            if now > session.expires_at {
                guard.sessions.remove(&token_hash);
                guard.session_order.retain(|k| k != &token_hash);
                Self::push_audit(
                    &mut guard,
                    now,
                    "session_expired",
                    Some(&norm_id),
                    Some(&device_id),
                    None,
                    None,
                    "rejected",
                    Some("session_expired"),
                );
                return Err(GateError::session_expired(
                    "passkey session bearer has expired",
                ));
            }

            return Ok((device_id, Some(token_hash)));
        }

        // Legacy session-less fallback is permitted when `require_passkey_session` is false.
        // Active device selection is sorted for deterministic behavior across restarts.
        let mut total_records = 0usize;
        let mut has_revoked = false;
        let mut active_device_ids: Vec<String> = Vec::new();
        for d in guard.devices.values() {
            if d.tailnet_identity == norm_id {
                total_records += 1;
                if d.revoked {
                    has_revoked = true;
                } else {
                    active_device_ids.push(d.device_id.clone());
                }
            }
        }
        active_device_ids.sort();

        match active_device_ids.as_slice() {
            [] => {
                if has_revoked {
                    return Err(GateError::device_revoked(
                        "enrolled device for this peer has been revoked",
                    ));
                }
                Err(GateError::unenrolled_device(
                    "peer is not enrolled in any active device profile",
                ))
            }
            [device_id] => {
                if self.config.require_passkey_session && (total_records > 1 || has_revoked) {
                    Self::push_audit(
                        &mut guard,
                        now,
                        "session_rejected",
                        Some(&norm_id),
                        None,
                        None,
                        None,
                        "rejected",
                        Some("session_required"),
                    );
                    return Err(GateError::session_required(
                        "multiple or revoked device records exist for this peer; passkey session bearer is required to disambiguate device",
                    ));
                }
                let has_passkey = guard
                    .passkey_credentials
                    .values()
                    .any(|c| c.device_id == *device_id && c.tailnet_identity == norm_id);
                if !self.config.require_passkey_session && !has_passkey {
                    return Ok((device_id.clone(), None));
                }
                Self::push_audit(
                    &mut guard,
                    now,
                    "session_rejected",
                    Some(&norm_id),
                    Some(device_id),
                    None,
                    None,
                    "rejected",
                    Some("session_required"),
                );
                Err(GateError::session_required(
                    "passkey session bearer is required for feed access",
                ))
            }
            [first, ..] => {
                if !self.config.require_passkey_session {
                    return Ok((first.clone(), None));
                }
                Self::push_audit(
                    &mut guard,
                    now,
                    "session_rejected",
                    Some(&norm_id),
                    None,
                    None,
                    None,
                    "rejected",
                    Some("session_required"),
                );
                Err(GateError::session_required(
                    "multiple active devices exist for this peer; passkey session bearer is required to disambiguate device",
                ))
            }
        }
    }

    /// Returns `true` if `session_token_hash` is still present, matches `device_id`, and is unexpired.
    pub fn is_session_valid(
        &self,
        session_token_hash: &str,
        device_id: &str,
        now: OffsetDateTime,
    ) -> bool {
        let guard = self.inner.read().expect("store lock poisoned");
        guard
            .sessions
            .get(session_token_hash)
            .map(|s| s.device_id == device_id && now <= s.expires_at)
            .unwrap_or(false)
    }

    /// Returns public Passkey credential metadata for a given `credential_id` (no secrets).
    /// Inserts a passkey credential directly for integration tests in downstream crates (`#460`).
    #[doc(hidden)]
    pub fn insert_passkey_credential_for_test(&self, cred: PasskeyCredentialRecord) {
        let mut guard = self.inner.write().expect("store lock poisoned");
        if let Some(dev) = guard.devices.get_mut(&cred.device_id) {
            dev.passkey_credential_id = Some(cred.credential_id.clone());
        }
        guard
            .passkey_credentials
            .insert(cred.credential_id.clone(), cred);
    }

    pub fn get_passkey_credential(&self, credential_id: &str) -> Option<PasskeyCredentialRecord> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.passkey_credentials.get(credential_id).cloned()
    }

    fn require_owned_active_device(
        guard: &StoreInner,
        device_id: &str,
        norm_id: &str,
    ) -> Result<(), GateError> {
        let Some(device) = guard.devices.get(device_id) else {
            return Err(GateError::unenrolled_device(format!(
                "device {device_id} is not enrolled"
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
        Ok(())
    }

    fn check_and_record_challenge_rate(
        guard: &mut StoreInner,
        device_id: &str,
        now: OffsetDateTime,
    ) -> Result<(), GateError> {
        let cutoff = now - Duration::seconds(PASSKEY_CHALLENGE_RATE_WINDOW_SECS);
        let history = guard
            .passkey_challenge_rates
            .entry(device_id.to_string())
            .or_default();
        while let Some(&front) = history.front() {
            if front < cutoff {
                history.pop_front();
            } else {
                break;
            }
        }
        if history.len() >= MAX_PASSKEY_CHALLENGES_PER_DEVICE {
            return Err(GateError::rate_limited(format!(
                "too many passkey challenge requests (max {MAX_PASSKEY_CHALLENGES_PER_DEVICE} per {PASSKEY_CHALLENGE_RATE_WINDOW_SECS}s)"
            )));
        }
        history.push_back(now);
        Ok(())
    }

    fn insert_passkey_challenge(
        guard: &mut StoreInner,
        challenge: String,
        entry: PendingPasskeyChallenge,
        now: OffsetDateTime,
    ) {
        guard.passkey_challenges.retain(|_, c| c.expires_at >= now);
        {
            let inner = &mut *guard;
            inner
                .passkey_challenge_order
                .retain(|k| inner.passkey_challenges.contains_key(k));
        }
        while guard.passkey_challenges.len() >= MAX_PENDING_CHALLENGES {
            if let Some(oldest) = guard.passkey_challenge_order.pop_front() {
                guard.passkey_challenges.remove(&oldest);
            } else {
                break;
            }
        }
        guard.passkey_challenge_order.push_back(challenge.clone());
        guard.passkey_challenges.insert(challenge, entry);
    }

    pub fn audit_log(&self) -> Vec<AuditRecord> {
        let guard = self.inner.read().expect("store lock poisoned");
        guard.audit_log.iter().cloned().collect()
    }

    /// Proactively expires pending events past their TTL and clears their decoded
    /// payloads (`#292`), returning the number of events whose payload was purged.
    ///
    /// Retention policy is unchanged: still-held (`Pending`) events within TTL keep
    /// their payloads, and audit records are never modified.
    pub fn sweep_expired_payloads(&self) -> usize {
        Self::sweep_expired_payloads_locked(&self.inner, OffsetDateTime::now_utc())
    }

    /// Same as [`Self::sweep_expired_payloads`] with an explicit timestamp (for tests).
    pub fn sweep_expired_payloads_at(&self, now: OffsetDateTime) -> usize {
        Self::sweep_expired_payloads_locked(&self.inner, now)
    }

    fn sweep_expired_payloads_locked(inner: &RwLock<StoreInner>, now: OffsetDateTime) -> usize {
        let mut guard = inner.write().expect("store lock poisoned");
        let mut transitioned = Vec::new();
        for (&internal_key, event) in guard.events.iter() {
            let had_payload = event.payload.is_some();
            let mut candidate = event.clone();
            if Self::refresh_expiry(&mut candidate, now) {
                transitioned.push((internal_key, candidate, had_payload));
            }
        }
        let mut purged = 0usize;
        let to_commit: Vec<(u64, GateEvent)> = transitioned
            .iter()
            .map(|(c, ev, _)| (*c, ev.clone()))
            .collect();
        let committed_cursors = Self::commit_expired_transitions(&mut guard, to_commit, now);
        for (cursor, _, had_payload) in transitioned {
            if had_payload && committed_cursors.contains(&cursor) {
                purged += 1;
            }
        }
        // Also clear stale payload bytes on any already-expired event.
        for event in guard.events.values_mut() {
            if event.status == EventStatus::Expired && event.payload.is_some() {
                event.payload = None;
                purged += 1;
            }
        }
        purged
    }

    /// Spawns a background task that periodically runs [`Self::sweep_expired_payloads`].
    ///
    /// The task holds a [`std::sync::Weak`] reference to the inner store so it exits
    /// automatically once all [`GateStore`] handles are dropped.
    pub fn spawn_expiry_sweep(&self, interval: std::time::Duration) -> tokio::task::JoinHandle<()> {
        let weak = Arc::downgrade(&self.inner);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // Skip the immediate initial tick so the first sweep runs after `interval`.
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(inner) = weak.upgrade() else {
                    break;
                };
                let _ = Self::sweep_expired_payloads_locked(&inner, OffsetDateTime::now_utc());
            }
        })
    }

    /// Expires a pending event once `now > expiry`, or immediately if `expiry`
    /// cannot be parsed as RFC 3339 (fail-closed aging).
    /// Returns `true` iff the event transitioned from `Pending` to `Expired`.
    fn refresh_expiry(event: &mut GateEvent, now: OffsetDateTime) -> bool {
        if event.status == EventStatus::Pending {
            match parse_rfc3339(&event.expiry) {
                Ok(exp) if now <= exp => false,
                Ok(_) | Err(_) => {
                    event.status = EventStatus::Expired;
                    // Hold-only retention (#274): clear decoded payload immediately on expiry.
                    event.payload = None;
                    event.autopilot_deadline_at = None;
                    true
                }
            }
        } else {
            false
        }
    }

    /// Refreshes expiry for a single event under `guard`, committing to the SQLite sync log
    /// **before** updating in-memory state and broadcasting once if it transitioned.
    fn refresh_expiry_and_broadcast(guard: &mut StoreInner, cursor: u64, now: OffsetDateTime) {
        let candidate = guard.events.get(&cursor).and_then(|event| {
            let mut next = event.clone();
            Self::refresh_expiry(&mut next, now).then_some(next)
        });
        if let Some(event) = candidate {
            let event_identity = Self::event_identity(guard, &event.id);
            match guard.sync_log.append_for_identity(
                &event_identity,
                &event.id,
                SyncEventKind::Transition,
                "expired",
                true,
                &event,
                now,
            ) {
                Ok(_env) => {
                    if let Some(event_mut) = guard.events.get_mut(&cursor) {
                        *event_mut = event.clone();
                    }
                    let _ = guard.tx.send(event);
                }
                Err(e) => {
                    eprintln!(
                        "sentinel-gate-core: failed to commit expiry transition for '{}' to sync log: {e}",
                        event.id
                    );
                }
            }
        }
    }

    /// Commits expired transitions to SQLite **before** updating in-memory state and broadcasting.
    /// Returns the list of event cursors that committed successfully.
    fn commit_expired_transitions(
        guard: &mut StoreInner,
        transitioned: Vec<(u64, GateEvent)>,
        now: OffsetDateTime,
    ) -> Vec<u64> {
        let mut committed = Vec::new();
        for (cursor, event) in transitioned {
            let event_identity = Self::event_identity(guard, &event.id);
            match guard.sync_log.append_for_identity(
                &event_identity,
                &event.id,
                SyncEventKind::Transition,
                "expired",
                true,
                &event,
                now,
            ) {
                Ok(_env) => {
                    if let Some(event_mut) = guard.events.get_mut(&cursor) {
                        *event_mut = event.clone();
                    }
                    let _ = guard.tx.send(event);
                    committed.push(cursor);
                }
                Err(e) => {
                    eprintln!(
                        "sentinel-gate-core: failed to commit expiry transition for '{}' to sync log: {e}",
                        event.id
                    );
                }
            }
        }
        committed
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{RiskLevel, ScanSummary};

    fn make_event(id: &str, expiry: &str, status: EventStatus) -> GateEvent {
        GateEvent {
            id: id.to_string(),
            cursor: 1,
            caller: "caller".to_string(),
            target: "target".to_string(),
            action: "exec".to_string(),
            title: "title".to_string(),
            payload_ref: "ref".to_string(),
            reason: "reason".to_string(),
            risk: RiskLevel::None,
            scan: ScanSummary::default(),
            expiry: expiry.to_string(),
            status,
            resolved_decision: None,
            resolved_decision_id: None,
            resolved_at: None,
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            autopilot_deadline_at: None,
            tier_source: None,
        }
    }

    fn insert_raw_event(store: &GateStore, mut event: GateEvent) -> String {
        let mut guard = store.inner.write().expect("store lock poisoned");
        let cursor = guard.next_cursor;
        guard.next_cursor += 1;
        event.cursor = cursor;
        let id = event.id.clone();
        guard.event_cursors.insert(id.clone(), cursor);
        guard.events.insert(cursor, event);
        id
    }

    #[test]
    fn refresh_expiry_fails_closed_for_unparseable_expiry() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let now = OffsetDateTime::now_utc();
        for (idx, bad) in ["not-a-timestamp", "", "   "].into_iter().enumerate() {
            let id = insert_raw_event(
                &store,
                make_event(&format!("ev_bad_{idx}"), bad, EventStatus::Pending),
            );
            let event = store.get_event(&id, now).expect("event exists");
            assert_eq!(
                event.status,
                EventStatus::Expired,
                "unparseable expiry {bad:?} must fail closed to Expired"
            );
        }
    }

    #[test]
    fn refresh_expiry_preserves_valid_future_and_expires_valid_past() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let now = OffsetDateTime::now_utc();

        let future_id = insert_raw_event(
            &store,
            make_event(
                "ev_future",
                &format_rfc3339(now + Duration::minutes(5)),
                EventStatus::Pending,
            ),
        );
        let past_id = insert_raw_event(
            &store,
            make_event(
                "ev_past",
                &format_rfc3339(now - Duration::seconds(1)),
                EventStatus::Pending,
            ),
        );
        let exact_id = insert_raw_event(
            &store,
            make_event("ev_exact", &format_rfc3339(now), EventStatus::Pending),
        );
        let approved_id = insert_raw_event(
            &store,
            make_event("ev_approved", "not-a-timestamp", EventStatus::Approved),
        );

        assert_eq!(
            store.get_event(&future_id, now).expect("future").status,
            EventStatus::Pending
        );
        assert_eq!(
            store.get_event(&exact_id, now).expect("exact").status,
            EventStatus::Pending
        );
        assert_eq!(
            store.get_event(&past_id, now).expect("past").status,
            EventStatus::Expired
        );
        assert_eq!(
            store.get_event(&approved_id, now).expect("approved").status,
            EventStatus::Approved
        );
    }

    fn sample_payload(label: &str) -> crate::types::DecodedPayload {
        crate::types::DecodedPayload {
            kind: "issue_create".to_string(),
            preview: Some(label.to_string()),
            fields: vec![crate::types::PayloadField {
                label: "Title".to_string(),
                value: label.to_string(),
            }],
            truncated: false,
        }
    }

    #[test]
    fn sweep_purges_expired_never_read_payload_and_preserves_still_held() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let now = OffsetDateTime::now_utc();

        let mut expired = make_event(
            "ev_expired_unread",
            &format_rfc3339(now - Duration::seconds(1)),
            EventStatus::Pending,
        );
        expired.payload = Some(sample_payload("secret expired body"));
        let expired_id = insert_raw_event(&store, expired);

        let mut held = make_event(
            "ev_still_held",
            &format_rfc3339(now + Duration::minutes(5)),
            EventStatus::Pending,
        );
        held.payload = Some(sample_payload("active hold body"));
        let held_id = insert_raw_event(&store, held);

        let mut already_expired = make_event(
            "ev_already_expired_with_payload",
            &format_rfc3339(now - Duration::minutes(2)),
            EventStatus::Expired,
        );
        already_expired.payload = Some(sample_payload("stale payload"));
        let already_expired_id = insert_raw_event(&store, already_expired);

        let mut exact_expiry = make_event(
            "ev_exact_expiry",
            &format_rfc3339(now),
            EventStatus::Pending,
        );
        exact_expiry.payload = Some(sample_payload("exact boundary body"));
        let exact_expiry_id = insert_raw_event(&store, exact_expiry);

        store.record_audit(
            now,
            "test.event",
            Some("owner.example.ts.net"),
            Some("dev_test"),
            Some(&expired_id),
            None,
            "recorded",
            None,
        );
        let audit_before = store.audit_log();
        assert_eq!(audit_before.len(), 1);

        // Run sweep WITHOUT reading any event first.
        let purged = store.sweep_expired_payloads_at(now);
        assert_eq!(purged, 2);

        // (0) Audit log is completely untouched by the sweep (AC3).
        assert_eq!(store.audit_log(), audit_before);

        // (1) Inspect raw store state directly: expired unread event is purged.
        {
            let guard = store.inner.read().expect("store lock poisoned");
            let exp_cursor = guard.event_cursors[&expired_id];
            let exp_raw = &guard.events[&exp_cursor];
            assert_eq!(exp_raw.status, EventStatus::Expired);
            assert!(
                exp_raw.payload.is_none(),
                "expired unread event payload must be purged by sweep"
            );

            let already_cursor = guard.event_cursors[&already_expired_id];
            assert!(guard.events[&already_cursor].payload.is_none());

            // (2) Still-held event is untouched.
            let held_cursor = guard.event_cursors[&held_id];
            let held_raw = &guard.events[&held_cursor];
            assert_eq!(held_raw.status, EventStatus::Pending);
            assert_eq!(
                held_raw.payload.as_ref().and_then(|p| p.preview.as_deref()),
                Some("active hold body")
            );

            // (2b) Exact expiry boundary (`now == expiry`) keeps status and payload.
            let exact_cursor = guard.event_cursors[&exact_expiry_id];
            let exact_raw = &guard.events[&exact_cursor];
            assert_eq!(exact_raw.status, EventStatus::Pending);
            assert_eq!(
                exact_raw
                    .payload
                    .as_ref()
                    .and_then(|p| p.preview.as_deref()),
                Some("exact boundary body")
            );
        }

        // (3) Purged event replays/renders as no-payload without error.
        let replayed = store
            .get_event(&expired_id, now)
            .expect("purged event still retrievable");
        assert_eq!(replayed.status, EventStatus::Expired);
        assert!(replayed.payload.is_none());
        let json = serde_json::to_value(&replayed).expect("serialize purged event");
        assert!(
            json.get("payload").is_none(),
            "purged event must omit payload on wire: {json}"
        );
        let listed = store.list_events(None, None, now);
        assert!(listed
            .iter()
            .any(|e| e.id == expired_id && e.payload.is_none()));
        assert!(listed
            .iter()
            .any(|e| e.id == held_id && e.payload.is_some()));

        // Re-running sweep is a no-op.
        assert_eq!(store.sweep_expired_payloads_at(now), 0);
    }

    #[tokio::test]
    async fn spawn_expiry_sweep_purges_proactively_without_access() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let now = OffsetDateTime::now_utc();

        let mut expired = make_event(
            "ev_bg_expired",
            &format_rfc3339(now - Duration::seconds(1)),
            EventStatus::Pending,
        );
        expired.payload = Some(sample_payload("bg expired body"));
        let expired_id = insert_raw_event(&store, expired);

        let handle = store.spawn_expiry_sweep(std::time::Duration::from_millis(20));
        let mut purged = false;
        for _ in 0..50 {
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
            let guard = store.inner.read().expect("store lock poisoned");
            let cursor = guard.event_cursors[&expired_id];
            if guard.events[&cursor].payload.is_none()
                && guard.events[&cursor].status == EventStatus::Expired
            {
                purged = true;
                break;
            }
        }
        handle.abort();
        assert!(
            purged,
            "background sweep must purge expired payload proactively"
        );
    }

    #[tokio::test]
    async fn spawn_expiry_sweep_exits_after_store_drop() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let weak = Arc::downgrade(&store.inner);
        let handle = store.spawn_expiry_sweep(std::time::Duration::from_millis(15));

        drop(store);
        assert!(
            weak.upgrade().is_none(),
            "sweep task must not keep GateStore alive"
        );

        let joined = tokio::time::timeout(std::time::Duration::from_secs(2), handle).await;
        assert!(
            matches!(joined, Ok(Ok(()))),
            "sweep task should exit cleanly once store is dropped: {joined:?}"
        );
    }

    #[test]
    fn resolve_autopilot_event_clears_payload() {
        let store = GateStore::new(GateConfig::new("sentinel.example.ts.net", "Sentinel Test"));
        let now = OffsetDateTime::now_utc();
        let mut rx = store.subscribe();

        let mut pending = make_event(
            "ev_autopilot_resolve",
            &format_rfc3339(now + Duration::minutes(5)),
            EventStatus::Pending,
        );
        pending.payload = Some(sample_payload("autopilot secret body"));
        let id = insert_raw_event(&store, pending);

        assert!(store.resolve_autopilot_event(&id, "已由 autopilot 放行"));

        // Raw store state has payload cleared.
        {
            let guard = store.inner.read().expect("store lock poisoned");
            let cursor = guard.event_cursors[&id];
            let raw = &guard.events[&cursor];
            assert_eq!(raw.status, EventStatus::Approved);
            assert!(
                raw.payload.is_none(),
                "autopilot approval must clear decoded payload"
            );
        }

        // Broadcast update also omits payload.
        let broadcasted = rx.try_recv().expect("autopilot resolve broadcasts event");
        assert_eq!(broadcasted.id, id);
        assert_eq!(broadcasted.status, EventStatus::Approved);
        assert!(broadcasted.payload.is_none());

        // Replay / wire JSON omits payload.
        let replayed = store.get_event(&id, now).expect("event retrievable");
        assert_eq!(replayed.status, EventStatus::Approved);
        assert!(replayed.payload.is_none());
        let json = serde_json::to_value(&replayed).expect("serialize approved event");
        assert!(
            json.get("payload").is_none(),
            "autopilot-approved event must omit payload on wire: {json}"
        );
    }

    #[test]
    fn step_up_challenge_consumed_before_current_device_checks_and_not_burned_by_wrong_device() {
        let store = GateStore::new(
            GateConfig::new("gate.example.test", "Sentinel Test")
                .with_owner_identities(["owner@example.com"]),
        );
        let now = OffsetDateTime::now_utc();
        let binding = TierOverrideActionBinding {
            change_id: "chg-consume-order".to_string(),
            category: "merge".to_string(),
            target: "green".to_string(),
        };

        let insert_dev_and_ch =
            |dev_id: &str, ch: &str, revoked: bool, step_up_key: Option<DeviceStepUpKey>| {
                let mut guard = store.inner.write().expect("store lock poisoned");
                guard.devices.insert(
                    dev_id.to_string(),
                    DeviceProfile {
                        device_id: dev_id.to_string(),
                        tailnet_identity: "owner@example.com".to_string(),
                        key_id: "legacy-k".to_string(),
                        public_key_x963_b64: "AAAA".to_string(),
                        passkey_credential_id: None,
                        apns_token: None,
                        apns_environment: None,
                        fcm_token: None,
                        locale: None,
                        step_up_key,
                        enrolled_at: format_rfc3339(now),
                        revoked,
                    },
                );
                drop(guard);
                let mut guard = store.inner.write().expect("store lock poisoned");
                GateStore::insert_passkey_challenge(
                    &mut guard,
                    ch.to_string(),
                    PendingPasskeyChallenge {
                        purpose: PasskeyChallengePurpose::TierOverrideStepUp,
                        device_id: dev_id.to_string(),
                        tailnet_identity: "owner@example.com".to_string(),
                        action_binding: Some(binding.clone()),
                        step_up_key_id: Some("su-k1".to_string()),
                        expires_at: now + Duration::seconds(120),
                    },
                    now,
                );
            };

        // 1. Missing step_up_key: wrong device must NOT burn the challenge; matching device MUST consume it.
        insert_dev_and_ch("dev-missing-su", "ch-missing-su", false, None);
        let proof_missing = TierOverrideDeviceKeyStepUp {
            challenge: "ch-missing-su".to_string(),
            signature_der_b64: "AAAA".to_string(),
        };
        let err_wrong_dev = store
            .verify_inline_device_key_step_up(
                &proof_missing,
                "dev-other",
                "owner@example.com",
                &binding,
                now,
            )
            .unwrap_err();
        assert_eq!(err_wrong_dev.code, "biometric_step_up_required");
        assert!(store
            .inner
            .read()
            .unwrap()
            .passkey_challenges
            .contains_key("ch-missing-su"));

        let err1 = store
            .verify_inline_device_key_step_up(
                &proof_missing,
                "dev-missing-su",
                "owner@example.com",
                &binding,
                now,
            )
            .unwrap_err();
        assert_eq!(err1.code, "step_up_key_not_registered");
        assert!(!store
            .inner
            .read()
            .unwrap()
            .passkey_challenges
            .contains_key("ch-missing-su"));

        let err2 = store
            .verify_inline_device_key_step_up(
                &proof_missing,
                "dev-missing-su",
                "owner@example.com",
                &binding,
                now,
            )
            .unwrap_err();
        assert_eq!(err2.code, "biometric_step_up_required");
        assert!(err2.message.contains("missing or already used"));

        // 2. Revoked device: fails closed with device_revoked AND consumes the challenge.
        insert_dev_and_ch("dev-revoked-su", "ch-revoked-su", true, None);
        let proof_revoked = TierOverrideDeviceKeyStepUp {
            challenge: "ch-revoked-su".to_string(),
            signature_der_b64: "AAAA".to_string(),
        };
        let err1 = store
            .verify_inline_device_key_step_up(
                &proof_revoked,
                "dev-revoked-su",
                "owner@example.com",
                &binding,
                now,
            )
            .unwrap_err();
        assert_eq!(err1.code, "device_revoked");
        assert!(!store
            .inner
            .read()
            .unwrap()
            .passkey_challenges
            .contains_key("ch-revoked-su"));

        let err2 = store
            .verify_inline_device_key_step_up(
                &proof_revoked,
                "dev-revoked-su",
                "owner@example.com",
                &binding,
                now,
            )
            .unwrap_err();
        assert_eq!(err2.code, "biometric_step_up_required");
        assert!(err2.message.contains("missing or already used"));
    }

    #[test]
    fn step_up_rotation_interleaved_after_entry_snapshot_rejects_downgrade() {
        use base64::engine::general_purpose::STANDARD;
        use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_ASN1_SIGNING};

        let rng = SystemRandom::new();
        let gen_kp = || {
            let pkcs8 =
                EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
            let kp =
                EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
                    .unwrap();
            let pub_b64 = STANDARD.encode(kp.public_key().as_ref());
            (kp, pub_b64)
        };

        let store = GateStore::new(
            GateConfig::new("gate.example.test", "Sentinel Test")
                .with_owner_identities(["owner@example.com"]),
        );
        let owner_peer =
            crate::auth::PeerIdentity::new_verified_user("owner@example.com", Some("n1".into()));
        let now = OffsetDateTime::now_utc();
        let signed_at = format_rfc3339(now);

        let (device_kp, device_pub_b64) = gen_kp();
        let (su1_kp, su1_pub_b64) = gen_kp();
        let (su2_kp, su2_pub_b64) = gen_kp();

        // Enroll device.
        let pair_opts = store
            .issue_pairing_challenge("owner@example.com", now)
            .unwrap();
        let pair_pre = canonical_pairing_preimage(
            "gate.example.test",
            "owner@example.com",
            "dev-race",
            "dev-k1",
            &pair_opts.challenge,
        )
        .unwrap();
        store
            .enroll_device(
                &PairingCompleteRequest {
                    device_id: "dev-race".to_string(),
                    key_id: "dev-k1".to_string(),
                    public_key_x963_b64: device_pub_b64,
                    challenge: pair_opts.challenge,
                    challenge_signature_der_b64: STANDARD
                        .encode(device_kp.sign(&rng, pair_pre.as_bytes()).unwrap().as_ref()),
                    passkey_credential_id: None,
                    apns_token: None,
                    apns_environment: None,
                    fcm_token: None,
                    locale: None,
                    simulated: false,
                },
                "owner@example.com",
                now,
            )
            .unwrap();

        // Register initial step-up key su-k1.
        let reg1_ch = store
            .issue_step_up_key_challenge(
                &StepUpKeyChallengeRequest {
                    device_id: "dev-race".to_string(),
                },
                &owner_peer,
                now,
            )
            .unwrap();
        let reg1_dev_pre = canonical_step_up_key_register_device_preimage(
            "gate.example.test",
            "dev-race",
            "dev-k1",
            "su-k1",
            &su1_pub_b64,
            &reg1_ch.challenge,
            "initial",
            &signed_at,
        )
        .unwrap();
        let reg1_pop_pre = canonical_step_up_key_pop_preimage(
            "gate.example.test",
            "dev-race",
            "su-k1",
            &su1_pub_b64,
            &reg1_ch.challenge,
            &signed_at,
        )
        .unwrap();
        store
            .register_step_up_key(
                &RegisterStepUpKeyRequest {
                    rp_id: "gate.example.test".to_string(),
                    device_id: "dev-race".to_string(),
                    key_id: "dev-k1".to_string(),
                    step_up_key_id: "su-k1".to_string(),
                    step_up_public_key_x963_b64: su1_pub_b64,
                    challenge: reg1_ch.challenge,
                    rotation_reason: Some(StepUpKeyRotationReason::Initial),
                    signed_at: signed_at.clone(),
                    device_signature_der_b64: STANDARD.encode(
                        device_kp
                            .sign(&rng, reg1_dev_pre.as_bytes())
                            .unwrap()
                            .as_ref(),
                    ),
                    step_up_pop_signature_der_b64: STANDARD
                        .encode(su1_kp.sign(&rng, reg1_pop_pre.as_bytes()).unwrap().as_ref()),
                    previous_step_up_signature_der_b64: None,
                },
                &owner_peer,
                now,
            )
            .unwrap();

        // Issue downgrade challenge bound to su-k1.
        let down_ch = store
            .issue_tier_override_step_up_challenge(
                &crate::types::TierOverrideStepUpChallengeRequest {
                    device_id: "dev-race".to_string(),
                    action_binding: TierOverrideActionBinding {
                        change_id: "chg-race-1".to_string(),
                        category: "merge".to_string(),
                        target: "green".to_string(),
                    },
                },
                &owner_peer,
                now,
            )
            .unwrap();
        assert_eq!(down_ch.step_up_key_id, "su-k1");

        // Pre-build voluntary rotation request to su-k2 (to be committed mid-request).
        let reg2_ch = store
            .issue_step_up_key_challenge(
                &StepUpKeyChallengeRequest {
                    device_id: "dev-race".to_string(),
                },
                &owner_peer,
                now,
            )
            .unwrap();
        let reg2_dev_pre = canonical_step_up_key_register_device_preimage(
            "gate.example.test",
            "dev-race",
            "dev-k1",
            "su-k2",
            &su2_pub_b64,
            &reg2_ch.challenge,
            "voluntary",
            &signed_at,
        )
        .unwrap();
        let reg2_pop_pre = canonical_step_up_key_pop_preimage(
            "gate.example.test",
            "dev-race",
            "su-k2",
            &su2_pub_b64,
            &reg2_ch.challenge,
            &signed_at,
        )
        .unwrap();
        let reg2_prev_pre = canonical_step_up_key_rotate_prev_preimage(
            "gate.example.test",
            "dev-race",
            "su-k1",
            "su-k2",
            &su2_pub_b64,
            &reg2_ch.challenge,
            &signed_at,
        )
        .unwrap();
        let rotate_req = RegisterStepUpKeyRequest {
            rp_id: "gate.example.test".to_string(),
            device_id: "dev-race".to_string(),
            key_id: "dev-k1".to_string(),
            step_up_key_id: "su-k2".to_string(),
            step_up_public_key_x963_b64: su2_pub_b64,
            challenge: reg2_ch.challenge,
            rotation_reason: Some(StepUpKeyRotationReason::Voluntary),
            signed_at: signed_at.clone(),
            device_signature_der_b64: STANDARD.encode(
                device_kp
                    .sign(&rng, reg2_dev_pre.as_bytes())
                    .unwrap()
                    .as_ref(),
            ),
            step_up_pop_signature_der_b64: STANDARD
                .encode(su2_kp.sign(&rng, reg2_pop_pre.as_bytes()).unwrap().as_ref()),
            previous_step_up_signature_der_b64: Some(
                STANDARD.encode(
                    su1_kp
                        .sign(&rng, reg2_prev_pre.as_bytes())
                        .unwrap()
                        .as_ref(),
                ),
            ),
        };

        // Deterministic interleaving: TierOverrideControl rotates su-k1 -> su-k2 AFTER
        // update_tier_override took its entry snapshot of `device` and RIGHT BEFORE calling
        // authorize_downgrade (verify_inline_device_key_step_up).
        struct InterleavingControl {
            store: GateStore,
            rotate_req: RegisterStepUpKeyRequest,
            peer: crate::auth::PeerIdentity,
            now: OffsetDateTime,
            rotated_mid_flight: std::sync::atomic::AtomicBool,
        }
        impl TierOverrideControl for InterleavingControl {
            fn status(&self) -> Result<TierOverridesResponse, GateError> {
                unreachable!("unused in test")
            }
            fn apply_override_atomic(
                &self,
                _category: &str,
                _target_tier: TierOverrideLevel,
                _reset_to_default: bool,
                authorize_downgrade: DowngradeAuthorizer<'_>,
                _build_audit: TierOverrideAuditBuilder<'_>,
            ) -> Result<AppliedTierOverride, GateError> {
                let resp = self
                    .store
                    .register_step_up_key(&self.rotate_req, &self.peer, self.now)
                    .expect("mid-flight rotation must succeed");
                assert_eq!(resp.step_up_key_id, "su-k2");
                self.rotated_mid_flight.store(true, Ordering::SeqCst);
                authorize_downgrade(TierOverrideLevel::Orange, TierOverrideLevel::Green)?;
                unreachable!("authorize_downgrade MUST reject stale su-k1 challenge after rotation")
            }
            fn record_override_audit(
                &self,
                _rec: &TierOverrideAuditInput,
            ) -> Result<(), GateError> {
                Ok(())
            }
        }

        let ctrl = Arc::new(InterleavingControl {
            store: store.clone(),
            rotate_req,
            peer: owner_peer.clone(),
            now,
            rotated_mid_flight: std::sync::atomic::AtomicBool::new(false),
        });
        store.set_tier_override_control(ctrl.clone());

        // Build valid downgrade signed with su-k1 (matches entry snapshot!).
        let outer_pre = canonical_tier_override_preimage(
            "gate.example.test",
            "dev-race",
            "dev-k1",
            "chg-race-1",
            "merge",
            "green",
            &signed_at,
        )
        .unwrap();
        let step_up_pre = canonical_tier_override_step_up_preimage(
            "gate.example.test",
            "dev-race",
            "su-k1",
            "chg-race-1",
            "merge",
            "green",
            &down_ch.challenge,
        )
        .unwrap();
        let req = UpdateTierOverrideRequest {
            rp_id: "gate.example.test".to_string(),
            device_id: "dev-race".to_string(),
            key_id: "dev-k1".to_string(),
            change_id: "chg-race-1".to_string(),
            category: "merge".to_string(),
            tier: Some(TierOverrideLevel::Green),
            reset_to_default: false,
            signed_at,
            signature_der_b64: STANDARD
                .encode(device_kp.sign(&rng, outer_pre.as_bytes()).unwrap().as_ref()),
            passkey_assertion: None,
            device_key_step_up: Some(TierOverrideDeviceKeyStepUp {
                challenge: down_ch.challenge.clone(),
                signature_der_b64: STANDARD
                    .encode(su1_kp.sign(&rng, step_up_pre.as_bytes()).unwrap().as_ref()),
            }),
        };

        let err = store
            .update_tier_override(&req, &owner_peer, now)
            .unwrap_err();
        assert!(ctrl.rotated_mid_flight.load(Ordering::SeqCst));
        assert_eq!(err.code, "biometric_step_up_required");
        // Challenge must also have been consumed strictly single-use.
        assert!(!store
            .inner
            .read()
            .unwrap()
            .passkey_challenges
            .contains_key(&down_ch.challenge));
    }
}
