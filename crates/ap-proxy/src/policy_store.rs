//! The policy file as the pipeline sees it: loaded, validated and reloaded on change.
//!
//! The file's bytes are read on every check and compared with the bytes the snapshot was parsed
//! from. Metadata is not trusted: a rewrite that keeps the length and the mtime still changes the
//! policy. A change triggers a reload. A file that cannot be read or validated drops the snapshot,
//! and every request that needs it gets 503 until a valid file appears.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use ap_core::audit::AutopilotModeChangeRec;
use ap_core::config::{self, AutopilotMaxTier, Config, TierLevel, TierOverrides};
use ap_core::policy::Snapshot;

static TIER_OVERRIDE_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Optional environment variable overriding the persisted tier-override sidecar file path.
///
/// Mirrors `SENTINEL_DEVICE_STORE_PATH` so deployments with a read-only policy directory
/// (e.g. systemd `ProtectSystem=strict`) can store tier overrides inside a writable state directory.
pub const TIER_OVERRIDES_PATH_ENV: &str = "SENTINEL_TIER_OVERRIDES_PATH";

fn tier_overrides_sidecar_path(policy_path: &Path) -> PathBuf {
    let mut os = policy_path.as_os_str().to_os_string();
    os.push(".tier_overrides.json");
    PathBuf::from(os)
}

fn resolve_tier_overrides_path(policy_path: &Path, env_val: Option<&str>) -> PathBuf {
    match env_val.map(str::trim).filter(|s| !s.is_empty()) {
        Some(override_path) => PathBuf::from(override_path),
        None => tier_overrides_sidecar_path(policy_path),
    }
}

/// Loads and strictly validates the persisted tier-override sidecar file (`#460` B5-F7 / B10-T2).
///
/// - Missing file (`ErrorKind::NotFound`): returns `Ok(BTreeMap::new())`.
/// - Any read error, malformed JSON, duplicate key, unknown category, or invalid tier:
///   returns `Err(...)` so callers FAIL CLOSED (consistent with `policy.toml` handling).
fn load_persisted_tier_overrides(path: &Path) -> Result<BTreeMap<String, TierLevel>, String> {
    let bytes = match std::fs::read(path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(format!("failed to read tier overrides sidecar: {err}")),
    };
    if ap_core::policy::parse_json_no_dup_keys(&bytes).is_err() {
        return Err("tier overrides sidecar contains malformed JSON or duplicate keys".to_string());
    }
    let map = serde_json::from_slice::<BTreeMap<String, TierLevel>>(&bytes)
        .map_err(|err| format!("corrupt tier overrides sidecar: {err}"))?;
    for k in map.keys() {
        if !ap_core::config::CANONICAL_TIER_CATEGORIES.contains(&k.as_str()) {
            return Err(format!("unknown category '{k}' in tier overrides sidecar"));
        }
    }
    Ok(map)
}

fn persist_tier_overrides_atomic(
    path: &Path,
    overrides: &BTreeMap<String, TierLevel>,
) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let seq = TIER_OVERRIDE_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".tier_overrides.{}.{}.tmp",
        std::process::id(),
        seq
    ));
    let json = serde_json::to_vec_pretty(overrides).map_err(std::io::Error::other)?;
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)?;
    file.write_all(&json)?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, path)
}

type OverrideReplacedHook = Arc<dyn Fn(AutopilotModeChangeRec) + Send + Sync>;
type PolicyReloadedHook = Arc<dyn Fn(&Loaded) + Send + Sync>;

fn tier_str(tier: AutopilotMaxTier) -> &'static str {
    match tier {
        AutopilotMaxTier::Off => "off",
        AutopilotMaxTier::Green => "green",
        AutopilotMaxTier::Orange => "orange",
    }
}

/// The bytes of the policy file, or `None` when it cannot be read.
fn read_source(path: &Path) -> Option<Arc<[u8]>> {
    std::fs::read(path).ok().map(Arc::from)
}

/// A policy file that loaded and validated, with the exact bytes it was parsed from.
#[derive(Clone)]
pub(crate) struct Loaded {
    source: Arc<[u8]>,
    /// Counts loads of this store: every successful (re)load gets the next number. A held
    /// request records the generation it was admitted under.
    pub(crate) generation: u64,
    pub(crate) cfg: Arc<Config>,
    pub(crate) snap: Arc<Snapshot>,
}

pub(crate) struct PolicyStore {
    path: PathBuf,
    tier_overrides_path: PathBuf,
    persisted_tier_overrides: RwLock<BTreeMap<String, TierLevel>>,
    slot: RwLock<Option<Loaded>>,
    generation: AtomicU64,
    on_override_replaced: RwLock<Option<OverrideReplacedHook>>,
    on_policy_reloaded: RwLock<Vec<PolicyReloadedHook>>,
}

impl PolicyStore {
    /// A store over `path`, seeded with `cfg`, which was parsed from `text`, the bytes read from
    /// that file at startup. The snapshot's source is `text`, not a fresh read of the file, so
    /// the policy in force always matches the bytes it came from.
    pub(crate) fn new(path: PathBuf, cfg: Config, text: &str) -> PolicyStore {
        let env_path = std::env::var(TIER_OVERRIDES_PATH_ENV).ok();
        let tier_overrides_path = resolve_tier_overrides_path(&path, env_path.as_deref());
        Self::new_with_tier_overrides_path(path, tier_overrides_path, cfg, text)
    }

    pub(crate) fn new_with_tier_overrides_path(
        path: PathBuf,
        tier_overrides_path: PathBuf,
        cfg: Config,
        text: &str,
    ) -> PolicyStore {
        let (persisted, loaded) = match load_persisted_tier_overrides(&tier_overrides_path) {
            Ok(persisted) => {
                let mut snap = Snapshot::from_config(&cfg);
                let ok_snap = if persisted.is_empty() {
                    Ok(snap)
                } else {
                    cfg.tier_overrides
                        .clone()
                        .with_overrides_overlay(&persisted)
                        .map(|merged| {
                            snap = snap.with_tier_overrides(merged);
                            snap
                        })
                };
                match ok_snap {
                    Ok(final_snap) => (
                        persisted,
                        Some(Loaded {
                            source: Arc::from(text.as_bytes()),
                            generation: 1,
                            snap: Arc::new(final_snap),
                            cfg: Arc::new(cfg),
                        }),
                    ),
                    Err(_) => (BTreeMap::new(), None),
                }
            }
            Err(_) => (BTreeMap::new(), None),
        };
        PolicyStore {
            path,
            tier_overrides_path,
            persisted_tier_overrides: RwLock::new(persisted),
            slot: RwLock::new(loaded),
            generation: AtomicU64::new(1),
            on_override_replaced: RwLock::new(None),
            on_policy_reloaded: RwLock::new(Vec::new()),
        }
    }

    /// Registers a hook invoked when a disk reload overwrites an active in-memory Autopilot
    /// override to a different mode (`#296`).
    pub(crate) fn set_override_replaced_hook(&self, hook: OverrideReplacedHook) {
        if let Ok(mut guard) = self.on_override_replaced.write() {
            *guard = Some(hook);
        }
    }

    /// Registers a hook invoked whenever a disk reload parses a new valid policy snapshot (`#290`).
    ///
    /// Multiple hooks may be registered and are invoked in registration order.
    pub(crate) fn add_policy_reloaded_hook(&self, hook: PolicyReloadedHook) {
        if let Ok(mut guard) = self.on_policy_reloaded.write() {
            guard.push(hook);
        }
    }

    /// Returns the currently cached in-memory policy snapshot without reading disk.
    pub(crate) fn cached_loaded(&self) -> Option<Loaded> {
        self.slot.read().ok().and_then(|guard| guard.clone())
    }

    /// The policy in force now. `None` means the caller answers 503.
    pub(crate) fn current(&self) -> Option<Loaded> {
        let Some(source) = read_source(&self.path) else {
            self.drop_policy();
            return None;
        };
        let Ok(disk_persisted) = load_persisted_tier_overrides(&self.tier_overrides_path) else {
            self.drop_policy();
            return None;
        };
        let persisted_changed = self
            .persisted_tier_overrides
            .read()
            .map(|g| *g != disk_persisted)
            .unwrap_or(true);
        if !persisted_changed {
            if let Ok(guard) = self.slot.read() {
                if let Some(l) = guard.as_ref() {
                    if l.source == source {
                        return Some(l.clone());
                    }
                }
            }
        }
        if let Ok(mut pg) = self.persisted_tier_overrides.write() {
            *pg = disk_persisted.clone();
        }
        let persisted_overlay = self
            .persisted_tier_overrides
            .read()
            .map(|g| g.clone())
            .unwrap_or_default();
        let loaded = std::str::from_utf8(&source)
            .ok()
            .and_then(|text| config::load(text).ok())
            .map(|cfg| {
                let mut snap = Snapshot::from_config(&cfg);
                if !persisted_overlay.is_empty() {
                    if let Ok(merged) = cfg
                        .tier_overrides
                        .clone()
                        .with_overrides_overlay(&persisted_overlay)
                    {
                        snap = snap.with_tier_overrides(merged);
                    }
                }
                Loaded {
                    source,
                    generation: self.generation.fetch_add(1, Ordering::SeqCst) + 1,
                    snap: Arc::new(snap),
                    cfg: Arc::new(cfg),
                }
            });
        let replaced_rec = match self.slot.write() {
            Ok(mut slot) => {
                let rec = match (slot.as_ref(), loaded.as_ref()) {
                    (Some(prev), Some(next))
                        if prev.snap.autopilot_max_tier() != prev.cfg.autopilot.max_tier
                            && next.snap.autopilot_max_tier() != prev.snap.autopilot_max_tier() =>
                    {
                        Some(AutopilotModeChangeRec {
                            event: "autopilot_override_replaced_by_reload",
                            tailnet_identity: "policy-reload".into(),
                            device_id: "disk".into(),
                            change_id: format!("reload-gen-{}", next.generation),
                            signed_at: sentinel_gate_core::format_rfc3339(
                                time::OffsetDateTime::now_utc(),
                            ),
                            from_mode: tier_str(prev.snap.autopilot_max_tier()),
                            to_mode: tier_str(next.snap.autopilot_max_tier()),
                            policy_generation: next.generation,
                            owner_presence_verified: false,
                        })
                    }
                    _ => None,
                };
                *slot = loaded.clone();
                rec
            }
            Err(_) => return None,
        };
        if let Some(rec) = replaced_rec {
            if let Ok(hook_guard) = self.on_override_replaced.read() {
                if let Some(hook) = hook_guard.as_ref() {
                    hook(rec);
                }
            }
        }
        if let Some(ref next) = loaded {
            let hooks: Vec<PolicyReloadedHook> = self
                .on_policy_reloaded
                .read()
                .map(|guard| guard.clone())
                .unwrap_or_default();
            for hook in hooks {
                hook(next);
            }
        }
        loaded
    }

    /// Updates the in-memory Autopilot `max_tier` immediately without rewriting the policy file.
    ///
    /// Bumps `policy_generation` so any in-flight `auto_approved_pending` task observes the
    /// generation change and cancels cleanly. Returns `(from_tier, to_tier, new_generation)`, or
    /// `None` if no valid policy is currently loaded.
    pub(crate) fn set_autopilot_max_tier(
        &self,
        new_tier: AutopilotMaxTier,
    ) -> Option<(AutopilotMaxTier, AutopilotMaxTier, u64)> {
        // Ensure disk state is fresh first (clears stale snapshot if file disappeared/corrupted).
        let _ = self.current()?;
        let mut slot = self.slot.write().ok()?;
        let cur = slot.as_ref()?;
        let from_tier = cur.snap.autopilot_max_tier();
        let next_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;
        let next_snap = Arc::new(cur.snap.with_autopilot_max_tier(new_tier));
        *slot = Some(Loaded {
            source: Arc::clone(&cur.source),
            generation: next_gen,
            cfg: Arc::clone(&cur.cfg),
            snap: next_snap,
        });
        Some((from_tier, new_tier, next_gen))
    }

    /// Executes fresh disk+sidecar refresh, direction classification, downgrade authorization,
    /// durable-before-effect audit write, atomic sidecar persistence, and live snapshot swap
    /// inside a single critical section (`#460` AC1 + AC3 + Policy Integrity).
    pub(crate) fn apply_tier_override_atomic<FAuth, FAudit, FErr, E>(
        &self,
        category: &str,
        target_tier: TierLevel,
        reset_to_default: bool,
        mut authorize_downgrade: FAuth,
        write_durable_audit: FAudit,
        map_err: FErr,
    ) -> Result<(TierLevel, bool, Loaded), E>
    where
        FAuth: FnMut(TierLevel, TierLevel) -> Result<bool, E>,
        FAudit: FnOnce(TierLevel, TierLevel, bool, u64) -> Result<(), E>,
        FErr: Fn(String) -> E,
    {
        let Some(seeded) = TierOverrides::seeded_default_for(category) else {
            return Err(map_err(format!(
                "unknown tier override category '{category}'"
            )));
        };

        let mut persisted_guard = self
            .persisted_tier_overrides
            .write()
            .map_err(|_| map_err("tier overrides lock poisoned".to_string()))?;
        let mut slot = self
            .slot
            .write()
            .map_err(|_| map_err("policy slot lock poisoned".to_string()))?;

        let Some(source) = read_source(&self.path) else {
            *slot = None;
            return Err(map_err("policy unavailable".to_string()));
        };
        let disk_persisted = match load_persisted_tier_overrides(&self.tier_overrides_path) {
            Ok(p) => p,
            Err(err) => {
                *slot = None;
                return Err(map_err(err));
            }
        };
        *persisted_guard = disk_persisted.clone();

        let cur = match slot.as_ref() {
            Some(existing) if existing.source == source => {
                let merged = existing
                    .cfg
                    .tier_overrides
                    .clone()
                    .with_overrides_overlay(&disk_persisted)
                    .map_err(&map_err)?;
                if existing.snap.tier_overrides() == &merged {
                    existing.clone()
                } else {
                    Loaded {
                        source: Arc::clone(&existing.source),
                        generation: existing.generation,
                        cfg: Arc::clone(&existing.cfg),
                        snap: Arc::new(existing.snap.with_tier_overrides(merged)),
                    }
                }
            }
            _ => {
                let text = std::str::from_utf8(&source)
                    .map_err(|_| map_err("policy file is not valid UTF-8".to_string()))?;
                let cfg = config::load(text)
                    .map_err(|err| map_err(format!("policy file invalid: {err:?}")))?;
                let merged = cfg
                    .tier_overrides
                    .clone()
                    .with_overrides_overlay(&disk_persisted)
                    .map_err(&map_err)?;
                let reloaded = Loaded {
                    source,
                    generation: self.generation.fetch_add(1, Ordering::SeqCst) + 1,
                    snap: Arc::new(Snapshot::from_config(&cfg).with_tier_overrides(merged)),
                    cfg: Arc::new(cfg),
                };
                *slot = Some(reloaded.clone());
                reloaded
            }
        };

        let old_tier = cur.snap.tier_overrides().effective_tier(category);
        let effective_target = if reset_to_default {
            seeded
        } else {
            target_tier
        };

        let biometric_verified = if effective_target < old_tier {
            authorize_downgrade(old_tier, effective_target)?
        } else {
            false
        };

        let mut next_persisted = persisted_guard.clone();
        if reset_to_default {
            if cur.cfg.tier_overrides.effective_tier(category) == seeded {
                next_persisted.remove(category);
            } else {
                next_persisted.insert(category.to_string(), seeded);
            }
        } else {
            next_persisted.insert(category.to_string(), effective_target);
        }

        let effective = cur
            .cfg
            .tier_overrides
            .clone()
            .with_overrides_overlay(&next_persisted)
            .map_err(&map_err)?;

        let next_gen = self.generation.fetch_add(1, Ordering::SeqCst) + 1;

        write_durable_audit(old_tier, effective_target, biometric_verified, next_gen)?;

        persist_tier_overrides_atomic(&self.tier_overrides_path, &next_persisted)
            .map_err(|e| map_err(format!("failed to persist tier overrides: {e}")))?;

        let next_snap = Arc::new(cur.snap.with_tier_overrides(effective));
        let next_loaded = Loaded {
            source: Arc::clone(&cur.source),
            generation: next_gen,
            cfg: Arc::clone(&cur.cfg),
            snap: next_snap,
        };
        *persisted_guard = next_persisted;
        *slot = Some(next_loaded.clone());
        Ok((old_tier, biometric_verified, next_loaded))
    }

    fn drop_policy(&self) {
        if let Ok(mut slot) = self.slot.write() {
            *slot = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ap_core::config::load;
    use ap_core::error::Code;

    const KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    /// A valid policy whose only grant lets `muse` GET under `paths`.
    fn policy(paths: &str) -> String {
        format!(
            "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"{KEY}\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\nmethods = [\"GET\"]\npaths = [\"{paths}\"]\n"
        )
    }

    #[test]
    fn startup_policy_is_not_replaced_by_a_file_changed_before_the_store_is_built() {
        let text_a = policy("/api/v10/channels/");
        let cfg_a = load(&text_a).expect("policy A is valid");
        let path = std::env::temp_dir().join(format!(
            "ap-policy-store-startup-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, &text_a).expect("write policy A");
        // The grant is revoked between the startup parse and the store's construction.
        std::fs::write(&path, policy("/api/v10/other/")).expect("write policy B");
        let store = PolicyStore::new(path.clone(), cfg_a, &text_a);
        let loaded = store.current();
        let _ = std::fs::remove_file(&path);
        let got = loaded.map(|l| {
            l.snap
                .evaluate_verdict("muse", "discord", "GET", "/api/v10/channels/1/messages")
        });
        assert_eq!(got, Some(Err(Code::PolicyDenied)));
    }

    #[test]
    fn set_autopilot_max_tier_updates_in_memory_and_bumps_generation() {
        let text = "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[autopilot]\nmax_tier = \"off\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\ndecision = \"hold\"\nmethods = [\"POST\"]\npath_patterns = [\"/api/v10/channels/*/messages\"]\nautopilot_tiers = [\"green\"]\n";
        let cfg = load(text).expect("valid policy");
        let path = std::env::temp_dir().join(format!(
            "ap-policy-store-autopilot-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, text).expect("write policy");
        let store = PolicyStore::new(path.clone(), cfg, text);

        let before = store.current().expect("loaded");
        assert_eq!(before.snap.autopilot_max_tier(), AutopilotMaxTier::Off);
        assert_eq!(before.generation, 1);
        assert_eq!(before.snap.autopilot_scope().len(), 1);
        assert_eq!(before.snap.autopilot_scope()[0].tiers, vec!["green"]);

        let (from, to, new_gen) = store
            .set_autopilot_max_tier(AutopilotMaxTier::Green)
            .expect("toggle off -> green");
        assert_eq!(from, AutopilotMaxTier::Off);
        assert_eq!(to, AutopilotMaxTier::Green);
        assert_eq!(new_gen, 2);

        let after = store.current().expect("loaded");
        assert_eq!(after.snap.autopilot_max_tier(), AutopilotMaxTier::Green);
        assert_eq!(after.generation, 2);

        // Disk file was NOT modified.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), text);

        // Toggle back green -> off bumps generation again.
        let (from2, to2, gen3) = store
            .set_autopilot_max_tier(AutopilotMaxTier::Off)
            .expect("toggle green -> off");
        assert_eq!(from2, AutopilotMaxTier::Green);
        assert_eq!(to2, AutopilotMaxTier::Off);
        assert_eq!(gen3, 3);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn disk_reload_overwriting_override_emits_hook_record() {
        use std::sync::Mutex;

        let text_off = "version = 1\n[listen]\nproxy = \"127.0.0.1:8443\"\n[passthrough]\npublic_authority = \"gate.example.test\"\n[autopilot]\nmax_tier = \"off\"\n[[identity]]\nname = \"muse\"\ncaller_key_sha256 = \"1111111111111111111111111111111111111111111111111111111111111111\"\n[[route]]\nname = \"discord\"\nhost = \"discord.com\"\nmode = \"passthrough\"\n[[grant]]\nidentity = \"muse\"\nroute = \"discord\"\ndecision = \"hold\"\nmethods = [\"POST\"]\npath_patterns = [\"/api/v10/channels/*/messages\"]\nautopilot_tiers = [\"green\"]\n";
        let text_off_reloaded = format!("{text_off}# reload\n");
        let cfg = load(text_off).expect("valid policy");
        let path = std::env::temp_dir().join(format!(
            "ap-policy-store-reload-hook-{}.toml",
            std::process::id()
        ));
        std::fs::write(&path, text_off).expect("write policy");
        let store = PolicyStore::new(path.clone(), cfg, text_off);

        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        store.set_override_replaced_hook(Arc::new(move |rec| {
            captured_clone.lock().unwrap().push(rec);
        }));

        // Apply in-memory override off -> green.
        store
            .set_autopilot_max_tier(AutopilotMaxTier::Green)
            .expect("override to green");

        // Disk reload reverts mode back to disk value (off).
        std::fs::write(&path, &text_off_reloaded).expect("rewrite policy");
        let reloaded = store.current().expect("reloaded");
        assert_eq!(reloaded.snap.autopilot_max_tier(), AutopilotMaxTier::Off);

        let recs = captured.lock().unwrap();
        assert_eq!(recs.len(), 1);
        assert_eq!(recs[0].event, "autopilot_override_replaced_by_reload");
        assert_eq!(recs[0].from_mode, "green");
        assert_eq!(recs[0].to_mode, "off");
        assert_eq!(recs[0].policy_generation, reloaded.generation);
        assert!(
            !recs[0].signed_at.is_empty(),
            "reload record should carry an RFC3339 server timestamp"
        );
        assert!(
            sentinel_gate_core::parse_rfc3339(&recs[0].signed_at).is_ok(),
            "signed_at should parse as RFC3339: {}",
            recs[0].signed_at
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn resolve_tier_overrides_path_honors_env_override_and_falls_back() {
        let policy = Path::new("/etc/example-sentinel/policy.toml");
        let expected_sidecar =
            PathBuf::from("/etc/example-sentinel/policy.toml.tier_overrides.json");

        assert_eq!(resolve_tier_overrides_path(policy, None), expected_sidecar);
        assert_eq!(
            resolve_tier_overrides_path(policy, Some("")),
            expected_sidecar
        );
        assert_eq!(
            resolve_tier_overrides_path(policy, Some("   \t\n ")),
            expected_sidecar
        );
        assert_eq!(
            resolve_tier_overrides_path(
                policy,
                Some("/var/lib/example-sentinel/tier_overrides.json")
            ),
            PathBuf::from("/var/lib/example-sentinel/tier_overrides.json")
        );
        assert_eq!(
            resolve_tier_overrides_path(
                policy,
                Some("  /var/lib/example-sentinel/tier_overrides.json  ")
            ),
            PathBuf::from("/var/lib/example-sentinel/tier_overrides.json")
        );
    }

    #[test]
    fn policy_store_persists_and_reloads_from_explicit_tier_overrides_path() {
        let policy_text = policy("/api/v10/channels/");
        let cfg = load(&policy_text).expect("valid policy");
        let base_dir = std::env::temp_dir().join(format!(
            "ap-policy-store-override-path-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let policy_dir = base_dir.join("ro-policy");
        let state_dir = base_dir.join("rw-state");
        std::fs::create_dir_all(&policy_dir).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let policy_path = policy_dir.join("policy.toml");
        std::fs::write(&policy_path, &policy_text).unwrap();
        let explicit_sidecar = state_dir.join("tier_overrides.json");
        let default_sidecar = tier_overrides_sidecar_path(&policy_path);

        let store1 = PolicyStore::new_with_tier_overrides_path(
            policy_path.clone(),
            explicit_sidecar.clone(),
            cfg.clone(),
            &policy_text,
        );
        let (old_tier, bio_verified, _) = store1
            .apply_tier_override_atomic(
                "merge",
                TierLevel::Green,
                false,
                |_old, _new| Ok(true),
                |_old, _new, _bio, _gen| Ok(()),
                |msg| msg,
            )
            .expect("apply tier override to explicit path");
        assert_eq!(old_tier, TierLevel::Orange);
        assert!(bio_verified);
        assert!(
            explicit_sidecar.exists(),
            "override must be written to explicit path"
        );
        assert!(
            !default_sidecar.exists(),
            "default sidecar next to policy.toml must not be written"
        );

        // Reload in a fresh PolicyStore pointing at the same explicit path.
        let store2 = PolicyStore::new_with_tier_overrides_path(
            policy_path,
            explicit_sidecar,
            cfg,
            &policy_text,
        );
        let loaded = store2.current().expect("reloaded store");
        assert_eq!(
            loaded
                .snap
                .tier_overrides()
                .effective_map()
                .get("merge")
                .copied(),
            Some(TierLevel::Green)
        );

        let _ = std::fs::remove_dir_all(&base_dir);
    }
}
