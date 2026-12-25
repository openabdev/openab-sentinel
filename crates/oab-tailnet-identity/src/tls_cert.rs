//! Optional TLS certificate lifecycle and renewal (`tls-cert` feature).
//!
//! Ported from `openabdev/openab-computer/poc/reverse-attach-linux/src/direct_bind.rs`
//! (PR 2 of `openab-sentinel#107`). Default features of `oab-tailnet-identity` remain
//! zero-`rustls`.

use std::fmt;
use std::fs;
use std::io::Write;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use serde_json::Value;

use crate::{CliFn, CLI_TIMEOUT};

/// Default interval between certificate renewal checks (12 hours).
pub const RENEW_EVERY: Duration = Duration::from_secs(12 * 60 * 60);
/// Default retry interval after a failed renewal attempt.
pub const RETRY_EVERY: Duration = Duration::from_secs(30);
/// Renew when the certificate has less than this much validity left. `tailscale cert` returns
/// the unchanged certificate while it still has this validity, so the normal 12-hourly check is
/// not a new Let's Encrypt issuance.
pub const MIN_VALIDITY: &str = "720h";
/// Default safety margin before expiry for treating an existing on-disk certificate as valid
/// without invoking `tailscale cert` (30 days, matching [`MIN_VALIDITY`] = `"720h"`).
///
/// Tailscale issues Let's Encrypt certificates with ~90-day lifetimes and `tailscale cert`
/// leaves a certificate untouched while at least 30 days remain. Reusing the same 30-day
/// threshold gives host-side renewal timers (e.g., a periodic `systemd` timer running with
/// tailscale operator privileges) a wide buffer to rotate certificates before expiry while
/// letting an unprivileged daemon start and run without invoking `tailscale cert` whenever a
/// valid certificate is already present in `cert_dir`.
pub const DEFAULT_RENEW_BEFORE: Duration = Duration::from_secs(30 * 24 * 60 * 60);

pub type TlsHolder = Arc<RwLock<Option<Arc<ServerConfig>>>>;

/// Error returned by TLS certificate loading, validation, staging, publication, or renewal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertError(pub String);

impl CertError {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CertError {}

impl From<String> for CertError {
    fn from(value: String) -> Self {
        Self(value)
    }
}

impl From<&str> for CertError {
    fn from(value: &str) -> Self {
        Self(value.to_string())
    }
}

/// Configuration for certificate storage and renewal scheduling.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertConfig {
    pub dir: PathBuf,
    pub renew_every: Duration,
    pub retry_every: Duration,
    pub min_validity: String,
}

impl CertConfig {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self {
            dir: dir.into(),
            renew_every: RENEW_EVERY,
            retry_every: RETRY_EVERY,
            min_validity: MIN_VALIDITY.to_string(),
        }
    }
}

/// Certificate and private key file paths for a given FQDN.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertPaths {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// `Self.DNSName` without its trailing dot.
pub fn fqdn_from_status(text: &str) -> Result<String, CertError> {
    let v: Value = serde_json::from_str(text)
        .map_err(|e| CertError::new(format!("tailscale status: invalid JSON: {e}")))?;
    let name = v
        .pointer("/Self/DNSName")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_end_matches('.');
    if valid_fqdn(name) {
        Ok(name.to_string())
    } else {
        Err(CertError::new(
            "tailscale status has no usable Self.DNSName",
        ))
    }
}

pub fn fqdn(cli: &CliFn) -> Result<String, CertError> {
    let text = cli(&["status", "--json"], CLI_TIMEOUT).map_err(CertError::new)?;
    fqdn_from_status(&text)
}

/// Dot-separated labels of ASCII letters, digits and hyphens, safe as a file name.
pub fn valid_fqdn(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn pair_paths(base: &Path, fqdn: &str) -> CertPaths {
    CertPaths {
        cert: base.join(format!("{fqdn}.crt")),
        key: base.join(format!("{fqdn}.key")),
    }
}

fn resolve_current_dir(dir: &Path) -> Option<PathBuf> {
    let target = fs::read_link(dir.join("current")).ok()?;
    let resolved = if target.is_absolute() {
        target
    } else {
        dir.join(target)
    };
    resolved.is_dir().then_some(resolved)
}

fn selected_generation_name(dir: &Path) -> Option<String> {
    let target = fs::read_link(dir.join("current")).ok()?;
    let is_gen = target
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == "generations");
    if !is_gen {
        return None;
    }
    target.file_name()?.to_str().map(str::to_string)
}

pub fn cert_paths(dir: &Path, fqdn: &str) -> CertPaths {
    match resolve_current_dir(dir) {
        Some(gen_dir) => pair_paths(&gen_dir, fqdn),
        None => pair_paths(dir, fqdn),
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), CertError> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(|e| CertError::new(format!("create {}: {e}", path.display())))?;
    let mode = fs::metadata(path)
        .map_err(|e| CertError::new(format!("stat {}: {e}", path.display())))?
        .permissions()
        .mode();
    if mode & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
            .map_err(|e| CertError::new(format!("chmod {}: {e}", path.display())))?;
    }
    Ok(())
}

fn set_private(path: &Path) -> Result<(), CertError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))
        .map_err(|e| CertError::new(format!("chmod {}: {e}", path.display())))
}

fn path_str(path: &Path) -> Result<&str, CertError> {
    path.to_str()
        .ok_or_else(|| CertError::new("non-UTF-8 path"))
}

pub fn load_pem(
    crt: &[u8],
    key: &[u8],
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), CertError> {
    let certs = rustls_pemfile::certs(&mut &crt[..])
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| CertError::new(format!("certificate PEM: {e}")))?;
    if certs.is_empty() {
        return Err(CertError::new("certificate PEM holds no certificate"));
    }
    let key = rustls_pemfile::private_key(&mut &key[..])
        .map_err(|e| CertError::new(format!("key PEM: {e}")))?
        .ok_or_else(|| CertError::new("key PEM holds no private key"))?;
    Ok((certs, key))
}

static GEN_SEQ: AtomicU64 = AtomicU64::new(0);

fn next_generation_name() -> String {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let seq = GEN_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("gen-{millis}-{}-{seq}", std::process::id())
}

fn acquire_cert_lock(dir: &Path) -> Result<fs::File, CertError> {
    let lock_path = dir.join(".renew.lock");
    let file = fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(&lock_path)
        .map_err(|e| CertError::new(format!("open certificate lock: {e}")))?;
    set_private(&lock_path)?;
    let fd = file.as_raw_fd();
    loop {
        let rc = unsafe { libc::flock(fd, libc::LOCK_EX) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        return Err(CertError::new(format!("lock certificate directory: {err}")));
    }
}

fn sync_path(path: &Path, label: &str) -> Result<(), CertError> {
    fs::File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| CertError::new(format!("sync {label}: {e}")))
}

fn write_private_marker(path: &Path, content: &[u8]) -> Result<(), CertError> {
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| CertError::new(format!("write {}: {e}", path.display())))?;
    set_private(path)?;
    file.write_all(content)
        .and_then(|()| file.sync_all())
        .map_err(|e| CertError::new(format!("sync {}: {e}", path.display())))
}

pub fn build_server_config(crt: &[u8], key: &[u8]) -> Result<Arc<ServerConfig>, CertError> {
    let (certs, key) = load_pem(crt, key)?;
    let cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| CertError::new(format!("TLS server config: {e}")))?;
    Ok(Arc::new(cfg))
}

pub fn publish_generation(dir: &Path, gen_name: &str, fqdn: &str) -> Result<(), CertError> {
    let gens_dir = dir.join("generations");
    let gen_dir = gens_dir.join(gen_name);
    let paths = pair_paths(&gen_dir, fqdn);
    sync_path(&paths.cert, "certificate file")?;
    sync_path(&paths.key, "key file")?;
    sync_path(&gen_dir, "generation directory")?;
    sync_path(&gens_dir, "generations directory")?;
    let tmp_link = dir.join(format!(".current.tmp.{gen_name}"));
    let _ = fs::remove_file(&tmp_link);
    let target = Path::new("generations").join(gen_name);
    symlink(&target, &tmp_link)
        .map_err(|e| CertError::new(format!("stage generation symlink: {e}")))?;
    // Ensure `generations/`, `.publish.pending`, and the staged symlink are durable in `dir` before
    // moving `current` onto `generations/<gen_name>`.
    if let Err(e) = sync_path(dir, "certificate directory before rename") {
        let _ = fs::remove_file(&tmp_link);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_link, dir.join("current")) {
        let _ = fs::remove_file(&tmp_link);
        return Err(CertError::new(format!(
            "publish certificate generation: {e}"
        )));
    }
    sync_path(dir, "certificate directory")?;
    Ok(())
}

fn prune_old_generations(dir: &Path, gens_dir: &Path, keep: &str, prev_keep: Option<&str>) {
    let live_keep = selected_generation_name(dir);
    let Ok(entries) = fs::read_dir(gens_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name_str = name.to_str();
        if name_str == Some(keep)
            || (live_keep.is_some() && name_str == live_keep.as_deref())
            || (prev_keep.is_some() && name_str == prev_keep)
        {
            continue;
        }
        let _ = fs::remove_dir_all(entry.path());
    }
}

/// Runs `tailscale cert` under an exclusive cross-process flock into a new `generations/<gen>`
/// directory, validates the staged bytes by constructing a complete `ServerConfig`, persists the
/// files and parent directories via an ordered fsync durability chain (`generations/` creation sync
/// on `dir` -> cert/key files -> generation dir -> `generations/` -> `dir` pre-rename sync -> atomic
/// `current` symlink rename -> `dir` post-rename sync, failing publication on any sync error), and
/// retains an unresolved `.publish.pending` marker across post-rename failures so subsequent renewals
/// never silently short-circuit past a failed durability sync. Prunes older generations only after a
/// successful changed publication while keeping the selected generation and the immediate previous
/// generation so concurrent readers resolving `current` within that one-previous-generation retention
/// window finish cleanly without `ENOENT`.
pub fn issue_or_renew(cli: &CliFn, dir: &Path, fqdn: &str) -> Result<bool, CertError> {
    issue_or_renew_with_publisher(cli, dir, fqdn, MIN_VALIDITY, publish_generation)
}

pub fn issue_or_renew_with_min_validity(
    cli: &CliFn,
    dir: &Path,
    fqdn: &str,
    min_validity: &str,
) -> Result<bool, CertError> {
    issue_or_renew_with_publisher(cli, dir, fqdn, min_validity, publish_generation)
}

fn issue_or_renew_with_publisher<F>(
    cli: &CliFn,
    dir: &Path,
    fqdn: &str,
    min_validity: &str,
    publish: F,
) -> Result<bool, CertError>
where
    F: FnOnce(&Path, &str, &str) -> Result<(), CertError>,
{
    if !valid_fqdn(fqdn) {
        return Err(CertError::new("invalid certificate FQDN"));
    }
    ensure_private_dir(dir)?;
    let _lock = acquire_cert_lock(dir)?;
    let gens_dir = dir.join("generations");
    let gens_dir_created = !gens_dir.exists();
    ensure_private_dir(&gens_dir)?;
    if gens_dir_created {
        sync_path(dir, "certificate directory")?;
    }
    let pending_path = dir.join(".publish.pending");
    let had_pending = pending_path.exists();
    let gen_name = next_generation_name();
    let gen_dir = gens_dir.join(&gen_name);
    ensure_private_dir(&gen_dir)?;
    let stage = pair_paths(&gen_dir, fqdn);
    let prev_gen = selected_generation_name(dir);
    let live_dir = resolve_current_dir(dir);
    let has_current = live_dir.is_some();
    let live = match &live_dir {
        Some(d) => pair_paths(d, fqdn),
        None => pair_paths(dir, fqdn),
    };
    let outcome =
        issue_into(cli, &stage.cert, &stage.key, fqdn, min_validity).and_then(|(crt, key)| {
            let changed = !has_current
                || fs::read(&live.cert).ok().as_deref() != Some(&crt[..])
                || fs::read(&live.key).ok().as_deref() != Some(&key[..]);
            if !changed && !had_pending {
                return Ok(false);
            }
            write_private_marker(&pending_path, gen_name.as_bytes())?;
            publish(dir, &gen_name, fqdn)?;
            Ok(true)
        });
    match outcome {
        Ok(true) => {
            let _ = fs::remove_file(&pending_path);
            prune_old_generations(dir, &gens_dir, &gen_name, prev_gen.as_deref());
            Ok(true)
        }
        Ok(false) => {
            let _ = fs::remove_dir_all(&gen_dir);
            Ok(false)
        }
        Err(e) => {
            let published_this_gen =
                selected_generation_name(dir).as_deref() == Some(gen_name.as_str());
            if !published_this_gen {
                let _ = fs::remove_dir_all(&gen_dir);
                if !had_pending {
                    let _ = fs::remove_file(&pending_path);
                }
            }
            Err(e)
        }
    }
}

fn issue_into(
    cli: &CliFn,
    crt: &Path,
    key: &Path,
    fqdn: &str,
    min_validity: &str,
) -> Result<(Vec<u8>, Vec<u8>), CertError> {
    let _ = fs::remove_file(crt);
    let _ = fs::remove_file(key);
    let crt_s = path_str(crt)?;
    let key_s = path_str(key)?;
    let min_validity_arg = format!("--min-validity={min_validity}");
    cli(
        &[
            "cert",
            "--cert-file",
            crt_s,
            "--key-file",
            key_s,
            min_validity_arg.as_str(),
            fqdn,
        ],
        CLI_TIMEOUT,
    )
    .map_err(|e| CertError::new(format!("tailscale cert: {e}")))?;
    set_private(crt)?;
    set_private(key)?;
    let crt_bytes = fs::read(crt).map_err(|e| CertError::new(format!("read certificate: {e}")))?;
    let key_bytes = fs::read(key).map_err(|e| CertError::new(format!("read key: {e}")))?;
    let _ = build_server_config(&crt_bytes, &key_bytes)?;
    Ok((crt_bytes, key_bytes))
}

/// Maximum attempts for [`load_server_config`] to re-resolve `current` after `ENOENT`
/// during concurrent generation rotation/pruning.
const LOAD_MAX_ATTEMPTS: usize = 3;

pub fn load_server_config(dir: &Path, fqdn: &str) -> Result<Arc<ServerConfig>, CertError> {
    load_server_config_with_hook(dir, fqdn, |_| {})
}

fn load_server_config_with_hook<F>(
    dir: &Path,
    fqdn: &str,
    mut between_reads: F,
) -> Result<Arc<ServerConfig>, CertError>
where
    F: FnMut(usize),
{
    for attempt in 0..LOAD_MAX_ATTEMPTS {
        let paths = cert_paths(dir, fqdn);
        let crt = match fs::read(&paths.cert) {
            Ok(bytes) => bytes,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && attempt + 1 < LOAD_MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(e) => return Err(CertError::new(format!("read certificate: {e}"))),
        };
        between_reads(attempt);
        let key = match fs::read(&paths.key) {
            Ok(bytes) => bytes,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && attempt + 1 < LOAD_MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(e) => return Err(CertError::new(format!("read key: {e}"))),
        };
        return build_server_config(&crt, &key);
    }
    unreachable!("LOAD_MAX_ATTEMPTS >= 1 always returns inside the loop")
}

enum ExistingCertStatus {
    /// Parseable cert+key, currently valid, with remaining lifetime strictly greater than
    /// `renew_before`. No `tailscale cert` invocation is needed.
    Fresh(Arc<ServerConfig>),
    /// Parseable cert+key, currently valid (not expired), but remaining lifetime is within
    /// `renew_before`. Attempt renewal while keeping this cert available in memory.
    ExpiringSoon(Arc<ServerConfig>),
}

fn parse_go_duration_secs(s: &str) -> Option<Duration> {
    let mut rest = s.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total_secs: u64 = 0;
    let mut matched = false;
    while !rest.is_empty() {
        let digit_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        if digit_end == 0 || digit_end == rest.len() {
            return None;
        }
        let value: u64 = rest[..digit_end].parse().ok()?;
        rest = &rest[digit_end..];
        let unit_end = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        let mult = match &rest[..unit_end] {
            "h" => 3600u64,
            "m" => 60u64,
            "s" => 1u64,
            _ => return None,
        };
        total_secs = total_secs.checked_add(value.checked_mul(mult)?)?;
        rest = &rest[unit_end..];
        matched = true;
    }
    matched.then(|| Duration::from_secs(total_secs))
}

/// Parses `min_validity` as a duration for the pre-expiry skip margin.
///
/// Only non-empty integer durations with `h`, `m`, and/or `s` units (for example `"720h"`,
/// `"1h30m"`, or `"60s"`) are supported. Unrecognized values fall back to
/// [`DEFAULT_RENEW_BEFORE`] (30 days) with a warning logged to stderr so the margin never
/// silently shrinks.
fn renew_before_duration(min_validity: &str) -> Duration {
    parse_go_duration_secs(min_validity).unwrap_or_else(|| {
        eprintln!(
            "oab-tailnet-identity: unsupported min_validity {min_validity:?} (only integer h/m/s durations are supported); falling back to DEFAULT_RENEW_BEFORE ({}s)",
            DEFAULT_RENEW_BEFORE.as_secs()
        );
        DEFAULT_RENEW_BEFORE
    })
}

fn parse_der_tlv(input: &[u8]) -> Result<(u8, &[u8], &[u8]), CertError> {
    let (&tag, rest) = input
        .split_first()
        .ok_or_else(|| CertError::new("certificate DER: unexpected EOF reading tag"))?;
    let (&first_len, rest) = rest
        .split_first()
        .ok_or_else(|| CertError::new("certificate DER: unexpected EOF reading length"))?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else if first_len == 0x80 {
        return Err(CertError::new(
            "certificate DER: indefinite length not supported",
        ));
    } else {
        let count = (first_len & 0x7f) as usize;
        if count > std::mem::size_of::<usize>() || rest.len() < count {
            return Err(CertError::new("certificate DER: invalid long-form length"));
        }
        let mut len: usize = 0;
        for &b in &rest[..count] {
            len = len
                .checked_shl(8)
                .and_then(|v| v.checked_add(b as usize))
                .ok_or_else(|| CertError::new("certificate DER: length overflow"))?;
        }
        (len, &rest[count..])
    };
    if rest.len() < len {
        return Err(CertError::new("certificate DER: truncated value"));
    }
    Ok((tag, &rest[..len], &rest[len..]))
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<i64, CertError> {
    let mut val: i64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(CertError::new("certificate DER: invalid digit in time"));
        }
        val = val * 10 + (b - b'0') as i64;
    }
    Ok(val)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: i64, month: i64) -> i64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year(year) => 29,
        2 => 28,
        _ => 0,
    }
}

/// Howard Hinnant's `days_from_civil` algorithm: days since 1970-01-01 (Unix epoch).
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn parse_asn1_time(input: &[u8]) -> Result<(i64, &[u8]), CertError> {
    let (tag, value, rest) = parse_der_tlv(input)?;
    let (year, tail) = match tag {
        // UTCTime: YYMMDDHHMMSSZ (RFC 5280 §4.1.2.5.1)
        0x17 => {
            if value.len() != 13 || value[12] != b'Z' {
                return Err(CertError::new("certificate DER: invalid UTCTime"));
            }
            let yy = parse_ascii_digits(&value[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &value[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if value.len() != 15 || value[14] != b'Z' {
                return Err(CertError::new("certificate DER: invalid GeneralizedTime"));
            }
            let year = parse_ascii_digits(&value[0..4])?;
            (year, &value[4..14])
        }
        _ => {
            return Err(CertError::new(
                "certificate DER: unexpected tag in validity time",
            ));
        }
    };
    let month = parse_ascii_digits(&tail[0..2])?;
    let day = parse_ascii_digits(&tail[2..4])?;
    let hour = parse_ascii_digits(&tail[4..6])?;
    let minute = parse_ascii_digits(&tail[6..8])?;
    let second = parse_ascii_digits(&tail[8..10])?;
    if !(1..=12).contains(&month)
        || !(1..=days_in_month(year, month)).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(CertError::new(
            "certificate DER: out-of-range validity timestamp",
        ));
    }
    let days = days_from_civil(year, month, day);
    let secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(hour * 3600 + minute * 60 + second))
        .ok_or_else(|| CertError::new("certificate DER: timestamp overflow"))?;
    Ok((secs, rest))
}

/// DER encoding of OID 2.5.29.17 (Subject Alternative Name).
const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];

fn parse_tbs_after_validity(der: &[u8]) -> Result<(&[u8], &[u8]), CertError> {
    let (cert_tag, cert_body, _) = parse_der_tlv(der)?;
    if cert_tag != 0x30 {
        return Err(CertError::new("certificate DER: outer SEQUENCE missing"));
    }
    let (tbs_tag, mut tbs, _) = parse_der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return Err(CertError::new(
            "certificate DER: tbsCertificate SEQUENCE missing",
        ));
    }
    // Optional explicit [0] version tag.
    if let Some(&0xa0) = tbs.first() {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer.
    for _ in 0..3 {
        let (_, _, rest) = parse_der_tlv(tbs)?;
        tbs = rest;
    }
    let (val_tag, val_body, rest) = parse_der_tlv(tbs)?;
    if val_tag != 0x30 {
        return Err(CertError::new("certificate DER: validity SEQUENCE missing"));
    }
    Ok((val_body, rest))
}

fn cert_validity_epoch_secs(der: &[u8]) -> Result<(i64, i64), CertError> {
    let (val_body, _) = parse_tbs_after_validity(der)?;
    let (not_before, rest) = parse_asn1_time(val_body)?;
    let (not_after, _) = parse_asn1_time(rest)?;
    Ok((not_before, not_after))
}

fn parse_san_extension_dns_names(extn_value: &[u8]) -> Result<Vec<String>, CertError> {
    let (tag, mut general_names, trailing) = parse_der_tlv(extn_value)?;
    if tag != 0x30 || !trailing.is_empty() {
        return Err(CertError::new(
            "certificate DER: malformed SAN GeneralNames SEQUENCE",
        ));
    }
    let mut dns_names = Vec::new();
    while !general_names.is_empty() {
        let (name_tag, name_val, rest) = parse_der_tlv(general_names)?;
        general_names = rest;
        // [2] IMPLICIT IA5String => dNSName (context-specific primitive tag 0x82).
        if name_tag == 0x82 {
            if !name_val.is_ascii() || name_val.contains(&0) {
                return Err(CertError::new(
                    "certificate DER: invalid ASCII in SAN dNSName",
                ));
            }
            let s = std::str::from_utf8(name_val)
                .map_err(|_| CertError::new("certificate DER: invalid UTF-8 in SAN dNSName"))?;
            dns_names.push(s.to_string());
        }
    }
    Ok(dns_names)
}

/// Extracts `dNSName` entries from the leaf certificate's X.509v3 Subject Alternative Name
/// extension (OID 2.5.29.17). Fails closed when the extension is absent, duplicated, or malformed.
fn cert_dns_sans(der: &[u8]) -> Result<Vec<String>, CertError> {
    let (_, mut rest) = parse_tbs_after_validity(der)?;
    // Skip subject and subjectPublicKeyInfo.
    for _ in 0..2 {
        let (_, _, next) = parse_der_tlv(rest)?;
        rest = next;
    }
    let mut extensions_body = None;
    while !rest.is_empty() {
        let (tag, value, next) = parse_der_tlv(rest)?;
        rest = next;
        match tag {
            // Optional issuerUniqueID [1] / subjectUniqueID [2].
            0x81 | 0x82 => continue,
            // Optional extensions [3] EXPLICIT Extensions.
            0xa3 => {
                extensions_body = Some(value);
                break;
            }
            _ => {
                return Err(CertError::new(
                    "certificate DER: unexpected field in tbsCertificate",
                ));
            }
        }
    }
    let Some(ext_wrapper) = extensions_body else {
        return Err(CertError::new(
            "certificate has no Subject Alternative Name extension",
        ));
    };
    let (ext_seq_tag, mut ext_seq, trailing) = parse_der_tlv(ext_wrapper)?;
    if ext_seq_tag != 0x30 || !trailing.is_empty() {
        return Err(CertError::new(
            "certificate DER: malformed extensions SEQUENCE",
        ));
    }
    let mut found_sans = None;
    while !ext_seq.is_empty() {
        let (item_tag, mut item, next) = parse_der_tlv(ext_seq)?;
        ext_seq = next;
        if item_tag != 0x30 {
            return Err(CertError::new(
                "certificate DER: malformed extension SEQUENCE",
            ));
        }
        let (oid_tag, oid_bytes, after_oid) = parse_der_tlv(item)?;
        if oid_tag != 0x06 {
            return Err(CertError::new("certificate DER: extension OID missing"));
        }
        item = after_oid;
        // Optional critical BOOLEAN DEFAULT FALSE (DER: 1 byte, 0x00 or 0xFF).
        if let Some(&0x01) = item.first() {
            let (_, crit_val, after_crit) = parse_der_tlv(item)?;
            if crit_val.len() != 1 || !matches!(crit_val[0], 0x00 | 0xff) {
                return Err(CertError::new(
                    "certificate DER: invalid extension critical BOOLEAN",
                ));
            }
            item = after_crit;
        }
        let (val_tag, val_bytes, item_trailing) = parse_der_tlv(item)?;
        if val_tag != 0x04 || !item_trailing.is_empty() {
            return Err(CertError::new(
                "certificate DER: extension extnValue OCTET STRING missing",
            ));
        }
        if oid_bytes == OID_SUBJECT_ALT_NAME {
            if found_sans.is_some() {
                return Err(CertError::new("certificate DER: duplicate SAN extension"));
            }
            found_sans = Some(parse_san_extension_dns_names(val_bytes)?);
        }
    }
    found_sans
        .ok_or_else(|| CertError::new("certificate has no Subject Alternative Name extension"))
}

/// Matches `fqdn` against extracted DNS SAN entries using case-insensitive ASCII exact
/// comparison, ignoring an optional trailing dot on either side.
///
/// Wildcard SANs are intentionally not accepted (fail-closed) because Tailscale issues exact-host
/// certificates.
fn dns_san_matches_fqdn(dns_names: &[String], fqdn: &str) -> bool {
    let target = fqdn.strip_suffix('.').unwrap_or(fqdn);
    if target.is_empty() {
        return false;
    }
    dns_names.iter().any(|san| {
        let candidate = san.strip_suffix('.').unwrap_or(san);
        !candidate.is_empty() && candidate.eq_ignore_ascii_case(target)
    })
}

fn inspect_existing_cert(
    dir: &Path,
    fqdn: &str,
    now_secs: i64,
    renew_before: Duration,
) -> Result<ExistingCertStatus, CertError> {
    for attempt in 0..LOAD_MAX_ATTEMPTS {
        let paths = cert_paths(dir, fqdn);
        let crt = match fs::read(&paths.cert) {
            Ok(bytes) => bytes,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && attempt + 1 < LOAD_MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(e) => return Err(CertError::new(format!("read certificate: {e}"))),
        };
        let key = match fs::read(&paths.key) {
            Ok(bytes) => bytes,
            Err(e)
                if e.kind() == std::io::ErrorKind::NotFound && attempt + 1 < LOAD_MAX_ATTEMPTS =>
            {
                continue;
            }
            Err(e) => return Err(CertError::new(format!("read key: {e}"))),
        };
        let (certs, key_der) = load_pem(&crt, &key)?;
        let (not_before, not_after) = cert_validity_epoch_secs(certs[0].as_ref())?;
        if now_secs < not_before {
            return Err(CertError::new("certificate is not yet valid"));
        }
        if now_secs >= not_after {
            return Err(CertError::new("certificate is expired"));
        }
        let dns_sans = cert_dns_sans(certs[0].as_ref())?;
        if !dns_san_matches_fqdn(&dns_sans, fqdn) {
            return Err(CertError::new(format!(
                "certificate SAN DNS names do not match {fqdn}"
            )));
        }
        let cfg = ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(certs, key_der)
            .map_err(|e| CertError::new(format!("TLS server config: {e}")))?;
        let cfg = Arc::new(cfg);
        let remaining_secs = not_after.saturating_sub(now_secs) as u64;
        if remaining_secs > renew_before.as_secs() {
            return Ok(ExistingCertStatus::Fresh(cfg));
        }
        return Ok(ExistingCertStatus::ExpiringSoon(cfg));
    }
    unreachable!("LOAD_MAX_ATTEMPTS >= 1 always returns inside the loop")
}

pub fn renew_once(
    cli: &CliFn,
    dir: &Path,
    cached_fqdn: &mut Option<String>,
    holder: &TlsHolder,
) -> Result<bool, CertError> {
    renew_once_with_config(cli, &CertConfig::new(dir), cached_fqdn, holder)
}

/// Re-resolves `Self.DNSName` on every renewal so a Tailscale machine rename takes effect on
/// the next check (falling back to `cached_fqdn` only if `tailscale status --json` transiently
/// fails).
///
/// Before invoking `tailscale cert`, inspects the existing on-disk certificate pair for the
/// resolved hostname. If a parseable, matching cert+key pair is already present, not expired,
/// and has strictly more than `renew_before` validity remaining (derived from
/// `config.min_validity`, defaulting to [`DEFAULT_RENEW_BEFORE`] = 30 days), `tailscale cert`
/// is **skipped**, the verified on-disk certificate is installed into `holder` (overwriting any
/// previous entry so timer-rotated certificates take effect without restarting), and `Ok(false)`
/// is returned. Only integer `h`/`m`/`s` durations are supported in `config.min_validity`;
/// unrecognized values log a warning and fall back to [`DEFAULT_RENEW_BEFORE`].
///
/// If the on-disk pair is missing, unparseable, not yet valid, expired, or within the safety
/// margin, `tailscale cert` is invoked. On renewal failure, returns `Err` (fail-closed) without
/// installing an expired or invalid certificate into `holder`; an already-loaded or still-valid
/// expiring-soon certificate remains available in `holder`.
pub fn renew_once_with_config(
    cli: &CliFn,
    config: &CertConfig,
    cached_fqdn: &mut Option<String>,
    holder: &TlsHolder,
) -> Result<bool, CertError> {
    let name = match fqdn(cli) {
        Ok(name) => {
            *cached_fqdn = Some(name.clone());
            name
        }
        Err(e) => match cached_fqdn.clone() {
            Some(existing) => existing,
            None => return Err(e),
        },
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CertError::new("system clock is before UNIX_EPOCH"))?
        .as_secs() as i64;
    let renew_before = renew_before_duration(&config.min_validity);

    match inspect_existing_cert(&config.dir, &name, now_secs, renew_before) {
        Ok(ExistingCertStatus::Fresh(existing_cfg)) => {
            let mut slot = holder.write().unwrap_or_else(|p| p.into_inner());
            *slot = Some(existing_cfg);
            return Ok(false);
        }
        Ok(ExistingCertStatus::ExpiringSoon(existing_cfg)) => {
            let mut slot = holder.write().unwrap_or_else(|p| p.into_inner());
            *slot = Some(existing_cfg);
        }
        Err(_) => {
            // Missing, unparseable, not yet valid, or expired: do not install into `holder`;
            // invoke `tailscale cert` below and fail closed on error.
        }
    }

    let changed = issue_or_renew_with_min_validity(cli, &config.dir, &name, &config.min_validity)?;
    let cfg = load_server_config(&config.dir, &name)?;
    let mut slot = holder.write().unwrap_or_else(|p| p.into_inner());
    if changed || slot.is_none() {
        *slot = Some(cfg);
    }
    Ok(changed)
}

/// Renew at startup and then twice a day. Failures keep the installed identity and retry sooner.
pub fn spawn_renewal(holder: TlsHolder, cli: Arc<CliFn>, dir: PathBuf) -> thread::JoinHandle<()> {
    spawn_renewal_with_config(holder, cli, CertConfig::new(dir))
}

/// Renew at startup and then on `config.renew_every`. Failures keep the installed identity and
/// retry after `config.retry_every`.
pub fn spawn_renewal_with_config(
    holder: TlsHolder,
    cli: Arc<CliFn>,
    config: CertConfig,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let mut cached_fqdn = None;
        loop {
            let wait = match renew_once_with_config(&*cli, &config, &mut cached_fqdn, &holder) {
                Ok(true) => {
                    eprintln!("oab-tailnet-identity: certificate installed or renewed");
                    config.renew_every
                }
                Ok(false) => config.renew_every,
                Err(e) => {
                    eprintln!("oab-tailnet-identity: certificate not updated: {e}");
                    config.retry_every
                }
            };
            thread::sleep(wait);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATUS: &str = r#"{"Self":{"DNSName":"node.example.ts.net."}}"#;

    fn self_signed_pem(name: &str) -> (Vec<u8>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec![name.to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (
            pem_block("CERTIFICATE", cert.der()),
            pem_block("PRIVATE KEY", &key.serialize_der()),
        )
    }

    fn self_signed_pem_days_from_now(
        name: &str,
        start_offset_days: i64,
        end_offset_days: i64,
    ) -> (Vec<u8>, Vec<u8>) {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let to_ymd = |epoch_secs: i64| -> (i32, u8, u8) {
            let z = epoch_secs.div_euclid(86_400) + 719_468;
            let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
            let doe = z - era * 146_097;
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let year = y + if m <= 2 { 1 } else { 0 };
            (year as i32, m as u8, d as u8)
        };
        let (sy, sm, sd) = to_ymd(now_secs + start_offset_days * 86_400);
        let (ey, em, ed) = to_ymd(now_secs + end_offset_days * 86_400);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.not_before = rcgen::date_time_ymd(sy, sm, sd);
        params.not_after = rcgen::date_time_ymd(ey, em, ed);
        let cert = params.self_signed(&key).unwrap();
        (
            pem_block("CERTIFICATE", cert.der()),
            pem_block("PRIVATE KEY", &key.serialize_der()),
        )
    }

    fn pem_block(label: &str, der: &[u8]) -> Vec<u8> {
        use base64::Engine;
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            base64::engine::general_purpose::STANDARD.encode(der)
        )
        .into_bytes()
    }

    fn write_pem_cli(
        pem: (Vec<u8>, Vec<u8>),
    ) -> impl Fn(&[&str], Duration) -> Result<String, String> + Send + Sync {
        move |args: &[&str], _: Duration| {
            let crt = Path::new(args[2]);
            let key = Path::new(args[4]);
            fs::write(crt, &pem.0).unwrap();
            fs::write(key, &pem.1).unwrap();
            Ok(String::new())
        }
    }

    #[test]
    fn fqdn_is_validated_before_it_becomes_a_file_name() {
        assert_eq!(fqdn_from_status(STATUS), Ok("node.example.ts.net".into()));
        assert!(fqdn_from_status(r#"{"Self":{"DNSName":"../etc/passwd"}}"#).is_err());
        assert!(fqdn_from_status(r#"{"Self":{"DNSName":""}}"#).is_err());
        assert!(valid_fqdn("node-1.example.ts.net"));
        assert!(!valid_fqdn("bad/name.ts.net"));
        assert!(!valid_fqdn(""));
    }

    #[test]
    fn load_pem_rejects_empty_and_invalid_inputs() {
        assert!(load_pem(b"", b"").is_err());
        assert!(load_pem(b"not a pem", b"not a key").is_err());
        let (crt, key) = self_signed_pem("node.example.ts.net");
        assert!(load_pem(&crt, b"").is_err());
        assert!(load_pem(b"", &key).is_err());
        let (certs, _key) = load_pem(&crt, &key).unwrap();
        assert_eq!(certs.len(), 1);
    }

    #[test]
    fn cert_issue_installs_private_files_and_failed_reissue_keeps_live_pair() {
        let root = std::env::temp_dir().join(format!("oab-tid-cert-test-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let pem = self_signed_pem("node.example.ts.net");
        let cli = write_pem_cli(pem);
        let fqdn = "node.example.ts.net";
        assert_eq!(issue_or_renew(&cli, &dir, fqdn), Ok(true));
        let paths = cert_paths(&dir, fqdn);
        let gens_dir = dir.join("generations");
        let gen1 = fs::read_link(dir.join("current")).unwrap();
        for path in [&dir, &gens_dir, &dir.join(&gen1), &paths.cert, &paths.key] {
            let mode = fs::metadata(path).unwrap().permissions().mode() & 0o777;
            if path == &paths.cert || path == &paths.key {
                assert_eq!(mode, 0o600);
            } else {
                assert_eq!(mode, 0o700);
            }
        }
        assert_eq!(issue_or_renew(&cli, &dir, fqdn), Ok(false));
        assert_eq!(fs::read_link(dir.join("current")).unwrap(), gen1);
        let before = fs::read(&paths.cert).unwrap();
        let bad = |_: &[&str], _: Duration| -> Result<String, String> { Err("boom".into()) };
        assert!(issue_or_renew(&bad, &dir, fqdn).is_err());
        assert_eq!(fs::read_link(dir.join("current")).unwrap(), gen1);
        assert_eq!(fs::read(&paths.cert).unwrap(), before);
        let _ = load_server_config(&dir, fqdn).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_keeps_existing_live_cert_on_failure() {
        let root = std::env::temp_dir().join(format!("oab-tid-renew-once-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let pem = self_signed_pem_days_from_now("node.example.ts.net", -1, 10);
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;

        let ok_cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(STATUS.to_string());
            }
            let crt = Path::new(args[2]);
            let key = Path::new(args[4]);
            fs::write(crt, &pem.0).unwrap();
            fs::write(key, &pem.1).unwrap();
            Ok(String::new())
        };
        assert_eq!(
            renew_once(&ok_cli, &dir, &mut cached_fqdn, &holder),
            Ok(true)
        );
        let installed = holder.read().unwrap().clone().expect("live cert installed");

        let failing_cli = |_: &[&str], _: Duration| -> Result<String, String> {
            Err("tailscale cert failed".into())
        };
        assert!(renew_once(&failing_cli, &dir, &mut cached_fqdn, &holder).is_err());
        let still_live = holder
            .read()
            .unwrap()
            .clone()
            .expect("live cert must remain installed");
        // Disk pair is valid (expiring soon), so holder stays populated with no empty gap.
        let _ = (installed, still_live);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn mismatched_cert_and_key_keeps_previous_generation_selected_and_loadable() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-mismatch-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);
        // Both halves parse independently as PEM, but cert2 does not match key1.
        assert!(load_pem(&pem2.0, &pem1.1).is_ok());

        let cli1 = write_pem_cli(pem1.clone());
        assert_eq!(issue_or_renew(&cli1, &dir, fqdn), Ok(true));
        let gen1 = fs::read_link(dir.join("current")).unwrap();

        let cli_mismatch = write_pem_cli((pem2.0, pem1.1));
        assert!(issue_or_renew(&cli_mismatch, &dir, fqdn).is_err());
        assert_eq!(fs::read_link(dir.join("current")).unwrap(), gen1);
        let paths = cert_paths(&dir, fqdn);
        assert_eq!(fs::read(&paths.cert).unwrap(), pem1.0);
        let gens: Vec<_> = fs::read_dir(dir.join("generations"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(gens.len(), 1);
        assert!(paths.cert.starts_with(dir.join(&gen1)));
        assert!(paths.key.starts_with(dir.join(&gen1)));
        let _ = load_server_config(&dir, fqdn).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn publication_failure_keeps_previous_generation_selected_and_loadable() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-pubfail-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);

        let cli1 = write_pem_cli(pem1.clone());
        assert_eq!(issue_or_renew(&cli1, &dir, fqdn), Ok(true));
        let gen1 = fs::read_link(dir.join("current")).unwrap();

        let cli2 = write_pem_cli(pem2);
        let err = issue_or_renew_with_publisher(&cli2, &dir, fqdn, MIN_VALIDITY, |_, _, _| {
            Err(CertError::new("simulated publish error"))
        })
        .unwrap_err();
        assert!(err.as_str().contains("simulated publish error"));
        assert_eq!(fs::read_link(dir.join("current")).unwrap(), gen1);
        let paths = cert_paths(&dir, fqdn);
        assert_eq!(fs::read(&paths.cert).unwrap(), pem1.0);
        let gens: Vec<_> = fs::read_dir(dir.join("generations"))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(gens.len(), 1);
        let _ = load_server_config(&dir, fqdn).unwrap();

        // Also confirm real publish_generation cleans its temp symlink on rename failure.
        let blocked = root.join("blocked");
        let blocked_gen = blocked.join("generations").join("gen-test");
        ensure_private_dir(&blocked_gen).unwrap();
        let bpaths = pair_paths(&blocked_gen, fqdn);
        fs::write(bpaths.cert, &pem1.0).unwrap();
        fs::write(bpaths.key, &pem1.1).unwrap();
        ensure_private_dir(&blocked.join("current")).unwrap();
        fs::write(blocked.join("current/nonempty"), b"x").unwrap();
        assert!(publish_generation(&blocked, "gen-test", fqdn).is_err());
        assert!(!blocked.join(".current.tmp.gen-test").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn concurrent_publish_prune_never_deletes_selected_generation() {
        let root = std::env::temp_dir().join(format!(
            "oab-tid-cert-concurrent-prune-{}",
            std::process::id()
        ));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);

        // Part 1: Deterministic A/B interleaving where writer A pauses after publishing genA,
        // writer B publishes genB and prunes, then A resumes and calls prune_old_generations(..., genA).
        let gens_dir = dir.join("generations");
        let gen_0 = "gen-0".to_string();
        let gen_a = "gen-a".to_string();
        let gen_b = "gen-b".to_string();
        ensure_private_dir(&gens_dir.join(&gen_0)).unwrap();
        ensure_private_dir(&gens_dir.join(&gen_a)).unwrap();
        ensure_private_dir(&gens_dir.join(&gen_b)).unwrap();
        let z = pair_paths(&gens_dir.join(&gen_0), fqdn);
        let a = pair_paths(&gens_dir.join(&gen_a), fqdn);
        let b = pair_paths(&gens_dir.join(&gen_b), fqdn);
        fs::write(&z.cert, &pem1.0).unwrap();
        fs::write(&z.key, &pem1.1).unwrap();
        fs::write(&a.cert, &pem1.0).unwrap();
        fs::write(&a.key, &pem1.1).unwrap();
        fs::write(&b.cert, &pem2.0).unwrap();
        fs::write(&b.key, &pem2.1).unwrap();

        publish_generation(&dir, &gen_a, fqdn).unwrap();
        publish_generation(&dir, &gen_b, fqdn).unwrap();
        prune_old_generations(&dir, &gens_dir, &gen_b, Some(&gen_a));
        assert!(!gens_dir.join(&gen_0).exists());
        // Paused writer A now runs prune expecting only gen_a to survive.
        prune_old_generations(&dir, &gens_dir, &gen_a, None);
        assert_eq!(selected_generation_name(&dir).as_deref(), Some("gen-b"));
        assert!(gens_dir.join(&gen_b).is_dir());
        let _ = load_server_config(&dir, fqdn).unwrap();
        let live = cert_paths(&dir, fqdn);
        assert_eq!(fs::read(&live.cert).unwrap(), pem2.0);

        // Part 2: Real concurrent issue_or_renew writers under exclusive flock.
        let _ = fs::remove_dir_all(&dir);
        let mut handles = Vec::new();
        for tid in 0..4usize {
            let d = dir.clone();
            let pair_a = pem1.clone();
            let pair_b = pem2.clone();
            handles.push(thread::spawn(move || {
                for step in 0..5usize {
                    let pem = if (tid + step) % 2 == 0 {
                        pair_a.clone()
                    } else {
                        pair_b.clone()
                    };
                    let cli = write_pem_cli(pem);
                    issue_or_renew(&cli, &d, fqdn).unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        assert!(resolve_current_dir(&dir).is_some());
        let remaining_gens = fs::read_dir(dir.join("generations"))
            .unwrap()
            .filter_map(Result::ok)
            .count();
        assert!(
            (1..=2).contains(&remaining_gens),
            "expected <= 2 generations, got {remaining_gens}"
        );
        let _ = load_server_config(&dir, fqdn).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn issue_or_renew_blocks_on_flock_until_holder_releases() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-flock-blocks-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        ensure_private_dir(&dir).unwrap();
        let fqdn = "node.example.ts.net";
        let pem = self_signed_pem(fqdn);

        let guard = acquire_cert_lock(&dir).unwrap();
        let entered = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let entered_clone = Arc::clone(&entered);
        let dir_clone = dir.clone();
        let pem_clone = pem.clone();
        let handle = thread::spawn(move || {
            let cli: Box<CliFn> = Box::new(move |args, _| {
                entered_clone.store(true, Ordering::SeqCst);
                let crt = Path::new(args[2]);
                let key = Path::new(args[4]);
                fs::write(crt, &pem_clone.0).unwrap();
                fs::write(key, &pem_clone.1).unwrap();
                Ok(String::new())
            });
            issue_or_renew(&cli, &dir_clone, fqdn)
        });

        thread::sleep(Duration::from_millis(120));
        assert!(
            !entered.load(Ordering::SeqCst),
            "issue_or_renew must block on flock before invoking tailscale cli"
        );
        drop(guard);
        assert_eq!(handle.join().unwrap(), Ok(true));
        assert!(entered.load(Ordering::SeqCst));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn post_rename_publication_error_does_not_silently_drop_durability_retry() {
        let root = std::env::temp_dir().join(format!(
            "oab-tid-cert-post-rename-retry-{}",
            std::process::id()
        ));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem = self_signed_pem(fqdn);
        let cli = write_pem_cli(pem.clone());

        let err = issue_or_renew_with_publisher(&cli, &dir, fqdn, MIN_VALIDITY, |d, g, f| {
            publish_generation(d, g, f)?;
            Err(CertError::new("injected post-rename directory sync error"))
        })
        .unwrap_err();
        assert!(err.as_str().contains("injected post-rename"));
        let selected_after_fail = selected_generation_name(&dir).unwrap();
        assert!(dir.join(".publish.pending").exists());
        assert!(dir.join("generations").join(&selected_after_fail).is_dir());

        // Subsequent identical-bytes renewal must still retry durability (not silently return Ok(false)).
        let err2 = issue_or_renew_with_publisher(&cli, &dir, fqdn, MIN_VALIDITY, |d, g, f| {
            publish_generation(d, g, f)?;
            Err(CertError::new("still failing sync"))
        })
        .unwrap_err();
        assert!(err2.as_str().contains("still failing"));
        assert!(dir.join(".publish.pending").exists());

        // Once the real publisher succeeds, the retry completes with Ok(true) and clears the marker.
        assert_eq!(issue_or_renew(&cli, &dir, fqdn), Ok(true));
        assert!(!dir.join(".publish.pending").exists());
        // Now an unchanged renewal cleanly short-circuits to Ok(false).
        assert_eq!(issue_or_renew(&cli, &dir, fqdn), Ok(false));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_server_config_reads_one_generation_during_swap() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-swap-read-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);

        let cli1 = write_pem_cli(pem1.clone());
        assert_eq!(issue_or_renew(&cli1, &dir, fqdn), Ok(true));
        let gen1 = selected_generation_name(&dir).unwrap();

        // Stage gen2 cleanly, then swap current + prune between reading crt and reading key.
        let gens_dir = dir.join("generations");
        let gen2 = "gen-2".to_string();
        let gen2_dir = gens_dir.join(&gen2);
        ensure_private_dir(&gen2_dir).unwrap();
        let p2 = pair_paths(&gen2_dir, fqdn);
        fs::write(p2.cert, &pem2.0).unwrap();
        fs::write(p2.key, &pem2.1).unwrap();

        let _ = load_server_config_with_hook(&dir, fqdn, |_| {
            publish_generation(&dir, &gen2, fqdn).unwrap();
            prune_old_generations(&dir, &gens_dir, &gen2, Some(&gen1));
        })
        .unwrap();
        assert_eq!(
            selected_generation_name(&dir).as_deref(),
            Some(gen2.as_str())
        );
        let _ = load_server_config(&dir, fqdn).unwrap();

        // Concurrent reader/writer loop while rotating between distinct cert/key pairs.
        let dir_w = dir.clone();
        let pair_a = pem1.clone();
        let pair_b = pem2.clone();
        let writer = thread::spawn(move || {
            for step in 0..16usize {
                let pem = if step % 2 == 0 {
                    pair_a.clone()
                } else {
                    pair_b.clone()
                };
                let cli = write_pem_cli(pem);
                issue_or_renew(&cli, &dir_w, fqdn).unwrap();
            }
        });
        for _ in 0..40 {
            let _ = load_server_config(&dir, fqdn).unwrap();
        }
        writer.join().unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn dangling_current_falls_back_to_legacy_pair_and_heals_on_renew() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-dangling-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        ensure_private_dir(&dir).unwrap();
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);

        let legacy = pair_paths(&dir, fqdn);
        fs::write(&legacy.cert, &pem1.0).unwrap();
        fs::write(&legacy.key, &pem1.1).unwrap();
        symlink(Path::new("generations/missing"), dir.join("current")).unwrap();

        let _ = load_server_config(&dir, fqdn).unwrap();
        // Identical bytes still heal a dangling `current` symlink into `generations/`.
        let cli1 = write_pem_cli(pem1.clone());
        assert_eq!(issue_or_renew(&cli1, &dir, fqdn), Ok(true));
        let healed_dir_1 = resolve_current_dir(&dir).expect("current healed on identical bytes");
        assert!(healed_dir_1.starts_with(dir.join("generations")));
        let p1 = cert_paths(&dir, fqdn);
        assert!(p1.cert.starts_with(dir.join("generations")));
        assert_eq!(fs::read(&p1.cert).unwrap(), pem1.0);
        assert_eq!(fs::read(&p1.key).unwrap(), pem1.1);
        let _ = load_server_config(&dir, fqdn).unwrap();

        // Changed bytes also publish and update `cert_paths` to the new generation.
        let cli2 = write_pem_cli(pem2.clone());
        assert_eq!(issue_or_renew(&cli2, &dir, fqdn), Ok(true));
        let healed_dir_2 = resolve_current_dir(&dir).expect("current updated on changed bytes");
        assert!(healed_dir_2.starts_with(dir.join("generations")));
        assert_ne!(healed_dir_2, healed_dir_1);
        let p2 = cert_paths(&dir, fqdn);
        assert!(p2.cert.starts_with(dir.join("generations")));
        assert_eq!(fs::read(&p2.cert).unwrap(), pem2.0);
        assert_eq!(fs::read(&p2.key).unwrap(), pem2.1);
        let _ = load_server_config(&dir, fqdn).unwrap();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_loads_existing_pair_after_restart_even_when_cert_fails() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-renew-restart-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem = self_signed_pem_days_from_now(fqdn, -1, 10);
        let install_cli = write_pem_cli(pem);
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        // Simulate process restart: fresh empty TlsHolder and no cached FQDN.
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        let cli = |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(STATUS.to_string());
            }
            Err("tailscale cert temporarily unavailable".into())
        };
        assert!(renew_once(&cli, &dir, &mut cached_fqdn, &holder).is_err());
        assert!(
            holder.read().unwrap().is_some(),
            "empty holder must be populated from existing on-disk pair when issuance fails"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn load_server_config_retries_after_two_rapid_rotations_prune_first_gen() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-cert-two-rotations-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.ts.net";
        let pem1 = self_signed_pem(fqdn);
        let pem2 = self_signed_pem(fqdn);
        let pem3 = self_signed_pem(fqdn);

        let cli1 = write_pem_cli(pem1);
        assert_eq!(issue_or_renew(&cli1, &dir, fqdn), Ok(true));
        let gen1 = selected_generation_name(&dir).unwrap();

        let gens_dir = dir.join("generations");
        let gen2 = "gen-2".to_string();
        let gen3 = "gen-3".to_string();
        let stage_gen = |g: &str, pem: &(Vec<u8>, Vec<u8>)| {
            let gdir = gens_dir.join(g);
            ensure_private_dir(&gdir).unwrap();
            let p = pair_paths(&gdir, fqdn);
            fs::write(p.cert, &pem.0).unwrap();
            fs::write(p.key, &pem.1).unwrap();
        };

        // Between reading gen1's cert and gen1's key, rotate twice and prune gen1 so gen1's key
        // returns ENOENT on attempt 0. The reader must re-resolve `current` and succeed with gen3.
        let mut rotated = false;
        let _ = load_server_config_with_hook(&dir, fqdn, |attempt| {
            if attempt == 0 && !rotated {
                rotated = true;
                stage_gen(&gen2, &pem2);
                publish_generation(&dir, &gen2, fqdn).unwrap();
                prune_old_generations(&dir, &gens_dir, &gen2, Some(&gen1));
                stage_gen(&gen3, &pem3);
                publish_generation(&dir, &gen3, fqdn).unwrap();
                prune_old_generations(&dir, &gens_dir, &gen3, Some(&gen2));
                assert!(!gens_dir.join(&gen1).exists());
            }
        })
        .expect("bounded retry must recover after gen1 is pruned by two rapid rotations");
        assert!(rotated);
        assert_eq!(
            selected_generation_name(&dir).as_deref(),
            Some(gen3.as_str())
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_reresolves_fqdn_after_machine_rename() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-renew-rename-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let old_fqdn = "node.example.ts.net";
        let new_fqdn = "renamed.example.ts.net";
        let pem_old = self_signed_pem(old_fqdn);
        let pem_new = self_signed_pem(new_fqdn);
        let pem_new_expected = pem_new.0.clone();
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;

        let cli_old = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(STATUS.to_string());
            }
            fs::write(Path::new(args[2]), &pem_old.0).unwrap();
            fs::write(Path::new(args[4]), &pem_old.1).unwrap();
            Ok(String::new())
        };
        assert_eq!(
            renew_once(&cli_old, &dir, &mut cached_fqdn, &holder),
            Ok(true)
        );
        assert_eq!(cached_fqdn.as_deref(), Some(old_fqdn));

        let cli_new = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(r#"{"Self":{"DNSName":"renamed.example.ts.net."}}"#.to_string());
            }
            fs::write(Path::new(args[2]), &pem_new.0).unwrap();
            fs::write(Path::new(args[4]), &pem_new.1).unwrap();
            Ok(String::new())
        };
        assert_eq!(
            renew_once(&cli_new, &dir, &mut cached_fqdn, &holder),
            Ok(true)
        );
        assert_eq!(cached_fqdn.as_deref(), Some(new_fqdn));
        let paths = cert_paths(&dir, new_fqdn);
        assert_eq!(fs::read(&paths.cert).unwrap(), pem_new_expected);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_skips_cli_when_existing_cert_is_valid_beyond_margin() {
        let root = std::env::temp_dir().join(format!("oab-tid-skip-valid-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let pem = self_signed_pem_days_from_now(fqdn, -1, 60);
        let install_cli = write_pem_cli(pem);
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert must not be called for a valid cert".into())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert_eq!(renew_once(&cli, &dir, &mut cached_fqdn, &holder), Ok(false));
        assert_eq!(cert_calls.load(Ordering::SeqCst), 0);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_when_existing_cert_is_expired() {
        let root = std::env::temp_dir().join(format!("oab-tid-expired-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let expired_pem = self_signed_pem_days_from_now(fqdn, -90, -2);
        let install_cli = write_pem_cli(expired_pem);
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        // First verify fail-closed: when CLI fails on an expired cert, holder stays empty.
        let fail_calls = Arc::new(AtomicU64::new(0));
        let fail_calls_cli = Arc::clone(&fail_calls);
        let status_fail = status.clone();
        let fail_cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status_fail.clone());
            }
            if args.first() == Some(&"cert") {
                fail_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert failed".into())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert!(renew_once(&fail_cli, &dir, &mut cached_fqdn, &holder).is_err());
        assert_eq!(fail_calls.load(Ordering::SeqCst), 1);
        assert!(
            holder.read().unwrap().is_none(),
            "expired certificate must not be loaded into empty holder"
        );

        // Now verify successful renewal invokes CLI and installs fresh cert.
        let fresh_pem = self_signed_pem_days_from_now(fqdn, -1, 60);
        let ok_calls = Arc::new(AtomicU64::new(0));
        let ok_calls_cli = Arc::clone(&ok_calls);
        let ok_cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                ok_calls_cli.fetch_add(1, Ordering::SeqCst);
                fs::write(Path::new(args[2]), &fresh_pem.0).unwrap();
                fs::write(Path::new(args[4]), &fresh_pem.1).unwrap();
            }
            Ok(String::new())
        };
        assert_eq!(
            renew_once(&ok_cli, &dir, &mut cached_fqdn, &holder),
            Ok(true)
        );
        assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_when_cert_is_missing() {
        let root = std::env::temp_dir().join(format!("oab-tid-missing-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let fresh_pem = self_signed_pem_days_from_now(fqdn, -1, 60);

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
                fs::write(Path::new(args[2]), &fresh_pem.0).unwrap();
                fs::write(Path::new(args[4]), &fresh_pem.1).unwrap();
            }
            Ok(String::new())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert_eq!(renew_once(&cli, &dir, &mut cached_fqdn, &holder), Ok(true));
        assert_eq!(cert_calls.load(Ordering::SeqCst), 1);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_when_cert_is_within_safety_margin() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-within-margin-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        // Valid (not expired yet), but only 15 days left (< 30-day DEFAULT_RENEW_BEFORE).
        let soon_pem = self_signed_pem_days_from_now(fqdn, -1, 15);
        let install_cli = write_pem_cli(soon_pem);
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        let fresh_pem = self_signed_pem_days_from_now(fqdn, -1, 60);
        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
                fs::write(Path::new(args[2]), &fresh_pem.0).unwrap();
                fs::write(Path::new(args[4]), &fresh_pem.1).unwrap();
            }
            Ok(String::new())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert_eq!(renew_once(&cli, &dir, &mut cached_fqdn, &holder), Ok(true));
        assert_eq!(cert_calls.load(Ordering::SeqCst), 1);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    fn served_leaf_cert_der(cfg: &Arc<ServerConfig>, sni: &str, trusted_pems: &[&[u8]]) -> Vec<u8> {
        let mut roots = rustls::RootCertStore::empty();
        for pem in trusted_pems {
            for cert in rustls_pemfile::certs(&mut &pem[..]) {
                roots.add(cert.unwrap()).unwrap();
            }
        }
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder()
                .with_root_certificates(roots)
                .with_no_client_auth(),
        );
        let server_name = rustls::pki_types::ServerName::try_from(sni.to_string()).unwrap();
        let mut client = rustls::ClientConnection::new(client_cfg, server_name).unwrap();
        let mut server = rustls::ServerConnection::new(Arc::clone(cfg)).unwrap();
        let mut buf = Vec::new();
        for _ in 0..8 {
            if client.wants_write() {
                buf.clear();
                client.write_tls(&mut buf).unwrap();
                server.read_tls(&mut &buf[..]).unwrap();
                server.process_new_packets().unwrap();
            }
            if server.wants_write() {
                buf.clear();
                server.write_tls(&mut buf).unwrap();
                client.read_tls(&mut &buf[..]).unwrap();
                client.process_new_packets().unwrap();
            }
            if !client.is_handshaking() && !server.is_handshaking() {
                break;
            }
        }
        client.peer_certificates().unwrap()[0].to_vec()
    }

    #[test]
    fn renew_once_refreshes_holder_when_fresh_cert_rotates_on_disk() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-rotate-fresh-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);

        let pem_a = self_signed_pem_days_from_now(fqdn, -1, 60);
        let pem_b = self_signed_pem_days_from_now(fqdn, -1, 80);
        let expected_b_der = rustls_pemfile::certs(&mut &pem_b.0[..])
            .next()
            .unwrap()
            .unwrap()
            .to_vec();

        let install_a = write_pem_cli(pem_a.clone());
        assert_eq!(issue_or_renew(&install_a, &dir, fqdn), Ok(true));
        let cfg_a = load_server_config(&dir, fqdn).unwrap();
        let holder: TlsHolder = Arc::new(RwLock::new(Some(cfg_a)));

        // Simulate host-side timer rotating a new fresh cert B (>30d margin) into cert_dir.
        let install_b = write_pem_cli(pem_b.clone());
        assert_eq!(issue_or_renew(&install_b, &dir, fqdn), Ok(true));

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert must not be called for fresh rotated cert".into())
        };
        let mut cached_fqdn = None;
        assert_eq!(renew_once(&cli, &dir, &mut cached_fqdn, &holder), Ok(false));
        assert_eq!(cert_calls.load(Ordering::SeqCst), 0);

        let active_cfg = holder.read().unwrap().clone().expect("holder populated");
        let active_der = served_leaf_cert_der(&active_cfg, fqdn, &[&pem_a.0, &pem_b.0]);
        assert_eq!(
            active_der, expected_b_der,
            "holder must switch from cert A to rotated cert B on disk"
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn parse_asn1_time_rejects_impossible_calendar_dates() {
        let utc_tlv = |s: &[u8]| -> Vec<u8> {
            let mut out = vec![0x17, s.len() as u8];
            out.extend_from_slice(s);
            out
        };
        let gen_tlv = |s: &[u8]| -> Vec<u8> {
            let mut out = vec![0x18, s.len() as u8];
            out.extend_from_slice(s);
            out
        };

        assert!(parse_asn1_time(&utc_tlv(b"250231000000Z")).is_err()); // Feb 31
        assert!(parse_asn1_time(&utc_tlv(b"250431000000Z")).is_err()); // Apr 31
        assert!(parse_asn1_time(&utc_tlv(b"250229000000Z")).is_err()); // Feb 29 non-leap year
        assert!(parse_asn1_time(&gen_tlv(b"20250229000000Z")).is_err()); // Feb 29 non-leap gen
        assert!(parse_asn1_time(&utc_tlv(b"240229000000Z")).is_ok()); // Feb 29 leap year
        assert!(parse_asn1_time(&gen_tlv(b"20240229000000Z")).is_ok()); // Feb 29 leap year gen
    }

    #[test]
    fn inspect_existing_cert_exact_margin_boundary_is_expiring_soon() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-exact-margin-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let pem = self_signed_pem_days_from_now(fqdn, -1, 60);
        let install_cli = write_pem_cli(pem.clone());
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        let (certs, _) = load_pem(&pem.0, &pem.1).unwrap();
        let (_, not_after) = cert_validity_epoch_secs(certs[0].as_ref()).unwrap();
        let margin = DEFAULT_RENEW_BEFORE;

        // Exact boundary: remaining == 30d MUST be ExpiringSoon (strict `>` required for Fresh).
        let at_boundary = not_after - margin.as_secs() as i64;
        assert!(matches!(
            inspect_existing_cert(&dir, fqdn, at_boundary, margin),
            Ok(ExistingCertStatus::ExpiringSoon(_))
        ));

        // 1 second more remaining: Fresh.
        let before_boundary = at_boundary - 1;
        assert!(matches!(
            inspect_existing_cert(&dir, fqdn, before_boundary, margin),
            Ok(ExistingCertStatus::Fresh(_))
        ));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_for_not_yet_valid_malformed_and_mismatched_certs() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-negative-cases-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);

        let assert_fails_closed_and_calls_cli = |case: &str, crt: &[u8], key: &[u8]| {
            let dir = root.join(case);
            fs::create_dir_all(&dir).unwrap();
            let paths = pair_paths(&dir, fqdn);
            fs::write(&paths.cert, crt).unwrap();
            fs::write(&paths.key, key).unwrap();

            let cert_calls = Arc::new(AtomicU64::new(0));
            let cert_calls_cli = Arc::clone(&cert_calls);
            let status_c = status.clone();
            let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
                if args == ["status", "--json"] {
                    return Ok(status_c.clone());
                }
                if args.first() == Some(&"cert") {
                    cert_calls_cli.fetch_add(1, Ordering::SeqCst);
                }
                Err("tailscale cert unavailable".into())
            };
            let holder: TlsHolder = Arc::new(RwLock::new(None));
            let mut cached_fqdn = None;
            assert!(
                renew_once(&cli, &dir, &mut cached_fqdn, &holder).is_err(),
                "{case}: must fail closed"
            );
            assert_eq!(
                cert_calls.load(Ordering::SeqCst),
                1,
                "{case}: must invoke CLI"
            );
            assert!(
                holder.read().unwrap().is_none(),
                "{case}: must not load invalid cert into holder"
            );
        };

        // 1. Not-yet-valid cert (starts 10 days in the future)
        let future_pem = self_signed_pem_days_from_now(fqdn, 10, 90);
        assert_fails_closed_and_calls_cli("not-yet-valid", &future_pem.0, &future_pem.1);

        // 2. Malformed PEM
        assert_fails_closed_and_calls_cli("malformed", b"not a pem", b"not a key");

        // 3. Mismatched cert/key pair
        let pem_a = self_signed_pem_days_from_now(fqdn, -1, 60);
        let pem_b = self_signed_pem_days_from_now(fqdn, -1, 60);
        assert_fails_closed_and_calls_cli("mismatched", &pem_a.0, &pem_b.1);

        let _ = fs::remove_dir_all(&root);
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push(len as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn build_synthetic_cert_der_with_san_ext(san_extn_value: &[u8]) -> Vec<u8> {
        let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
        let serial = der_tlv(0x02, &[1]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48]));
        let name = der_tlv(0x30, &[]);
        let validity = der_tlv(
            0x30,
            &[
                der_tlv(0x17, b"250101000000Z"),
                der_tlv(0x17, b"350101000000Z"),
            ]
            .concat(),
        );
        let spki = der_tlv(0x30, &[]);
        let san_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_SUBJECT_ALT_NAME),
                der_tlv(0x04, san_extn_value),
            ]
            .concat(),
        );
        let extensions = der_tlv(0xa3, &der_tlv(0x30, &san_ext));
        let tbs = der_tlv(
            0x30,
            &[
                version,
                serial,
                sig_alg.clone(),
                name.clone(),
                validity,
                name,
                spki,
                extensions,
            ]
            .concat(),
        );
        der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &[0x00])].concat())
    }

    #[test]
    fn dns_san_matches_fqdn_is_case_insensitive_trailing_dot_and_no_wildcards() {
        let sans = vec!["NODE.Example.Invalid.".to_string()];
        assert!(dns_san_matches_fqdn(&sans, "node.example.invalid"));
        assert!(dns_san_matches_fqdn(&sans, "node.example.invalid."));
        assert!(dns_san_matches_fqdn(&sans, "NODE.EXAMPLE.INVALID"));
        assert!(!dns_san_matches_fqdn(&sans, "other.example.invalid"));

        // At most one trailing dot is stripped on either side.
        assert!(!dns_san_matches_fqdn(
            &["node.example.invalid..".to_string()],
            "node.example.invalid"
        ));
        assert!(!dns_san_matches_fqdn(
            &["node.example.invalid...".to_string()],
            "node.example.invalid"
        ));
        assert!(!dns_san_matches_fqdn(
            &["node.example.invalid".to_string()],
            "node.example.invalid.."
        ));
        assert!(!dns_san_matches_fqdn(
            &["node.example.invalid".to_string()],
            "node.example.invalid..."
        ));

        // Wildcards are intentionally rejected (fail-closed).
        let wildcard = vec!["*.example.invalid".to_string()];
        assert!(!dns_san_matches_fqdn(&wildcard, "node.example.invalid"));
    }

    #[test]
    fn renew_once_skips_cli_when_san_matches_case_and_trailing_dot() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-san-case-dot-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let pem = self_signed_pem_days_from_now("NODE.Example.Invalid", -1, 60);
        let install_cli = write_pem_cli(pem);
        assert_eq!(issue_or_renew(&install_cli, &dir, fqdn), Ok(true));

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert must not be called when SAN matches".into())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert_eq!(renew_once(&cli, &dir, &mut cached_fqdn, &holder), Ok(false));
        assert_eq!(cert_calls.load(Ordering::SeqCst), 0);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_when_san_hostname_mismatches() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-san-mismatch-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let wrong_pem = self_signed_pem_days_from_now("other.example.invalid", -1, 60);
        let install_wrong = write_pem_cli(wrong_pem);
        assert_eq!(issue_or_renew(&install_wrong, &dir, fqdn), Ok(true));

        let fail_calls = Arc::new(AtomicU64::new(0));
        let fail_calls_cli = Arc::clone(&fail_calls);
        let status_fail = status.clone();
        let fail_cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status_fail.clone());
            }
            if args.first() == Some(&"cert") {
                fail_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert failed".into())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert!(renew_once(&fail_cli, &dir, &mut cached_fqdn, &holder).is_err());
        assert_eq!(fail_calls.load(Ordering::SeqCst), 1);
        assert!(
            holder.read().unwrap().is_none(),
            "wrong-hostname cert must not be loaded into empty holder"
        );

        let right_pem = self_signed_pem_days_from_now(fqdn, -1, 60);
        let ok_calls = Arc::new(AtomicU64::new(0));
        let ok_calls_cli = Arc::clone(&ok_calls);
        let ok_cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                ok_calls_cli.fetch_add(1, Ordering::SeqCst);
                fs::write(Path::new(args[2]), &right_pem.0).unwrap();
                fs::write(Path::new(args[4]), &right_pem.1).unwrap();
            }
            Ok(String::new())
        };
        assert_eq!(
            renew_once(&ok_cli, &dir, &mut cached_fqdn, &holder),
            Ok(true)
        );
        assert_eq!(ok_calls.load(Ordering::SeqCst), 1);
        assert!(holder.read().unwrap().is_some());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn renew_once_invokes_cli_when_cert_has_no_san_extension() {
        let root = std::env::temp_dir().join(format!("oab-tid-san-missing-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);

        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        let to_ymd = |epoch_secs: i64| -> (i32, u8, u8) {
            let z = epoch_secs.div_euclid(86_400) + 719_468;
            let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
            let doe = z - era * 146_097;
            let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
            let y = yoe + era * 400;
            let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
            let mp = (5 * doy + 2) / 153;
            let d = doy - (153 * mp + 2) / 5 + 1;
            let m = if mp < 10 { mp + 3 } else { mp - 9 };
            let year = y + if m <= 2 { 1 } else { 0 };
            (year as i32, m as u8, d as u8)
        };
        let (sy, sm, sd) = to_ymd(now_secs - 86_400);
        let (ey, em, ed) = to_ymd(now_secs + 60 * 86_400);
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.not_before = rcgen::date_time_ymd(sy, sm, sd);
        params.not_after = rcgen::date_time_ymd(ey, em, ed);
        let cert = params.self_signed(&key).unwrap();
        let no_san_pem = (
            pem_block("CERTIFICATE", cert.der()),
            pem_block("PRIVATE KEY", &key.serialize_der()),
        );
        let install = write_pem_cli(no_san_pem);
        assert_eq!(issue_or_renew(&install, &dir, fqdn), Ok(true));

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert failed".into())
        };
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert!(renew_once(&cli, &dir, &mut cached_fqdn, &holder).is_err());
        assert_eq!(cert_calls.load(Ordering::SeqCst), 1);
        assert!(holder.read().unwrap().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn cert_dns_sans_rejects_malformed_san_extension_der() {
        // Wrong outer tag (not SEQUENCE).
        let wrong_tag = build_synthetic_cert_der_with_san_ext(&der_tlv(0x04, b"bad"));
        assert!(cert_dns_sans(&wrong_tag).is_err());

        // Truncated GeneralNames entry.
        let truncated = build_synthetic_cert_der_with_san_ext(&[0x30, 0x05, 0x82, 0x03, b'a']);
        assert!(cert_dns_sans(&truncated).is_err());

        // Trailing garbage after GeneralNames SEQUENCE.
        let mut with_trailing = der_tlv(0x30, &der_tlv(0x82, b"node.example.invalid"));
        with_trailing.push(0x00);
        let trailing_der = build_synthetic_cert_der_with_san_ext(&with_trailing);
        assert!(cert_dns_sans(&trailing_der).is_err());

        // Valid synthetic SAN parses cleanly.
        let valid = build_synthetic_cert_der_with_san_ext(&der_tlv(
            0x30,
            &der_tlv(0x82, b"node.example.invalid"),
        ));
        assert_eq!(
            cert_dns_sans(&valid).unwrap(),
            vec!["node.example.invalid".to_string()]
        );
    }

    #[test]
    fn cert_dns_sans_rejects_duplicate_san_nul_non_ascii_and_bad_critical_bool() {
        let build_cert_with_extensions = |ext_seq_items: &[Vec<u8>]| -> Vec<u8> {
            let version = der_tlv(0xa0, &der_tlv(0x02, &[2]));
            let serial = der_tlv(0x02, &[1]);
            let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48]));
            let name = der_tlv(0x30, &[]);
            let validity = der_tlv(
                0x30,
                &[
                    der_tlv(0x17, b"250101000000Z"),
                    der_tlv(0x17, b"350101000000Z"),
                ]
                .concat(),
            );
            let spki = der_tlv(0x30, &[]);
            let extensions = der_tlv(0xa3, &der_tlv(0x30, &ext_seq_items.concat()));
            let tbs = der_tlv(
                0x30,
                &[
                    version,
                    serial,
                    sig_alg.clone(),
                    name.clone(),
                    validity,
                    name,
                    spki,
                    extensions,
                ]
                .concat(),
            );
            der_tlv(0x30, &[tbs, sig_alg, der_tlv(0x03, &[0x00])].concat())
        };

        let san_ext_bytes = der_tlv(0x30, &der_tlv(0x82, b"node.example.invalid"));
        let san_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_SUBJECT_ALT_NAME),
                der_tlv(0x04, &san_ext_bytes),
            ]
            .concat(),
        );
        // Duplicate SAN extension must be rejected.
        let dup_cert = build_cert_with_extensions(&[san_ext.clone(), san_ext]);
        assert!(cert_dns_sans(&dup_cert).is_err());

        // dNSName containing NUL byte must be rejected.
        let nul_san = build_synthetic_cert_der_with_san_ext(&der_tlv(
            0x30,
            &der_tlv(0x82, b"node.example.invalid\0evil"),
        ));
        assert!(cert_dns_sans(&nul_san).is_err());

        // dNSName containing non-ASCII bytes must be rejected.
        let non_ascii_san = build_synthetic_cert_der_with_san_ext(&der_tlv(
            0x30,
            &der_tlv(0x82, b"node.ex\xc3\xa4mple.invalid"),
        ));
        assert!(cert_dns_sans(&non_ascii_san).is_err());

        // Invalid DER critical BOOLEAN value (0x01 instead of 0x00/0xFF) must be rejected.
        let bad_crit_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_SUBJECT_ALT_NAME),
                der_tlv(0x01, &[0x01]),
                der_tlv(0x04, &san_ext_bytes),
            ]
            .concat(),
        );
        let bad_crit_cert = build_cert_with_extensions(&[bad_crit_ext]);
        assert!(cert_dns_sans(&bad_crit_cert).is_err());

        // Valid DER critical BOOLEAN (0xFF) is accepted.
        let ok_crit_ext = der_tlv(
            0x30,
            &[
                der_tlv(0x06, OID_SUBJECT_ALT_NAME),
                der_tlv(0x01, &[0xff]),
                der_tlv(0x04, &san_ext_bytes),
            ]
            .concat(),
        );
        let ok_crit_cert = build_cert_with_extensions(&[ok_crit_ext]);
        assert_eq!(
            cert_dns_sans(&ok_crit_cert).unwrap(),
            vec!["node.example.invalid".to_string()]
        );
    }

    #[test]
    fn renew_once_with_config_rejects_wildcard_san_and_invokes_cli() {
        let root =
            std::env::temp_dir().join(format!("oab-tid-san-wildcard-{}", std::process::id()));
        let dir = root.join("certs");
        let _ = fs::remove_dir_all(&root);
        let fqdn = "node.example.invalid";
        let status = format!(r#"{{"Self":{{"DNSName":"{fqdn}."}}}}"#);
        let wildcard_pem = self_signed_pem_days_from_now("*.example.invalid", -1, 60);
        let install = write_pem_cli(wildcard_pem);
        assert_eq!(issue_or_renew(&install, &dir, fqdn), Ok(true));

        let cert_calls = Arc::new(AtomicU64::new(0));
        let cert_calls_cli = Arc::clone(&cert_calls);
        let cli = move |args: &[&str], _: Duration| -> Result<String, String> {
            if args == ["status", "--json"] {
                return Ok(status.clone());
            }
            if args.first() == Some(&"cert") {
                cert_calls_cli.fetch_add(1, Ordering::SeqCst);
            }
            Err("tailscale cert failed".into())
        };
        let config = CertConfig::new(&dir);
        let holder: TlsHolder = Arc::new(RwLock::new(None));
        let mut cached_fqdn = None;
        assert!(renew_once_with_config(&cli, &config, &mut cached_fqdn, &holder).is_err());
        assert_eq!(cert_calls.load(Ordering::SeqCst), 1);
        assert!(
            holder.read().unwrap().is_none(),
            "wildcard SAN cert must not be loaded into empty holder"
        );
        let _ = fs::remove_dir_all(&root);
    }
}
