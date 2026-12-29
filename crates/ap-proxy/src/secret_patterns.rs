//! Layer 3 known-provider & generic-shape secret pattern detectors (`#515`).
//!
//! ## Baseline Provenance
//! - **gitleaks** default ruleset `v8.21.2` (`config/gitleaks.toml`)
//! - **GitHub Secret Scanning** partner pattern specifications (2025-Q4 / 2026 baseline)
//!
//! ## Explicit Design Rulings (`#515` comments 8174568247 & 8174581629)
//! - **Escalate-only**: all secret detections escalate to `RiskLevel::Red` and emit only
//!   deterministic category names (`credential_*`), NEVER raw matched values.
//! - **JWT (`eyJ...` 3-part base64url)**: **INCLUDED** as `credential_jwt` (`Red`) when the
//!   header and payload both begin with `eyJ` (base64url JSON object `{"`) and the signature
//!   segment is `>= 16` base64url chars. Non-JWT 3-part dotted strings (`v1.2.3`, `a.b.c`) and
//!   unsigned/truncated tokens (`eyJ.short`) do NOT escalate.
//! - **Stripe publishable keys (`pk_live_*`, `pk_test_*`)**: **EXCLUDED** (publishable,
//!   non-secret; pinned as negative controls).
//! - **Doc placeholders (`sk-test`, `sk-1234`, `AKIAIOSFODNN7EXAMPLE`,
//!   `wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY`)**: **EXCLUDED** (pinned as negative controls).
//! - **Generic `xxx_...` / `xxx-...` shapes**: requires an unknown lowercase prefix (`2..=12`
//!   ASCII letters, excluding publishable/test prefixes), tail `>= 24` chars with all three
//!   character classes (lowercase + uppercase + digit), Shannon entropy `>= 3.5` bits/char, and
//!   non-UUID shape so ordinary `snake_case`, `kebab-case`, UUIDs, semver, dates, and Git SHAs
//!   never false-positive.

use sentinel_gate_core::RiskLevel;

/// Scan `text` for known-provider and high-entropy generic-shape secrets.
///
/// Called from `autopilot::scan_text_patterns` alongside the existing PEM/GitHub/AWS-ID/
/// Sentinel/Slack-core checks.
pub(crate) fn scan_secret_patterns(text: &str, push_cat: &mut impl FnMut(&'static str, RiskLevel)) {
    if contains_aws_secret_access_key(text) {
        push_cat("credential_aws_key", RiskLevel::Red);
    }
    if contains_google_api_key(text) || contains_google_oauth_secret(text) {
        push_cat("credential_google_api_key", RiskLevel::Red);
    }
    if contains_openai_bare_sk_token(text) || contains_extended_slack_token(text) {
        push_cat("credential_api_token", RiskLevel::Red);
    }
    if contains_slack_webhook_url(text) {
        push_cat("credential_slack_webhook", RiskLevel::Red);
    }
    if contains_stripe_secret_key(text) {
        push_cat("credential_stripe_key", RiskLevel::Red);
    }
    if contains_gitlab_pat(text) {
        push_cat("credential_gitlab_token", RiskLevel::Red);
    }
    if contains_npm_token(text) {
        push_cat("credential_npm_token", RiskLevel::Red);
    }
    if contains_pypi_token(text) {
        push_cat("credential_pypi_token", RiskLevel::Red);
    }
    if contains_huggingface_token(text) {
        push_cat("credential_huggingface_token", RiskLevel::Red);
    }
    if contains_discord_bot_token(text) {
        push_cat("credential_discord_token", RiskLevel::Red);
    }
    if contains_telegram_bot_token(text) {
        push_cat("credential_telegram_token", RiskLevel::Red);
    }
    if contains_connection_string_password(text) || contains_plaintext_password_assignment(text) {
        push_cat("credential_connection_password", RiskLevel::Red);
    }
    if contains_jwt_token(text) {
        push_cat("credential_jwt", RiskLevel::Red);
    }
    if contains_generic_prefixed_secret(text) {
        push_cat("credential_generic_prefixed_token", RiskLevel::Red);
    }
}

fn has_exact_prefixed_token(
    text: &str,
    prefix: &str,
    min_tail_len: usize,
    max_tail_len: Option<usize>,
    is_tail: impl Fn(u8) -> bool,
) -> bool {
    let bytes = text.as_bytes();
    let pbytes = prefix.as_bytes();
    let mut i = 0;
    while i + pbytes.len() + min_tail_len <= bytes.len() {
        if &bytes[i..i + pbytes.len()] == pbytes {
            let before_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            if before_ok {
                let tail_start = i + pbytes.len();
                let mut j = tail_start;
                while j < bytes.len() && is_tail(bytes[j]) {
                    j += 1;
                }
                let tail_len = j - tail_start;
                let after_ok =
                    j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                let len_ok = tail_len >= min_tail_len
                    && max_tail_len.is_none_or(|max_len| tail_len <= max_len);
                if after_ok && len_ok {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Contextual AWS Secret Access Key detector (40-char base64-like charset).
///
/// Requires an explicit AWS secret key context keyword nearby so standalone 40-char base64
/// strings or Git SHAs never false-positive. Allowlists the official AWS doc placeholder.
fn contains_aws_secret_access_key(text: &str) -> bool {
    const AWS_SECRET_PLACEHOLDER: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    const KEYWORDS: &[&[u8]] = &[
        b"aws_secret_access_key",
        b"aws_secret_key",
        b"awssecretaccesskey",
        b"secret_access_key",
        b"secretaccesskey",
    ];
    let lower = text.to_ascii_lowercase();
    let lbytes = lower.as_bytes();
    let bytes = text.as_bytes();

    let is_aws_secret_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'+' | b'=');

    for &kw in KEYWORDS {
        let mut pos = 0;
        while pos + kw.len() < lbytes.len() {
            if &lbytes[pos..pos + kw.len()] == kw {
                let kw_before_ok = pos == 0 || !lbytes[pos - 1].is_ascii_alphanumeric();
                let kw_end = pos + kw.len();
                let kw_after_ok = kw_end == lbytes.len() || !lbytes[kw_end].is_ascii_alphanumeric();
                if kw_before_ok && kw_after_ok {
                    // Skip separators (`:`, `=`, quotes, whitespace) up to 12 bytes.
                    let mut cur = kw_end;
                    let limit = (kw_end + 12).min(bytes.len());
                    while cur < limit
                        && matches!(bytes[cur], b' ' | b'\t' | b'=' | b':' | b'"' | b'\'')
                    {
                        cur += 1;
                    }
                    if cur + 40 <= bytes.len() {
                        let candidate = &bytes[cur..cur + 40];
                        let after_ok =
                            cur + 40 == bytes.len() || !is_aws_secret_char(bytes[cur + 40]);
                        let all_valid = candidate.iter().copied().all(is_aws_secret_char);
                        let has_alpha = candidate.iter().any(u8::is_ascii_alphabetic);
                        let has_digit = candidate.iter().any(u8::is_ascii_digit);
                        if after_ok
                            && all_valid
                            && has_alpha
                            && has_digit
                            && candidate != AWS_SECRET_PLACEHOLDER.as_bytes()
                        {
                            return true;
                        }
                    }
                }
            }
            pos += 1;
        }
    }
    false
}

/// Google API key: `AIza` + 35 `[A-Za-z0-9_-]` (gitleaks `gcp-api-key`).
fn contains_google_api_key(text: &str) -> bool {
    has_exact_prefixed_token(text, "AIza", 35, Some(35), |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    })
}

/// Google OAuth client secret: `GOCSPX-` + `28..=40` `[A-Za-z0-9_-]`.
fn contains_google_oauth_secret(text: &str) -> bool {
    has_exact_prefixed_token(text, "GOCSPX-", 28, Some(40), |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    })
}

/// Bare `sk-` OpenAI-style key (complements `sk-ant-` / `sk-proj-` in `autopilot.rs`).
///
/// Explicit ruling: doc placeholders like `sk-test`, `sk-test-1234`, `sk-example-...`, and
/// short `< 20`-char samples do NOT escalate.
fn contains_openai_bare_sk_token(text: &str) -> bool {
    const PLACEHOLDER_PREFIXES: &[&[u8]] = &[
        b"test",
        b"example",
        b"dummy",
        b"fake",
        b"placeholder",
        b"sample",
        b"demo",
        b"your",
    ];
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 + 20 <= bytes.len() {
        if &bytes[i..i + 3] == b"sk-" {
            let before_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if before_ok {
                let tail_start = i + 3;
                let mut j = tail_start;
                while j < bytes.len()
                    && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-')
                {
                    j += 1;
                }
                let tail = &bytes[tail_start..j];
                let after_ok =
                    j == bytes.len() || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_');
                if after_ok && tail.len() >= 20 {
                    let tail_lower: Vec<u8> = tail.iter().map(u8::to_ascii_lowercase).collect();
                    let is_placeholder = PLACEHOLDER_PREFIXES
                        .iter()
                        .any(|p| tail_lower.starts_with(p));
                    let has_upper = tail.iter().any(u8::is_ascii_uppercase);
                    let has_lower = tail.iter().any(u8::is_ascii_lowercase);
                    let has_digit = tail.iter().any(u8::is_ascii_digit);
                    // Require mixed case + digit (or standard OpenAI T3BlbkFJ marker / >= 32 alnum).
                    if !is_placeholder && has_digit && has_lower && has_upper {
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Extended Slack token prefixes `xoxa-`, `xoxr-`, `xoxs-` (complements `xoxb-` / `xoxp-`).
fn contains_extended_slack_token(text: &str) -> bool {
    let is_tok = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    for prefix in ["xoxa-", "xoxr-", "xoxs-"] {
        if has_exact_prefixed_token(text, prefix, 16, None, is_tok) {
            return true;
        }
    }
    false
}

/// Slack incoming webhook URL: `https://hooks.slack.com/services/T.../B.../...`.
fn contains_slack_webhook_url(text: &str) -> bool {
    const PREFIX: &str = "hooks.slack.com/services/";
    let mut offset = 0;
    while let Some(rel) = text[offset..].find(PREFIX) {
        let start = offset + rel + PREFIX.len();
        let rest = &text[start..];
        let seg_end = rest
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'/'))
            .unwrap_or(rest.len());
        let path = &rest[..seg_end];
        let parts: Vec<&str> = path.split('/').collect();
        if parts.len() == 3 {
            let (t, b_seg, secret) = (parts[0], parts[1], parts[2]);
            let t_ok = t.starts_with('T')
                && t.len() >= 9
                && t.bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let b_ok = b_seg.starts_with('B')
                && b_seg.len() >= 9
                && b_seg
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let s_ok = secret.len() >= 16
                && secret.bytes().all(|c| c.is_ascii_alphanumeric())
                && secret.bytes().any(|c| c.is_ascii_digit())
                && secret.bytes().any(|c| c.is_ascii_alphabetic());
            if t_ok && b_ok && s_ok {
                return true;
            }
        }
        offset = start;
    }
    false
}

/// Stripe secret/restricted/webhook keys (`sk_live_`, `rk_live_`, `whsec_`).
///
/// Publishable keys (`pk_live_`, `pk_test_`) are intentionally NOT matched.
fn contains_stripe_secret_key(text: &str) -> bool {
    let is_alnum = |b: u8| b.is_ascii_alphanumeric();
    for prefix in ["sk_live_", "rk_live_", "whsec_"] {
        if has_exact_prefixed_token(text, prefix, 20, None, is_alnum) {
            return true;
        }
    }
    false
}

/// GitLab Personal Access Token: `glpat-` + `>= 20` `[A-Za-z0-9_-]`.
fn contains_gitlab_pat(text: &str) -> bool {
    has_exact_prefixed_token(text, "glpat-", 20, None, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    })
}

/// npm access token: `npm_` + `30..=40` `[A-Za-z0-9]` (standard is 36).
fn contains_npm_token(text: &str) -> bool {
    has_exact_prefixed_token(text, "npm_", 30, Some(40), |b| b.is_ascii_alphanumeric())
}

/// PyPI upload token: `pypi-` + `>= 50` `[A-Za-z0-9_-]`.
fn contains_pypi_token(text: &str) -> bool {
    has_exact_prefixed_token(text, "pypi-", 50, None, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    })
}

/// HuggingFace access token: `hf_` + `30..=40` `[A-Za-z0-9]` (standard is 34).
fn contains_huggingface_token(text: &str) -> bool {
    has_exact_prefixed_token(text, "hf_", 30, Some(40), |b| b.is_ascii_alphanumeric())
}

/// Discord bot token: `[MN][A-Za-z0-9_-]{23,25}.[A-Za-z0-9_-]{6}.[A-Za-z0-9_-]{27,38}`.
fn contains_discord_bot_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut i = 0;
    while i < bytes.len() {
        if (bytes[i] == b'M' || bytes[i] == b'N')
            && (i == 0 || !(is_b64(bytes[i - 1]) || bytes[i - 1] == b'.'))
        {
            let mut j = i;
            while j < bytes.len() && is_b64(bytes[j]) {
                j += 1;
            }
            let p1_len = j - i;
            if (24..=26).contains(&p1_len) && j < bytes.len() && bytes[j] == b'.' {
                let p2_start = j + 1;
                let mut k = p2_start;
                while k < bytes.len() && is_b64(bytes[k]) {
                    k += 1;
                }
                let p2_len = k - p2_start;
                if p2_len == 6 && k < bytes.len() && bytes[k] == b'.' {
                    let p3_start = k + 1;
                    let mut m = p3_start;
                    while m < bytes.len() && is_b64(bytes[m]) {
                        m += 1;
                    }
                    let p3_len = m - p3_start;
                    let after_ok = m == bytes.len() || !(is_b64(bytes[m]) || bytes[m] == b'.');
                    if after_ok && (27..=38).contains(&p3_len) {
                        let p3 = &bytes[p3_start..m];
                        let has_upper = p3.iter().any(u8::is_ascii_uppercase);
                        let has_lower = p3.iter().any(u8::is_ascii_lowercase);
                        let has_digit = p3.iter().any(u8::is_ascii_digit);
                        if has_upper && has_lower && has_digit {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Telegram bot token: `<8..=10 digits>:<35 [A-Za-z0-9_-]>` with mixed case + digit tail.
fn contains_telegram_bot_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_tg_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    for (colon, &b) in bytes.iter().enumerate() {
        if b != b':' || colon < 8 || colon + 36 > bytes.len() {
            continue;
        }
        // Walk backwards for bot id digits.
        let mut id_start = colon;
        while id_start > 0 && bytes[id_start - 1].is_ascii_digit() {
            id_start -= 1;
        }
        let id_len = colon - id_start;
        if !(8..=10).contains(&id_len) {
            continue;
        }
        let before_ok = id_start == 0
            || !(bytes[id_start - 1].is_ascii_alphanumeric()
                || bytes[id_start - 1] == b'_'
                || bytes[id_start - 1] == b'.');
        if !before_ok {
            continue;
        }
        let tail_start = colon + 1;
        let mut tail_end = tail_start;
        while tail_end < bytes.len() && is_tg_char(bytes[tail_end]) {
            tail_end += 1;
        }
        let tail_len = tail_end - tail_start;
        let after_ok = tail_end == bytes.len() || !is_tg_char(bytes[tail_end]);
        if after_ok && tail_len == 35 {
            let tail = &bytes[tail_start..tail_end];
            let has_upper = tail.iter().any(u8::is_ascii_uppercase);
            let has_lower = tail.iter().any(u8::is_ascii_lowercase);
            let has_digit = tail.iter().any(u8::is_ascii_digit);
            if has_upper && has_lower && has_digit {
                return true;
            }
        }
    }
    false
}

fn is_placeholder_password(val: &str) -> bool {
    if val.starts_with('$') || val.starts_with('<') || val.starts_with('{') || val.starts_with('%')
    {
        return true;
    }
    if val.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '•')) {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "pass"
            | "password"
            | "passwd"
            | "secret"
            | "changeme"
            | "example"
            | "redacted"
            | "placeholder"
            | "your_password"
            | "your-password"
            | "dummy"
            | "test"
            | "none"
            | "null"
            | "empty"
            | "true"
            | "false"
    )
}

/// Connection string with embedded credentials: `scheme://user:pass@host`.
fn contains_connection_string_password(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"://" && i > 0 && bytes[i - 1].is_ascii_alphanumeric() {
            let auth_start = i + 3;
            let mut j = auth_start;
            while j < bytes.len()
                && !matches!(
                    bytes[j],
                    b' ' | b'\t' | b'\r' | b'\n' | b'/' | b'?' | b'#' | b'"' | b'\'' | b'`'
                )
            {
                j += 1;
            }
            let authority = &text[auth_start..j];
            if let Some((userinfo, host)) = authority.rsplit_once('@') {
                if !host.is_empty()
                    && host
                        .as_bytes()
                        .first()
                        .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'[')
                {
                    if let Some((user, pass)) = userinfo.split_once(':') {
                        if !user.is_empty() && pass.len() >= 3 && !is_placeholder_password(pass) {
                            return true;
                        }
                    }
                }
            }
            i = j;
            continue;
        }
        i += 1;
    }
    false
}

/// Plaintext `password=...` / `passwd=...` assignment detector.
fn contains_plaintext_password_assignment(text: &str) -> bool {
    const KEYS: &[&[u8]] = &[b"password", b"passwd"];
    let lower = text.to_ascii_lowercase();
    let lbytes = lower.as_bytes();
    let bytes = text.as_bytes();

    for &key in KEYS {
        let mut i = 0;
        while i + key.len() < lbytes.len() {
            if &lbytes[i..i + key.len()] == key {
                let before_ok = i == 0 || !lbytes[i - 1].is_ascii_alphanumeric();
                if before_ok {
                    let mut cur = i + key.len();
                    while cur < bytes.len() && matches!(bytes[cur], b' ' | b'\t') {
                        cur += 1;
                    }
                    if cur < bytes.len() && bytes[cur] == b'=' {
                        cur += 1;
                        while cur < bytes.len() && matches!(bytes[cur], b' ' | b'\t') {
                            cur += 1;
                        }
                        let quote = if cur < bytes.len() && matches!(bytes[cur], b'"' | b'\'') {
                            let q = bytes[cur];
                            cur += 1;
                            Some(q)
                        } else {
                            None
                        };
                        let val_start = cur;
                        while cur < bytes.len() {
                            let b = bytes[cur];
                            if let Some(q) = quote {
                                if b == q {
                                    break;
                                }
                            } else if matches!(
                                b,
                                b' ' | b'\t'
                                    | b'\r'
                                    | b'\n'
                                    | b'&'
                                    | b';'
                                    | b','
                                    | b')'
                                    | b']'
                                    | b'}'
                                    | b'"'
                                    | b'\''
                                    | b'`'
                            ) {
                                break;
                            }
                            cur += 1;
                        }
                        if cur > val_start {
                            let val = &text[val_start..cur];
                            let looks_like_code_expr = val.contains('(')
                                || val.contains(')')
                                || val.contains("::")
                                || val.contains("->");
                            if val.len() >= 6
                                && !looks_like_code_expr
                                && !is_placeholder_password(val)
                            {
                                return true;
                            }
                        }
                    }
                }
            }
            i += 1;
        }
    }
    false
}

/// JWT detector (explicitly INCLUDED per `#515` comment 8174568247).
///
/// Matches 3-part base64url JWTs where both header and payload begin with `eyJ` (base64url
/// `{"`) and the signature segment is `>= 16` base64url chars.
fn contains_jwt_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_b64url = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut i = 0;
    while i + 3 < bytes.len() {
        if &bytes[i..i + 3] == b"eyJ"
            && (i == 0 || !(is_b64url(bytes[i - 1]) || bytes[i - 1] == b'.'))
        {
            let mut p1_end = i;
            while p1_end < bytes.len() && is_b64url(bytes[p1_end]) {
                p1_end += 1;
            }
            if p1_end - i >= 12 && p1_end + 4 < bytes.len() && bytes[p1_end] == b'.' {
                let p2_start = p1_end + 1;
                if &bytes[p2_start..p2_start + 3] == b"eyJ" {
                    let mut p2_end = p2_start;
                    while p2_end < bytes.len() && is_b64url(bytes[p2_end]) {
                        p2_end += 1;
                    }
                    if p2_end - p2_start >= 12 && p2_end < bytes.len() && bytes[p2_end] == b'.' {
                        let p3_start = p2_end + 1;
                        let mut p3_end = p3_start;
                        while p3_end < bytes.len() && is_b64url(bytes[p3_end]) {
                            p3_end += 1;
                        }
                        let after_ok = p3_end == bytes.len()
                            || !(is_b64url(bytes[p3_end]) || bytes[p3_end] == b'.');
                        if after_ok && p3_end - p3_start >= 16 {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u32; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = f64::from(c) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

fn is_uuid_shape(s: &[u8]) -> bool {
    s.len() == 36
        && s[8] == b'-'
        && s[13] == b'-'
        && s[18] == b'-'
        && s[23] == b'-'
        && s.iter()
            .enumerate()
            .all(|(idx, &b)| matches!(idx, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit())
}

/// Generic high-entropy `xxx_xxxxxxxxxxxx` and `xxx-xxxxxxxx` secret shape detector.
///
/// Guards:
/// - Prefix: `2..=12` lowercase ASCII letters, excluding known provider prefixes (which report
///   their own provider category) and publishable/test prefixes (`pk`, `pub`, `public`, `test`,
///   `example`, `sample`, `demo`, `mock`, `fake`, `dummy`).
/// - Tail: `>= 24` alphanumeric chars (single unbroken segment for `_`, or 1+ hyphen-separated
///   segments for `-`), containing ALL 3 character classes (lowercase + uppercase + digit),
///   Shannon entropy `>= 3.5` bits/char, and NOT a UUID.
fn contains_generic_prefixed_secret(text: &str) -> bool {
    const EXCLUDED_PREFIXES: &[&str] = &[
        // Publishable / non-secret / doc prefixes
        "pk",
        "pub",
        "public",
        "test",
        "example",
        "sample",
        "demo",
        "mock",
        "fake",
        "dummy",
        "placeholder",
        // Known provider prefixes (handled by dedicated provider categories)
        "ghp",
        "gho",
        "ghu",
        "ghs",
        "ghr",
        "github",
        "apk",
        "sk",
        "rk",
        "whsec",
        "npm",
        "hf",
        "xoxb",
        "xoxp",
        "xoxa",
        "xoxr",
        "xoxs",
        "glpat",
        "pypi",
    ];

    let bytes = text.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let is_token_start = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric()
                || bytes[i - 1] == b'_'
                || bytes[i - 1] == b'-');
        if is_token_start && bytes[i].is_ascii_lowercase() {
            let mut p_end = i;
            while p_end < bytes.len() && bytes[p_end].is_ascii_lowercase() {
                p_end += 1;
            }
            let p_len = p_end - i;
            if (2..=12).contains(&p_len)
                && p_end < bytes.len()
                && matches!(bytes[p_end], b'_' | b'-')
            {
                let sep = bytes[p_end];
                let prefix = &text[i..p_end];
                if !EXCLUDED_PREFIXES.contains(&prefix) {
                    let tail_start = p_end + 1;
                    let mut end = tail_start;
                    if sep == b'_' {
                        // Single unbroken alphanumeric tail (excludes snake_case_identifiers).
                        while end < bytes.len() && bytes[end].is_ascii_alphanumeric() {
                            end += 1;
                        }
                    } else {
                        // Hyphenated tail: allow `-` between segments, no trailing `-`.
                        while end < bytes.len()
                            && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'-')
                        {
                            end += 1;
                        }
                        while end > tail_start && bytes[end - 1] == b'-' {
                            end -= 1;
                        }
                    }
                    let after_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-');
                    let full_tok = &bytes[i..end];
                    if after_ok && end > tail_start && !is_uuid_shape(full_tok) {
                        let tail = &bytes[tail_start..end];
                        let alnum_bytes: Vec<u8> = tail
                            .iter()
                            .copied()
                            .filter(u8::is_ascii_alphanumeric)
                            .collect();
                        if alnum_bytes.len() >= 24 {
                            let has_lower = alnum_bytes.iter().any(u8::is_ascii_lowercase);
                            let has_upper = alnum_bytes.iter().any(u8::is_ascii_uppercase);
                            let has_digit = alnum_bytes.iter().any(u8::is_ascii_digit);
                            if has_lower
                                && has_upper
                                && has_digit
                                && shannon_entropy(&alnum_bytes) >= 3.5
                            {
                                return true;
                            }
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

#[cfg(test)]
mod tests {
    use crate::autopilot::classify_tier_decision;
    use ap_core::config::TierOverrides;
    use sentinel_gate_core::RiskLevel;

    /// Build synthetic fixtures at runtime so static source never holds contiguous secret literals.
    fn synth(parts: &[&str]) -> String {
        parts.concat()
    }

    fn comment_json(msg: &str) -> Vec<u8> {
        serde_json::json!({ "body": msg }).to_string().into_bytes()
    }

    #[test]
    fn secret_patterns_positive_corpus_all_providers_and_generic_shapes() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        // Every provider & generic shape has >= 2 synthetic positive samples.
        let positive_cases: Vec<(&str, String, &str)> = vec![
            // 1. GitHub 6-token family (2+ samples each)
            (
                "github_ghp_1",
                synth(&["token ", "ghp_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE"]),
                "credential_github_token",
            ),
            (
                "github_ghp_2",
                synth(&["auth=", "ghp_", "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8"]),
                "credential_github_token",
            ),
            (
                "github_gho_1",
                synth(&["oauth ", "gho_", "8hJ3kL9mN4pQ7rS1tU5vW2xY6zA0bC8dE4fG"]),
                "credential_github_token",
            ),
            (
                "github_gho_2",
                synth(&["gho_", "0a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r"]),
                "credential_github_token",
            ),
            (
                "github_ghu_1",
                synth(&["user ", "ghu_", "7gH2iJ8kL3mN6pQ0rS4tU9vW1xY5zA3bC7dE"]),
                "credential_github_token",
            ),
            (
                "github_ghu_2",
                synth(&["ghu_", "z9y8x7w6v5u4t3s2r1q0p9o8n7m6l5k4j3h2"]),
                "credential_github_token",
            ),
            (
                "github_ghs_1",
                synth(&["install ", "ghs_", "6fG1hI7jK2lM5nO9pQ3rS8tU0vW4xY2zA6bC"]),
                "credential_github_token",
            ),
            (
                "github_ghs_2",
                synth(&["ghs_", "11223344556677889900aabbccddeeff1122"]),
                "credential_github_token",
            ),
            (
                "github_ghr_1",
                synth(&["refresh ", "ghr_", "5eF0gH6iJ1kL4mN8oP2qR7sT9uV3wX1yZ5aB"]),
                "credential_github_token",
            ),
            (
                "github_ghr_2",
                synth(&["ghr_", "aa11bb22cc33dd44ee55ff66gg77hh88ii99"]),
                "credential_github_token",
            ),
            (
                "github_pat_1",
                synth(&[
                    "fine ",
                    "github_pat_",
                    "11AAAAAA0123456789abcd_efghijklmnopqrstuvwxyz0123456789ABCDEFGH",
                ]),
                "credential_github_token",
            ),
            (
                "github_pat_2",
                synth(&[
                    "github_pat_",
                    "22BBBBBB9876543210zyxw_vutsrqponmlkjihgfedcba9876543210HGFEDCBA",
                ]),
                "credential_github_token",
            ),
            // 2. AWS Access Key ID + contextual Secret Access Key
            (
                "aws_akia_1",
                synth(&["key ", "AKIA", "9F2M8Q4V7W1N5C3J"]),
                "credential_aws_key",
            ),
            (
                "aws_asia_2",
                synth(&["sts ", "ASIA", "7H3K9M4P8R1T5V2X"]),
                "credential_aws_key",
            ),
            (
                "aws_secret_ctx_1",
                synth(&[
                    "AWS_SECRET_ACCESS_KEY=",
                    "9fK2mP8qR4vX7wZ1nB5c",
                    "/L3jH6dG0tY8uW2aE+5Q",
                ]),
                "credential_aws_key",
            ),
            (
                "aws_secret_ctx_2",
                synth(&[
                    "aws_secret_key: \"",
                    "7gH2iJ8kL3mN6pQ0rS4t",
                    "+U9vW1xY5zA3bC7dE/2M",
                    "\"",
                ]),
                "credential_aws_key",
            ),
            // 3. Google API Key + OAuth Client Secret
            (
                "google_api_key_1",
                synth(&["key=", "AIza", "SyD9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u"]),
                "credential_google_api_key",
            ),
            (
                "google_api_key_2",
                synth(&["gcp ", "AIza", "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"]),
                "credential_google_api_key",
            ),
            (
                "google_oauth_1",
                synth(&["secret ", "GOCSPX-", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_google_api_key",
            ),
            (
                "google_oauth_2",
                synth(&["GOCSPX-", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5"]),
                "credential_google_api_key",
            ),
            // 4. OpenAI / Anthropic (`sk-`, `sk-proj-`, `sk-ant-`)
            (
                "openai_bare_sk_1",
                synth(&["key ", "sk-", "9fK2mP8qR4vX7wZ1T3BlbkFJ5cL3jH6dG0tY"]),
                "credential_api_token",
            ),
            (
                "openai_bare_sk_2",
                synth(&["OPENAI=", "sk-", "Ab9Cd2Ef5Gh8Jk1Mn4Pq7Rs0Tu3Vw6Xy9Za2"]),
                "credential_api_token",
            ),
            (
                "openai_sk_proj_1",
                synth(&["proj ", "sk-proj-", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_api_token",
            ),
            (
                "openai_sk_proj_2",
                synth(&["sk-proj-", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"]),
                "credential_api_token",
            ),
            (
                "anthropic_sk_ant_1",
                synth(&["claude ", "sk-ant-", "api03-9fK2mP8qR4vX7wZ1nB5cL3jH"]),
                "credential_api_token",
            ),
            (
                "anthropic_sk_ant_2",
                synth(&["sk-ant-", "admin01-a1B2c3D4e5F6g7H8i9J0k1L2"]),
                "credential_api_token",
            ),
            // 5. Slack `xox[baprs]-` family + webhook URL
            (
                "slack_xoxb_1",
                synth(&[
                    "bot ",
                    "xoxb-",
                    "100000000000-200000000000-9fK2mP8qR4vX7wZ1",
                ]),
                "credential_api_token",
            ),
            (
                "slack_xoxp_2",
                synth(&[
                    "user ",
                    "xoxp-",
                    "100000000000-200000000000-8hJ3kL9mN4pQ7rS1",
                ]),
                "credential_api_token",
            ),
            (
                "slack_xoxa_3",
                synth(&[
                    "app ",
                    "xoxa-",
                    "2-100000000000-200000000000-7gH2iJ8kL3mN6pQ0",
                ]),
                "credential_api_token",
            ),
            (
                "slack_xoxr_4",
                synth(&[
                    "ref ",
                    "xoxr-",
                    "100000000000-200000000000-6fG1hI7jK2lM5nO9",
                ]),
                "credential_api_token",
            ),
            (
                "slack_xoxs_5",
                synth(&[
                    "sess ",
                    "xoxs-",
                    "100000000000-200000000000-5eF0gH6iJ1kL4mN8",
                ]),
                "credential_api_token",
            ),
            (
                "slack_webhook_1",
                synth(&[
                    "https://hooks.slack.com/",
                    "services/T00001111/B00002222/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_2",
                synth(&[
                    "https://hooks.slack.com/",
                    "services/T123456789/B987654321/",
                    "a1B2c3D4e5F6g7H8i9J0k1L2",
                ]),
                "credential_slack_webhook",
            ),
            // 6. Stripe `sk_live_`, `rk_live_`, `whsec_`
            (
                "stripe_sk_live_1",
                synth(&["stripe ", "sk_live_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_stripe_key",
            ),
            (
                "stripe_sk_live_2",
                synth(&["sk_live_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"]),
                "credential_stripe_key",
            ),
            (
                "stripe_rk_live_1",
                synth(&["restricted ", "rk_live_", "8hJ3kL9mN4pQ7rS1tU5vW2xY6zA0"]),
                "credential_stripe_key",
            ),
            (
                "stripe_rk_live_2",
                synth(&["rk_live_", "b2C3d4E5f6G7h8I9j0K1l2M3n4O5"]),
                "credential_stripe_key",
            ),
            (
                "stripe_whsec_1",
                synth(&["webhook ", "whsec_", "7gH2iJ8kL3mN6pQ0rS4tU9vW1xY5zA3b"]),
                "credential_stripe_key",
            ),
            (
                "stripe_whsec_2",
                synth(&["whsec_", "c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"]),
                "credential_stripe_key",
            ),
            // 7. GitLab, npm, PyPI, HuggingFace, Discord, Telegram
            (
                "gitlab_pat_1",
                synth(&["gl ", "glpat-", "9fK2mP8qR4vX7wZ1nB5cL3jH"]),
                "credential_gitlab_token",
            ),
            (
                "gitlab_pat_2",
                synth(&["glpat-", "a1B2c3D4e5F6g7H8i9J0k1L2"]),
                "credential_gitlab_token",
            ),
            (
                "npm_token_1",
                synth(&[
                    "//registry:_authToken=",
                    "npm_",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE",
                ]),
                "credential_npm_token",
            ),
            (
                "npm_token_2",
                synth(&["npm_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"]),
                "credential_npm_token",
            ),
            (
                "pypi_token_1",
                synth(&[
                    "pypi-",
                    "AgEIcHlwaS5vcmcCJDAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMA",
                ]),
                "credential_pypi_token",
            ),
            (
                "pypi_token_2",
                synth(&[
                    "token=",
                    "pypi-",
                    "AgENdGVzdC5weXBpLm9yZwIkMTExMTExMTEtMTExMS0xMTExLTExMTEtMTExMTExMTExMTEx",
                ]),
                "credential_pypi_token",
            ),
            (
                "hf_token_1",
                synth(&["HF_TOKEN=", "hf_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2"]),
                "credential_huggingface_token",
            ),
            (
                "hf_token_2",
                synth(&["hf_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7"]),
                "credential_huggingface_token",
            ),
            (
                "discord_bot_1",
                synth(&[
                    "bot ",
                    "MTExMTExMTExMTExMTExMTEx",
                    ".",
                    "Ab12Cd",
                    ".",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2",
                ]),
                "credential_discord_token",
            ),
            (
                "discord_bot_2",
                synth(&[
                    "NDIwMDAwMDAwMDAwMDAwMDAw",
                    ".",
                    "Xy98Zw",
                    ".",
                    "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7",
                ]),
                "credential_discord_token",
            ),
            (
                "telegram_bot_1",
                synth(&[
                    "tg ",
                    "123456789",
                    ":",
                    "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                ]),
                "credential_telegram_token",
            ),
            (
                "telegram_bot_2",
                synth(&["9876543210", ":", "BBGa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6"]),
                "credential_telegram_token",
            ),
            // 8. PEM Private Key Blocks
            (
                "pem_rsa_1",
                synth(&["-----BEGIN ", "RSA PRIVATE KEY-----", "\nMIIE..."]),
                "credential_private_key",
            ),
            (
                "pem_openssh_2",
                synth(&["-----BEGIN ", "OPENSSH PRIVATE KEY-----", "\nb3Bl..."]),
                "credential_private_key",
            ),
            (
                "pem_ec_3",
                synth(&["-----BEGIN ", "EC PRIVATE KEY-----", "\nMHcC..."]),
                "credential_private_key",
            ),
            (
                "pem_pkcs8_4",
                synth(&["-----BEGIN ", "PRIVATE KEY-----", "\nMIIE..."]),
                "credential_private_key",
            ),
            // 9. Connection string with password & plaintext password= / passwd=
            (
                "conn_str_postgres_1",
                synth(&[
                    "postgres://",
                    "svcuser:",
                    "S3cr3tP4ss99",
                    "@db.example.com/app",
                ]),
                "credential_connection_password",
            ),
            (
                "conn_str_redis_2",
                synth(&[
                    "redis://",
                    "default:",
                    "R3d1sAuth88",
                    "@cache.example.com/0",
                ]),
                "credential_connection_password",
            ),
            (
                "plaintext_password_1",
                synth(&["db ", "password=", "S3cr3tP4ss99"]),
                "credential_connection_password",
            ),
            (
                "plaintext_passwd_2",
                synth(&["config ", "passwd=\"", "MyAuthVal77", "\""]),
                "credential_connection_password",
            ),
            // 10. JWT (explicitly included)
            (
                "jwt_hs256_1",
                synth(&[
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    ".",
                    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ",
                    ".",
                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                ]),
                "credential_jwt",
            ),
            (
                "jwt_rs256_2",
                synth(&[
                    "Bearer ",
                    "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9",
                    ".",
                    "eyJpc3MiOiJkZW1vLWF1dGgiLCJleHAiOjE5OTk5OTk5OTl9",
                    ".",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE",
                ]),
                "credential_jwt",
            ),
            // 11. Generic prefixed high-entropy shapes (`xxx_...` and `xxx-...`)
            (
                "generic_underscore_1",
                synth(&["key=", "myorg_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_generic_prefixed_token",
            ),
            (
                "generic_underscore_2",
                synth(&["sec ", "vault_", "Ab9Cd2Ef5Gh8Jk1Mn4Pq7Rs0Tu3V"]),
                "credential_generic_prefixed_token",
            ),
            (
                "generic_hyphen_1",
                synth(&["tok ", "svc-", "9fK2mP8q-R4vX7wZ1-nB5cL3jH"]),
                "credential_generic_prefixed_token",
            ),
            (
                "generic_hyphen_2",
                synth(&["api ", "acme-", "Ab9Cd2Ef5Gh8Jk1Mn4Pq7Rs0Tu3V"]),
                "credential_generic_prefixed_token",
            ),
        ];

        for (label, text, expected_cat) in &positive_cases {
            let body = comment_json(text);
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(&body));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::Red,
                "{label}: expected pattern_tier Red, got {d:?}"
            );
            assert_eq!(
                d.final_tier,
                RiskLevel::Red,
                "{label}: expected final_tier Red, got {d:?}"
            );
            assert!(
                d.scan_categories.iter().any(|c| c == expected_cat),
                "{label}: expected category {expected_cat:?} in {:?}",
                d.scan_categories
            );
            // Hard invariant: category names never contain raw secret values.
            for cat in &d.scan_categories {
                assert!(
                    cat.starts_with("credential_") || cat.starts_with("infra_"),
                    "{label}: unexpected category format {cat:?}"
                );
            }
        }
    }

    #[test]
    fn secret_patterns_negative_corpus_zero_false_positives() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        let negative_cases: Vec<(&str, String)> = vec![
            // Stripe publishable keys (explicit negative control)
            (
                "stripe_pk_live_1",
                synth(&["publishable ", "pk_live_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
            ),
            (
                "stripe_pk_test_2",
                synth(&["pk_test_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4"]),
            ),
            // Doc / short `sk-test` samples (explicit negative control)
            ("openai_sk_test_short_1", "example key sk-test in docs".into()),
            (
                "openai_sk_test_placeholder_2",
                "set OPENAI_API_KEY=sk-test-1234567890abcdef".into(),
            ),
            // AWS doc placeholders + bare 40-char base64 without AWS context
            (
                "aws_doc_placeholder_id_1",
                "AWS doc example AKIAIOSFODNN7EXAMPLE".into(),
            ),
            (
                "aws_doc_placeholder_secret_2",
                "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
            ),
            (
                "bare_40char_base64_no_aws_context",
                "digest 9fK2mP8qR4vX7wZ1nB5c/L3jH6dG0tY8uW2aE+5Q recorded".into(),
            ),
            // Short / malformed provider prefixes
            (
                "short_provider_prefixes",
                "ghp_short AIzaShort GOCSPX-short glpat-short npm_short pypi-short hf_short xoxb-short".into(),
            ),
            // Standard UUIDs (2+ samples)
            (
                "uuid_v4_1",
                "request_id 550e8400-e29b-41d4-a716-446655440000".into(),
            ),
            (
                "uuid_v4_2",
                "trace_id f47ac10b-58cc-4372-a567-0e02b2c3d479".into(),
            ),
            // General snake_case identifiers (2+ samples)
            (
                "snake_case_identifiers_1",
                "updated user_profile_settings and max_retry_count_seconds_default".into(),
            ),
            (
                "snake_case_identifiers_2",
                "renamed oauth_access_token_expiry_ms and tier_decision_audit_record".into(),
            ),
            // General kebab-case names (filenames, CSS classes, k8s names) (2+ samples)
            (
                "kebab_case_css_and_files_1",
                "edited my-long-dashboard-component.tsx with bg-slate-900-hover-state".into(),
            ),
            (
                "kebab_case_k8s_names_2",
                "rolled out prod-api-gateway-deployment-v2 and auth-proxy-service-account".into(),
            ),
            // Non-JWT 3-part dotted strings & truncated eyJ (2+ samples)
            (
                "non_jwt_three_part_1",
                "version 1.2.3 and module alpha.beta.gamma".into(),
            ),
            (
                "non_jwt_truncated_eyj_2",
                "prefix eyJshort.eyJshort.sig is not a valid JWT".into(),
            ),
            // Semver, dates, Git short/full SHAs (2+ samples)
            (
                "semver_and_dates_1",
                "released v1.11.1 and 0.2.0-rc.1 on 2026-12-29T04:12:33Z".into(),
            ),
            (
                "git_shas_2",
                "commits deadbeef, cafebabe1234, and 0123456789abcdef0123456789abcdef01234567".into(),
            ),
            // Connection string & password= placeholders / code expressions (2+ samples)
            (
                "conn_str_placeholder_1",
                "postgres://user:${DB_PASS}@db.example.com/app and https://user:<password>@example.com".into(),
            ),
            (
                "password_placeholder_and_code_2",
                "password=changeme passwd=******** password=get_password()".into(),
            ),
            // GitHub URLs and ordinary prose
            (
                "github_urls_and_prose",
                "Reviewed https://github.com/openabdev/openab-sentinel/pull/521 — LGTM!".into(),
            ),
        ];

        for (label, text) in &negative_cases {
            let body = comment_json(text);
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(&body));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::None,
                "{label}: false positive! categories={:?}",
                d.scan_categories
            );
            assert!(
                d.scan_categories.is_empty(),
                "{label}: expected empty scan_categories, got {:?}",
                d.scan_categories
            );
        }
    }
}
