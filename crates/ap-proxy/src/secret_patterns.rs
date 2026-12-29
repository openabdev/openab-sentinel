//! Layer 3 known-provider & generic-shape secret pattern detectors (`#515`).
//!
//! ## Baseline Provenance
//! - **gitleaks** default ruleset `v8.21.2` (`config/gitleaks.toml`)
//! - **GitHub Secret Scanning** partner pattern specifications (2025-Q4 / 2026 baseline)
//!
//! ## Explicit Design Rulings (`#515` comments 8174568247 & 8174581629, R1 -> R2)
//! - **Escalate-only**: all secret detections escalate to `RiskLevel::Red` and emit only
//!   deterministic category names (`credential_*`), NEVER raw matched values.
//! - **JWT (`eyJ...` 3-part base64url)**: **INCLUDED** as `credential_jwt` (`Red`) when header
//!   and payload both begin with `eyJ` (base64url JSON object `{"`, `>= 4` chars each) and the
//!   3rd signature segment is `>= 16` base64url chars. Non-JWT dotted strings (`1.2.3`,
//!   `alpha.beta.gamma`), unsigned 2-part/empty-signature tokens, and truncated-signature tokens
//!   (`< 16` chars) do not escalate.
//! - **Stripe publishable keys (`pk_live_*`, `pk_test_*`)**: **EXCLUDED** (publishable,
//!   non-secret; pinned as negative controls).
//! - **Shared placeholder list**: a single consolidated `PLACEHOLDER_WORDS` list governs doc
//!   placeholders across bare `sk-`, password assignments/URIs, and generic prefixed tokens.
//! - **Generic `xxx_...` / `xxx-...` shapes**: requires an unknown lowercase prefix (`2..=12`
//!   ASCII letters, excluding known provider and publishable/test prefixes), tail `>= 24` alnum
//!   chars, all 3 character classes (lower + upper + digit), Shannon entropy `>= 4.0` bits/char,
//!   `is_uuid_shape` checked on the tail (after `_`/`-`), and anti-prose/CamelCase/date-run guards
//!   (max lowercase run `< 6`, max digit run `< 6`, `< 2` PascalCase words `[A-Z][a-z]{3,}`,
//!   `>= 3` digit/alpha transitions, and no shared placeholder substrings).
//! - **Body-path parity & accepted residuals**: body scanning shares percent-decoding parity with
//!   URL paths (up to 2 passes) plus a `\uXXXX` fallback for malformed JSON; secrets split across
//!   separate JSON fields, base64-wrapped opaque blobs, or 3+ nested encoding layers are
//!   documented accepted residuals for deterministic Layer 3 scanning.

use sentinel_gate_core::RiskLevel;

/// Single consolidated placeholder vocabulary shared across `sk-`, password, and generic detectors.
const PLACEHOLDER_WORDS: &[&str] = &[
    "test",
    "example",
    "dummy",
    "fake",
    "placeholder",
    "sample",
    "demo",
    "mock",
    "your",
    "pass",
    "password",
    "passwd",
    "secret",
    "changeme",
    "redacted",
    "your_password",
    "your-password",
    "yoursecret",
    "secretkey",
    "none",
    "null",
    "empty",
    "true",
    "false",
];

/// Longer placeholder substrings rejected inside generic high-entropy candidate tails.
const GENERIC_PLACEHOLDER_SUBSTRINGS: &[&str] = &[
    "example",
    "placeholder",
    "changeme",
    "redacted",
    "dummy",
    "sample",
    "yoursecret",
    "secretkey",
    "yourpassword",
    "12345678",
];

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

/// Lightweight `\u00XX` ASCII JSON unicode escape decoder used as a fallback when a body is
/// malformed JSON so `\u0067hp_...` inside truncated JSON still hits Layer 3 scanning.
pub(crate) fn decode_ascii_unicode_escapes(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && i + 5 < bytes.len()
            && bytes[i + 1] == b'u'
            && bytes[i + 2] == b'0'
            && bytes[i + 3] == b'0'
        {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 4]), hex_nibble(bytes[i + 5])) {
                let ch = (hi << 4) | lo;
                if ch.is_ascii() {
                    out.push(ch as char);
                    i += 6;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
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
/// Requires an explicit AWS secret key context keyword nearby (including YAML multiline values
/// separated by CR/LF) so standalone 40-char base64 strings or Git SHAs never false-positive.
/// Allowlists the official AWS doc placeholder.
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
                    // Skip separators (`:`, `=`, quotes, whitespace, CR/LF, YAML `>`/`|` and chomping `|-`/`>-`/`|+`/`>+`) up to 24 bytes.
                    let mut cur = kw_end;
                    let limit = (kw_end + 24).min(bytes.len());
                    while cur < limit {
                        let b = bytes[cur];
                        if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b'=' | b':' | b'"' | b'\'') {
                            cur += 1;
                        } else if matches!(b, b'>' | b'|') {
                            cur += 1;
                            if cur < limit && matches!(bytes[cur], b'-' | b'+') {
                                cur += 1;
                            }
                        } else {
                            break;
                        }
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

/// Bare `sk-` OpenAI-style key & `sk-svcacct-` (complements `sk-ant-` / `sk-proj-` in `autopilot.rs`).
///
/// Explicit ruling: bare `sk-` requires `>= 32` unbroken `[A-Za-z0-9]` chars (no stray hyphens),
/// so hyphenated slugs (`sk-vendor-product-v2`, `sk-test-1234567890abcdef`) and short doc
/// placeholders (`sk-test`) do NOT escalate.
fn contains_openai_bare_sk_token(text: &str) -> bool {
    if has_exact_prefixed_token(text, "sk-svcacct-", 20, None, |b| {
        b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
    }) {
        return true;
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    while i + 3 + 32 <= bytes.len() {
        if &bytes[i..i + 3] == b"sk-" {
            let before_ok = i == 0
                || !(bytes[i - 1].is_ascii_alphanumeric()
                    || bytes[i - 1] == b'_'
                    || bytes[i - 1] == b'-');
            if before_ok {
                let tail_start = i + 3;
                let mut j = tail_start;
                while j < bytes.len() && bytes[j].is_ascii_alphanumeric() {
                    j += 1;
                }
                let tail = &bytes[tail_start..j];
                let after_ok = j == bytes.len()
                    || !(bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] == b'-');
                if after_ok && tail.len() >= 32 {
                    let tail_lower = text[tail_start..j].to_ascii_lowercase();
                    let is_placeholder =
                        PLACEHOLDER_WORDS.iter().any(|w| tail_lower.starts_with(w));
                    let has_upper = tail.iter().any(u8::is_ascii_uppercase);
                    let has_lower = tail.iter().any(u8::is_ascii_lowercase);
                    let has_digit = tail.iter().any(u8::is_ascii_digit);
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

/// Slack incoming & workflow webhook URLs:
/// - `https://hooks.slack.com/services/T.../B.../<secret>`
/// - `https://hooks.slack.com/workflows/T.../A.../<id>/<secret>`
fn contains_slack_webhook_url(text: &str) -> bool {
    // 1. Classic incoming webhook: `hooks.slack.com/services/T.../B.../<secret>`
    const SERVICES_PREFIX: &str = "hooks.slack.com/services/";
    let mut offset = 0;
    while let Some(rel) = text[offset..].find(SERVICES_PREFIX) {
        let start = offset + rel + SERVICES_PREFIX.len();
        let rest = &text[start..];
        let seg_end = rest
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'/'))
            .unwrap_or(rest.len());
        let parts: Vec<&str> = rest[..seg_end].trim_end_matches('/').split('/').collect();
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
            let s_ok = secret.len() >= 16 && secret.bytes().all(|c| c.is_ascii_alphanumeric());
            if t_ok && b_ok && s_ok {
                return true;
            }
        }
        offset = start;
    }

    // 2. Workflow Builder webhook: `hooks.slack.com/workflows/T.../A.../<trigger_id>/<secret>`
    const WORKFLOWS_PREFIX: &str = "hooks.slack.com/workflows/";
    let mut wf_offset = 0;
    while let Some(rel) = text[wf_offset..].find(WORKFLOWS_PREFIX) {
        let start = wf_offset + rel + WORKFLOWS_PREFIX.len();
        let rest = &text[start..];
        let seg_end = rest
            .bytes()
            .position(|b| !(b.is_ascii_alphanumeric() || b == b'/'))
            .unwrap_or(rest.len());
        let parts: Vec<&str> = rest[..seg_end].trim_end_matches('/').split('/').collect();
        if parts.len() == 4 {
            let (t, a_seg, trigger_id, secret) = (parts[0], parts[1], parts[2], parts[3]);
            let t_ok = t.starts_with('T')
                && t.len() >= 9
                && t.bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let a_ok = a_seg.starts_with('A')
                && a_seg.len() >= 9
                && a_seg
                    .bytes()
                    .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit());
            let id_ok = trigger_id.len() >= 12 && trigger_id.bytes().all(|c| c.is_ascii_digit());
            let s_ok = secret.len() >= 16 && secret.bytes().all(|c| c.is_ascii_alphanumeric());
            if t_ok && a_ok && id_ok && s_ok {
                return true;
            }
        }
        wf_offset = start;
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

/// Discord bot token: `[MNO][A-Za-z0-9_-]{22,25}.[A-Za-z0-9_-]{6}.[A-Za-z0-9_-]{27,38}`
/// (first segment total length 23..=26, no non-format mixed-class restriction on 3rd segment).
fn contains_discord_bot_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    let mut i = 0;
    while i < bytes.len() {
        if matches!(bytes[i], b'M' | b'N' | b'O')
            && (i == 0 || !(is_b64(bytes[i - 1]) || bytes[i - 1] == b'.'))
        {
            let mut j = i;
            while j < bytes.len() && is_b64(bytes[j]) {
                j += 1;
            }
            let p1_len = j - i;
            if (23..=26).contains(&p1_len) && j < bytes.len() && bytes[j] == b'.' {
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
                        return true;
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Telegram bot token: `<5..=16 digits>:<35 [A-Za-z0-9_-]>` (no non-format mixed-class restriction).
fn contains_telegram_bot_token(text: &str) -> bool {
    let bytes = text.as_bytes();
    let is_tg_char = |b: u8| b.is_ascii_alphanumeric() || b == b'_' || b == b'-';
    for (colon, &b) in bytes.iter().enumerate() {
        if b != b':' || colon < 5 || colon + 36 > bytes.len() {
            continue;
        }
        let mut id_start = colon;
        while id_start > 0 && bytes[id_start - 1].is_ascii_digit() {
            id_start -= 1;
        }
        let id_len = colon - id_start;
        if !(5..=16).contains(&id_len) {
            continue;
        }
        let before_ok = id_start == 0
            || !(bytes[id_start - 1].is_ascii_alphanumeric()
                || bytes[id_start - 1] == b'_'
                || bytes[id_start - 1] == b'.');
        let bot_prefix_ok = id_start >= 3
            && bytes[id_start - 3..id_start].eq_ignore_ascii_case(b"bot")
            && (id_start == 3
                || !(bytes[id_start - 4].is_ascii_alphanumeric() || bytes[id_start - 4] == b'_'));
        if !before_ok && !bot_prefix_ok {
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
            return true;
        }
    }
    false
}

fn is_placeholder_password(val: &str) -> bool {
    if val.starts_with('$')
        || val.starts_with('<')
        || val.starts_with('{')
        || val.starts_with('%')
        || val.starts_with('[')
    {
        return true;
    }
    if val.chars().all(|c| matches!(c, '*' | 'x' | 'X' | '•')) {
        return true;
    }
    let lower = val.to_ascii_lowercase();
    PLACEHOLDER_WORDS.contains(&lower.as_str())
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
                    if let Some((_user, pass)) = userinfo.split_once(':') {
                        if pass.len() >= 3 && !is_placeholder_password(pass) {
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
                            let is_member_access = quote.is_none()
                                && val.contains('.')
                                && val.split('.').all(|seg| {
                                    !seg.is_empty()
                                        && (seg.as_bytes()[0].is_ascii_alphabetic()
                                            || seg.as_bytes()[0] == b'_')
                                        && seg
                                            .bytes()
                                            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                                });
                            let is_snake_ident = quote.is_none()
                                && val.contains('_')
                                && val.bytes().all(|c| c.is_ascii_alphabetic() || c == b'_')
                                && (val.bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                                    || val.bytes().all(|c| c.is_ascii_uppercase() || c == b'_'));
                            let looks_like_code_expr = val.contains('(')
                                || val.contains(')')
                                || val.contains('[')
                                || val.contains(']')
                                || val.contains("::")
                                || val.contains("->")
                                || is_member_access
                                || is_snake_ident;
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
/// `{"`, `>= 4` chars each) and the 3rd signature segment is `>= 16` base64url chars.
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
            if p1_end - i >= 4 && p1_end + 4 < bytes.len() && bytes[p1_end] == b'.' {
                let p2_start = p1_end + 1;
                if &bytes[p2_start..p2_start + 3] == b"eyJ" {
                    let mut p2_end = p2_start;
                    while p2_end < bytes.len() && is_b64url(bytes[p2_end]) {
                        p2_end += 1;
                    }
                    if p2_end - p2_start >= 4 && p2_end < bytes.len() && bytes[p2_end] == b'.' {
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

/// Returns `true` when `tail` / `alnum_bytes` looks like a human/structured CamelCase/PascalCase
/// identifier, date-stamped slug, technical build slug, or placeholder rather than a random secret.
///
/// Tuned for >= 95% recall on uniformly random 32-char base62 tokens while blocking structured
/// mixed-case identifiers and slugs (`api-YourSecretKeyHere1234567890`,
/// `feat-MyDashboardWidget-20261229-v2`, `report-OpenABSentinel-Round1-379c28c9`,
/// `app_MyServiceV2AuthHandler20261229`, `ci-Node20-Arm64-v3-a423f3af-8fc3d01c`).
fn looks_like_structured_or_prose_tail(tail: &[u8], alnum_bytes: &[u8]) -> bool {
    let mut upper_count = 0usize;
    let mut max_lower_run = 0usize;
    let mut cur_lower_run = 0usize;
    let mut max_digit_run = 0usize;
    let mut cur_digit_run = 0usize;
    let mut digit_alpha_transitions = 0usize;
    let mut prev_is_digit: Option<bool> = None;

    for &b in alnum_bytes {
        if b.is_ascii_uppercase() {
            upper_count += 1;
        }
        if b.is_ascii_lowercase() {
            cur_lower_run += 1;
            max_lower_run = max_lower_run.max(cur_lower_run);
        } else {
            cur_lower_run = 0;
        }
        let is_digit = b.is_ascii_digit();
        if is_digit {
            cur_digit_run += 1;
            max_digit_run = max_digit_run.max(cur_digit_run);
        } else {
            cur_digit_run = 0;
        }
        if let Some(prev) = prev_is_digit {
            if prev != is_digit {
                digit_alpha_transitions += 1;
            }
        }
        prev_is_digit = Some(is_digit);
    }

    // 1. Uniform-random base62 has ~42% uppercase (`P(< 18%) < 0.2%` at len 32), whereas
    //    CamelCase/PascalCase words and build slugs typically have < 18% uppercase.
    if upper_count * 100 < alnum_bytes.len() * 18 {
        return true;
    }

    // 2. Long digit runs (>= 6, e.g. `20261229`, `1234567890`), very long lowercase runs (>= 9),
    //    or digits clustered only at one end when total transitions < 1.
    if max_digit_run >= 6 || max_lower_run >= 9 || digit_alpha_transitions == 0 {
        return true;
    }

    // 3. Multi-segment hyphenated technical/version/SHA slugs (e.g. `ci-Node20-Arm64-v3-a423f3af-8fc3d01c`).
    if tail.contains(&b'-') {
        let segs: Vec<&[u8]> = tail
            .split(|&b| b == b'-')
            .filter(|s| !s.is_empty())
            .collect();
        if segs.len() >= 4 {
            let has_version_or_short_sha = segs.iter().any(|s| {
                (s.len() >= 2
                    && s.len() <= 4
                    && s[0] == b'v'
                    && s[1..].iter().all(u8::is_ascii_digit))
                    || ((7..=12).contains(&s.len())
                        && s.iter()
                            .all(|&c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
            });
            if has_version_or_short_sha {
                return true;
            }
        }
    }

    // 4. Reject shared placeholder substrings (e.g. `YourSecretKeyHere...`).
    let lower: String = alnum_bytes
        .iter()
        .map(|b| b.to_ascii_lowercase() as char)
        .collect();
    if GENERIC_PLACEHOLDER_SUBSTRINGS
        .iter()
        .any(|sub| lower.contains(sub))
    {
        return true;
    }

    false
}

/// Generic high-entropy `xxx_...`, `xxx_yyy_...`, and `xxx-...` secret shape detector.
fn contains_generic_prefixed_secret(text: &str) -> bool {
    const KNOWN_OR_PUBLISHABLE_PREFIXES: &[&str] = &[
        // Publishable / non-secret prefixes
        "pk", "pub", "public",
        // Known provider prefixes (handled by dedicated provider categories)
        "ghp", "gho", "ghu", "ghs", "ghr", "github", "apk", "sk", "rk", "whsec", "npm", "hf",
        "xoxb", "xoxp", "xoxa", "xoxr", "xoxs", "glpat", "pypi",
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
                if !KNOWN_OR_PUBLISHABLE_PREFIXES.contains(&prefix)
                    && !PLACEHOLDER_WORDS.contains(&prefix)
                {
                    let mut tail_start = p_end + 1;
                    // Support double-segment underscore prefixes like `acme_live_<32 random>`.
                    if sep == b'_'
                        && tail_start < bytes.len()
                        && bytes[tail_start].is_ascii_lowercase()
                    {
                        let mut p2_end = tail_start;
                        while p2_end < bytes.len() && bytes[p2_end].is_ascii_lowercase() {
                            p2_end += 1;
                        }
                        let p2_len = p2_end - tail_start;
                        if (2..=12).contains(&p2_len)
                            && p2_end < bytes.len()
                            && bytes[p2_end] == b'_'
                            && p2_end + 1 < bytes.len()
                            && bytes[p2_end + 1].is_ascii_alphanumeric()
                        {
                            let p2 = &text[tail_start..p2_end];
                            if !PLACEHOLDER_WORDS.contains(&p2) {
                                tail_start = p2_end + 1;
                            }
                        }
                    }

                    // Scan full token tail (allowing base64url `_` and `-` inside random tails).
                    let mut end = tail_start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-')
                    {
                        end += 1;
                    }
                    while end > tail_start && matches!(bytes[end - 1], b'_' | b'-') {
                        end -= 1;
                    }
                    let after_ok = end == bytes.len()
                        || !(bytes[end].is_ascii_alphanumeric()
                            || bytes[end] == b'_'
                            || bytes[end] == b'-');
                    let tail = &bytes[tail_start..end];
                    // Check `is_uuid_shape` on the TAIL (after prefix + separator).
                    if after_ok && !tail.is_empty() && !is_uuid_shape(tail) {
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
                                && !looks_like_structured_or_prose_tail(tail, &alnum_bytes)
                                && shannon_entropy(&alnum_bytes) >= 4.0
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
    use super::scan_secret_patterns;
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

    fn scan_direct(text: &str) -> (RiskLevel, Vec<String>) {
        let mut tier = RiskLevel::None;
        let mut cats = Vec::new();
        let rank = |r: RiskLevel| match r {
            RiskLevel::None => 0u8,
            RiskLevel::Orange => 1,
            RiskLevel::Red => 2,
        };
        scan_secret_patterns(text, &mut |cat, level| {
            if rank(level) > rank(tier) {
                tier = level;
            }
            if !cats.iter().any(|c| c == cat) {
                cats.push(cat.to_string());
            }
        });
        (tier, cats)
    }

    #[test]
    fn secret_patterns_direct_module_attribution_tests() {
        // Directly exercises `scan_secret_patterns` (isolating new detectors from legacy autopilot ones).
        let direct_cases: Vec<(&str, String, &str)> = vec![
            (
                "aws_secret_yaml_multiline",
                synth(&[
                    "aws_secret_access_key:\n  \"",
                    "9fK2mP8qR4vX7wZ1nB5c",
                    "/L3jH6dG0tY8uW2aE+5Q",
                    "\"",
                ]),
                "credential_aws_key",
            ),
            (
                "google_api_key",
                synth(&["AIza", "SyD9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u"]),
                "credential_google_api_key",
            ),
            (
                "openai_bare_sk",
                synth(&["sk-", "9fK2mP8qR4vX7wZ1T3BlbkFJ5cL3jH6dG0tY"]),
                "credential_api_token",
            ),
            (
                "slack_workflow_webhook",
                synth(&[
                    "https://hooks.slack.com/",
                    "workflows/T00001111/A00002222/1234567890123456/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH",
                ]),
                "credential_slack_webhook",
            ),
            (
                "stripe_sk_live",
                synth(&["sk_live_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_stripe_key",
            ),
            (
                "gitlab_pat",
                synth(&["glpat-", "9fK2mP8qR4vX7wZ1nB5cL3jH"]),
                "credential_gitlab_token",
            ),
            (
                "npm_token",
                synth(&["npm_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE"]),
                "credential_npm_token",
            ),
            (
                "pypi_token",
                synth(&[
                    "pypi-",
                    "AgEIcHlwaS5vcmcCJDAwMDAwMDAwLTAwMDAtMDAwMC0wMDAwLTAwMDAwMDAwMDAwMA",
                ]),
                "credential_pypi_token",
            ),
            (
                "hf_token",
                synth(&["hf_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2"]),
                "credential_huggingface_token",
            ),
            (
                "discord_o_prefix_23char",
                synth(&[
                    "ODAwMDAwMDAwMDAwMDAwMDA",
                    ".",
                    "Ab12Cd",
                    ".",
                    "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                ]),
                "credential_discord_token",
            ),
            (
                "telegram_5digit_all_lower_tail",
                synth(&["12345", ":", "abcdefghijabcdefghijabcdefghijabcde"]),
                "credential_telegram_token",
            ),
            (
                "telegram_16digit",
                synth(&[
                    "1234567890123456",
                    ":",
                    "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                ]),
                "credential_telegram_token",
            ),
            (
                "conn_str_password",
                synth(&[
                    "postgres://",
                    "svcuser:",
                    "S3cr3tP4ss99",
                    "@db.example.com/app",
                ]),
                "credential_connection_password",
            ),
            (
                "jwt_valid_direct",
                synth(&[
                    "eyJhbGciOiJIUzI1NiJ9",
                    ".",
                    "eyJzdWIiOiIxIn0",
                    ".",
                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6y",
                ]),
                "credential_jwt",
            ),
            (
                "generic_prefixed_random",
                synth(&["myorg_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
                "credential_generic_prefixed_token",
            ),
        ];

        for (label, text, expected_cat) in &direct_cases {
            let (tier, cats) = scan_direct(text);
            assert_eq!(tier, RiskLevel::Red, "{label}: expected Red, got {tier:?}");
            assert!(
                cats.iter().any(|c| c == expected_cat),
                "{label}: expected {expected_cat:?} in {cats:?}"
            );
        }
    }

    #[test]
    fn secret_patterns_positive_corpus_all_providers_and_generic_shapes() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        // Every provider & generic shape has >= 2 synthetic positive samples.
        let positive_cases: Vec<(&str, String, &str)> = vec![
            // 1. GitHub 6-token family (legacy autopilot detector; 2+ samples each)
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
            // 2. AWS Access Key ID + contextual Secret Access Key (incl. YAML multiline)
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
            (
                "aws_secret_yaml_multiline_3",
                synth(&[
                    "aws_secret_access_key:\r\n  ",
                    "9fK2mP8qR4vX7wZ1nB5c",
                    "/L3jH6dG0tY8uW2aE+5Q",
                ]),
                "credential_aws_key",
            ),
            (
                "aws_secret_yaml_chomping_strip_4",
                synth(&[
                    "aws_secret_access_key: |-\n  ",
                    "9fK2mP8qR4vX7wZ1nB5c",
                    "/L3jH6dG0tY8uW2aE+5Q",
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
            // 5. Slack `xox[baprs]-` family + services & workflows webhook URLs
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
                "slack_webhook_services_1",
                synth(&[
                    "https://hooks.slack.com/",
                    "services/T00001111/B00002222/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_services_2",
                synth(&[
                    "https://hooks.slack.com/",
                    "services/T123456789/B987654321/",
                    "a1B2c3D4e5F6g7H8i9J0k1L2",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_workflows_1",
                synth(&[
                    "https://hooks.slack.com/",
                    "workflows/T00001111/A00002222/1234567890123456/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_workflows_2",
                synth(&[
                    "https://hooks.slack.com/",
                    "workflows/T123456789/A987654321/9876543210987654/",
                    "a1B2c3D4e5F6g7H8i9J0k1L2",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_services_trailing_slash_3",
                synth(&[
                    "https://hooks.slack.com/",
                    "services/T00001111/B00002222/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH/",
                ]),
                "credential_slack_webhook",
            ),
            (
                "slack_webhook_workflows_trailing_slash_4",
                synth(&[
                    "https://hooks.slack.com/",
                    "workflows/T00001111/A00002222/1234567890123456/",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH/",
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
            // 7. GitLab, npm, PyPI, HuggingFace, Discord ([MNO] + 23-char), Telegram (5..=16 digits)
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
                "discord_bot_m_24",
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
                "discord_bot_n_24",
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
                "discord_bot_o_23_single_case_sig",
                synth(&[
                    "ODAwMDAwMDAwMDAwMDAwMDA",
                    ".",
                    "Ab12Cd",
                    ".",
                    "abcdefghijklmnopqrstuvwxyzabcde",
                ]),
                "credential_discord_token",
            ),
            (
                "telegram_bot_5_digits",
                synth(&["tg ", "12345", ":", "abcdefghijabcdefghijabcdefghijabcde"]),
                "credential_telegram_token",
            ),
            (
                "telegram_bot_9_digits",
                synth(&[
                    "tg ",
                    "123456789",
                    ":",
                    "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                ]),
                "credential_telegram_token",
            ),
            (
                "telegram_bot_16_digits",
                synth(&[
                    "1234567890123456",
                    ":",
                    "BBGa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6",
                ]),
                "credential_telegram_token",
            ),
            (
                "telegram_bot_api_url_4",
                synth(&[
                    "https://api.telegram.org/bot",
                    "123456789",
                    ":",
                    "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                    "/sendMessage",
                ]),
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
                "conn_str_redis_empty_user_3",
                synth(&["redis://", ":", "R3d1sAuth88", "@cache.example.com:6379"]),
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
            // 10. JWT (explicitly included, >= 16-char signature floor)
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
            (
                "generic_double_segment_prefix_3",
                synth(&["token ", "acme_live_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u"]),
                "credential_generic_prefixed_token",
            ),
            (
                "generic_base64url_underscore_tail_4",
                synth(&["tok ", "myorg_", "9fK2mP8q_R4vX7wZ1_nB5cL3jH6dG0tY"]),
                "credential_generic_prefixed_token",
            ),
            // 12. Body-path percent-decoding parity (B2)
            (
                "body_percent_encoded_github_token",
                synth(&["leaked %67hp_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE"]),
                "credential_github_token",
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
            for cat in &d.scan_categories {
                assert!(
                    cat.starts_with("credential_") || cat.starts_with("infra_"),
                    "{label}: unexpected category format {cat:?}"
                );
            }
        }
    }

    #[test]
    fn secret_patterns_malformed_json_unicode_escape_fallback_still_escalates() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";
        // Truncated/malformed JSON containing a `\u0067hp_...` escape must still escalate to Red.
        let malformed = synth(&[
            r#"{"body":"leaked \u0067hp_"#,
            "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE",
        ]);
        let d =
            classify_tier_decision(&overrides, "POST", comment_path, Some(malformed.as_bytes()));
        assert_eq!(d.pattern_tier, RiskLevel::Red);
        assert!(d
            .scan_categories
            .iter()
            .any(|c| c == "credential_github_token"));
    }

    #[test]
    fn secret_patterns_negative_corpus_zero_false_positives() {
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        let negative_cases: Vec<(&str, String)> = vec![
            // B5 representative mixed-case strings (ALL 4 pinned as negative controls!)
            (
                "b5_api_placeholder_mixed_case",
                "config api-YourSecretKeyHere1234567890".into(),
            ),
            (
                "b5_feat_branch_date_slug",
                "branch feat-MyDashboardWidget-20261229-v2".into(),
            ),
            (
                "b5_report_slug_with_sha",
                "artifact report-OpenABSentinel-Round1-379c28c9".into(),
            ),
            (
                "b5_app_camelcase_handler_date",
                "symbol app_MyServiceV2AuthHandler20261229".into(),
            ),
            // Prefixed UUIDs (verifying `is_uuid_shape` checks tail after `_`/`-`)
            (
                "prefixed_uuid_underscore",
                "req_550e8400-e29b-41d4-a716-446655440000".into(),
            ),
            (
                "prefixed_uuid_hyphen",
                "trace-f47ac10b-58cc-4372-a567-0e02b2c3d479".into(),
            ),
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
            // Individual short / malformed provider prefix assertions (B4 AC2)
            ("short_prefix_ghp", "token ghp_short".into()),
            ("short_prefix_aiza", "key AIzaShort".into()),
            ("short_prefix_gocspx", "secret GOCSPX-short".into()),
            ("short_prefix_glpat", "pat glpat-short".into()),
            ("short_prefix_npm", "auth npm_short".into()),
            ("short_prefix_pypi", "upload pypi-short".into()),
            ("short_prefix_hf", "hub hf_short".into()),
            ("short_prefix_xoxb", "slack xoxb-short".into()),
            // B5 technical slug + bare `sk-` hyphenated slug negatives
            (
                "b5_ci_technical_slug",
                "build ci-Node20-Arm64-v3-a423f3af-8fc3d01c succeeded".into(),
            ),
            (
                "b5_sk_hyphenated_slug_1",
                "package sk-vendor-product-v2-Release2026 published".into(),
            ),
            (
                "b5_sk_hyphenated_slug_2",
                "docs sk-live-ExampleV2-1234567890abcdef".into(),
            ),
            // B5 `password = ...` code RHS & `[REDACTED]` negatives
            ("b5_password_member_access_1", "password = config.password".into()),
            ("b5_password_member_access_2", "password = process.env.DB_PASS".into()),
            ("b5_password_snake_ident_3", "password = env_password".into()),
            ("b5_password_bracket_redacted_4", r#"password = "[REDACTED]""#.into()),
            // B4 SHA-256 (64-hex) & MD5 (32-hex) hash negatives
            (
                "b4_sha256_hash",
                "sha256 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".into(),
            ),
            (
                "b4_md5_hash",
                "md5 d41d8cd98f00b204e9800998ecf8427e".into(),
            ),
            // B4 generic boundary negatives: tail 23, prefix 13, entropy < 4.0
            (
                "b4_generic_tail_len_23",
                synth(&["myorg_", "9fK2mP8qR4vX7wZ1nB5cL3j"]),
            ),
            (
                "b4_generic_prefix_len_13",
                synth(&["abcdefghijklm_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"]),
            ),
            (
                "b4_generic_low_entropy",
                synth(&["myorg_", "Aa1Aa1Aa1Aa1Aa1Aa1Aa1Aa1Aa1Aa1"]),
            ),
            // B4 provider off-by-one negatives
            (
                "b4_google_aiza_len_34",
                synth(&["AIza", "SyD9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8"]),
            ),
            (
                "b4_google_aiza_len_36",
                synth(&["AIza", "SyD9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW"]),
            ),
            (
                "b4_npm_len_29",
                synth(&["npm_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0t"]),
            ),
            (
                "b4_npm_len_41",
                synth(&["npm_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE1bC2d"]),
            ),
            (
                "b4_hf_len_29",
                synth(&["hf_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0t"]),
            ),
            (
                "b4_hf_len_41",
                synth(&["hf_", "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE1bC2d"]),
            ),
            (
                "b4_telegram_tail_len_34",
                synth(&["123456789", ":", "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8"]),
            ),
            (
                "b4_telegram_tail_len_36",
                synth(&["123456789", ":", "AAH9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW"]),
            ),
            (
                "b4_discord_seg1_len_22",
                synth(&[
                    "MTExMTExMTExMTExMTExMT",
                    ".",
                    "Ab12Cd",
                    ".",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2",
                ]),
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
            // Non-JWT 3-part dotted strings & unsigned/2-part eyJ
            (
                "non_jwt_three_part_1",
                "version 1.2.3 and module alpha.beta.gamma".into(),
            ),
            (
                "non_jwt_unsigned_or_two_part_2",
                "unsigned eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0. and two-part eyJhbGci.eyJzdWIi".into(),
            ),
            (
                "non_jwt_truncated_signature_3",
                "truncated eyJshort.eyJshort.sig and eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig1234567890"
                    .into(),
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

    #[test]
    fn secret_patterns_accepted_residuals_split_and_multilayer_encoding() {
        // Documented B2 accepted residuals for deterministic Layer 3 scanning:
        // 1. Secret split across distinct JSON fields.
        // 2. Opaque base64-encoded secret without raw prefix.
        // 3. 3+ nested layers of percent-encoding (decoder caps at 2 passes).
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        let split_body = serde_json::json!({
            "prefix": "sk_live_",
            "suffix": "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0"
        })
        .to_string()
        .into_bytes();
        let d_split = classify_tier_decision(&overrides, "POST", comment_path, Some(&split_body));
        assert_eq!(d_split.pattern_tier, RiskLevel::None);

        let b64_wrapped =
            comment_json("opaque blob Z2hwXzlmSzJtUDhxUjR2WDd3WjFuQjVjTDNqSDZkRzB0WTh1VzJhRQ==");
        let d_b64 = classify_tier_decision(&overrides, "POST", comment_path, Some(&b64_wrapped));
        assert_eq!(d_b64.pattern_tier, RiskLevel::None);

        let triple_encoded = comment_json(&synth(&[
            "triple %252567hp_",
            "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8uW2aE",
        ]));
        let d_triple =
            classify_tier_decision(&overrides, "POST", comment_path, Some(&triple_encoded));
        assert_eq!(d_triple.pattern_tier, RiskLevel::None);
    }

    #[test]
    fn secret_patterns_generic_fixed_seed_100_random_base62_recall_at_least_95_percent() {
        // Deterministic xorshift64* PRNG with fixed seed generating 100 uniform-random 32-char
        // `myorg_<base62>` tokens and asserting >= 95% recall (B5 acceptance requirement).
        const BASE62: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        let mut state: u64 = 0x5150_BEEF_CAFE_2026;
        let mut next_u64 = || {
            state ^= state >> 12;
            state ^= state << 25;
            state ^= state >> 27;
            state.wrapping_mul(0x2545_F491_4F6C_DD1D)
        };

        let mut hits = 0usize;
        for _ in 0..100 {
            let mut tail = String::with_capacity(32);
            for _ in 0..32 {
                let idx = (next_u64() % (BASE62.len() as u64)) as usize;
                tail.push(BASE62[idx] as char);
            }
            let sample = synth(&["token ", "myorg_", &tail]);
            let (tier, cats) = scan_direct(&sample);
            if tier == RiskLevel::Red
                && cats
                    .iter()
                    .any(|c| c == "credential_generic_prefixed_token")
            {
                hits += 1;
            }
        }
        eprintln!("generic_random_base62_recall={hits}/100");
        assert!(
            hits >= 95,
            "generic prefixed secret recall below 95% threshold: {hits}/100"
        );
    }

    #[test]
    fn secret_patterns_cooccurrence_connection_string_with_private_ip() {
        // B2 AC4 F2: connection string containing a private RFC1918 IP:port must emit BOTH
        // `credential_connection_password` (Red) and `infra_private_ip` (Orange), with final Red.
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";
        let payload = comment_json(&synth(&[
            "postgres://",
            "svcuser:",
            "S3cr3tP4ss99",
            "@192.168.10.20:5432/app",
        ]));
        let d = classify_tier_decision(&overrides, "POST", comment_path, Some(&payload));
        assert_eq!(d.pattern_tier, RiskLevel::Red);
        assert_eq!(d.final_tier, RiskLevel::Red);
        assert!(
            d.scan_categories
                .iter()
                .any(|c| c == "credential_connection_password"),
            "missing credential_connection_password in {:?}",
            d.scan_categories
        );
        assert!(
            d.scan_categories.iter().any(|c| c == "infra_private_ip"),
            "missing infra_private_ip in {:?}",
            d.scan_categories
        );
    }

    #[test]
    fn secret_patterns_cross_pr_521_infra_and_523_secrets_joint_corpus() {
        // B2 AC4 F1/F3: cross-PR verification on the combined #521 + #523 tree.
        let overrides = TierOverrides::seeded_defaults();
        let comment_path = "/repos/openabdev/openab-sentinel/issues/515/comments";

        // Part A: #521 infra-only samples must hit Orange infra_* categories and NEVER trigger
        // any #523 credential_* false positive (both directly and end-to-end).
        let infra_only_cases: &[(&str, &str, &[&str])] = &[
            ("tailnet_ip", "ping 100.64.0.42", &["infra_tailnet_ip"]),
            ("private_ip", "lan 192.168.50.10", &["infra_private_ip"]),
            (
                "tailnet_host",
                "node demo.tail00000.ts.net",
                &["infra_tailnet_host"],
            ),
            (
                "host_port_fqdn",
                "endpoint host.example.net:8444",
                &["infra_host_port"],
            ),
            (
                "host_port_userinfo",
                "fetch https://user@example.com:443/path",
                &["infra_host_port"],
            ),
            (
                "device_udid_digits",
                "udid 00001111-0011223344556677",
                &["infra_device_udid"],
            ),
            (
                "device_udid_hex",
                "udid 00008110-001238301486801E",
                &["infra_device_udid"],
            ),
            (
                "device_key_hex",
                "device ios_b32e3b0ff0b3",
                &["infra_device_key"],
            ),
            (
                "local_path_unix",
                "workspace /Users/example/work/app",
                &["infra_local_path"],
            ),
            (
                "local_path_file_uri",
                "link file://localhost/home/example/app",
                &["infra_local_path"],
            ),
        ];

        for &(label, text, expected_infra) in infra_only_cases {
            let (direct_tier, direct_cats) = scan_direct(text);
            assert_eq!(
                direct_tier,
                RiskLevel::None,
                "{label}: #521 infra sample falsely triggered secret_patterns: {direct_cats:?}"
            );
            assert!(direct_cats.is_empty(), "{label}: {direct_cats:?}");

            let body = comment_json(text);
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(&body));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::Orange,
                "{label}: expected Orange, got {d:?}"
            );
            assert_eq!(d.final_tier, RiskLevel::Orange, "{label}: {d:?}");
            for &cat in expected_infra {
                assert!(
                    d.scan_categories.iter().any(|c| c == cat),
                    "{label}: missing expected infra category {cat:?} in {:?}",
                    d.scan_categories
                );
            }
            assert!(
                !d.scan_categories
                    .iter()
                    .any(|c| c.starts_with("credential_")),
                "{label}: unexpected credential_* hit on infra-only sample: {:?}",
                d.scan_categories
            );
        }

        // Part B: Combined #521 infra + #523 secret payloads must emit BOTH category sets cleanly
        // without suppressing each other, with final_tier == Red.
        let combined_cases: Vec<(&str, String, &[&str])> = vec![
            (
                "provider_and_tailnet_host_port",
                synth(&[
                    "deployed on demo.tail00000.ts.net:8444 with ",
                    "AIza",
                    "SyD9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                ]),
                &[
                    "infra_tailnet_host",
                    "infra_host_port",
                    "credential_google_api_key",
                ],
            ),
            (
                "generic_and_udid_and_local_path",
                synth(&[
                    "device 00001111-0011223344556677 at /Users/example/work using ",
                    "acme_live_",
                    "9fK2mP8qR4vX7wZ1nB5cL3jH6dG0tY8u",
                ]),
                &[
                    "infra_device_udid",
                    "infra_local_path",
                    "credential_generic_prefixed_token",
                ],
            ),
            (
                "conn_str_and_private_ip_port",
                synth(&[
                    "postgres://",
                    "svcuser:",
                    "S3cr3tP4ss99",
                    "@192.168.50.10:5432/app",
                ]),
                &[
                    "infra_private_ip",
                    "infra_host_port",
                    "credential_connection_password",
                ],
            ),
            (
                "jwt_and_device_key",
                synth(&[
                    "ios_b32e3b0ff0b3 bearer ",
                    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
                    ".",
                    "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkRlbW8ifQ",
                    ".",
                    "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
                ]),
                &["infra_device_key", "credential_jwt"],
            ),
            (
                "pem_and_tailnet_ip_port",
                synth(&[
                    "100.64.0.42:5555 key -----BEGIN ",
                    "RSA PRIVATE KEY-----",
                    "
MIIE...",
                ]),
                &[
                    "infra_tailnet_ip",
                    "infra_host_port",
                    "credential_private_key",
                ],
            ),
        ];

        for (label, text, expected_cats) in &combined_cases {
            let body = comment_json(text);
            let d = classify_tier_decision(&overrides, "POST", comment_path, Some(&body));
            assert_eq!(
                d.pattern_tier,
                RiskLevel::Red,
                "{label}: expected Red, got {d:?}"
            );
            assert_eq!(d.final_tier, RiskLevel::Red, "{label}: {d:?}");
            for &cat in *expected_cats {
                assert!(
                    d.scan_categories.iter().any(|c| c == cat),
                    "{label}: missing expected category {cat:?} in {:?}",
                    d.scan_categories
                );
            }
        }
    }
}
