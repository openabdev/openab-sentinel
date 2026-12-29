//! Deterministic mapping from HTTP method, GitHub REST path, and request body to
//! human-readable Sentinel Gate card display fields (`#126` action-first card face).
//!
//! No LLM or heuristic generation is used here. Raw `METHOD /path` is retained only in
//! [`CardDisplay::raw_action`] for detail views.

pub use ap_core::github::{
    merge_is_unpinned_passthrough, pinned_merge_head_sha, strip_reserved_unpinned_badge,
    MERGE_UNPINNED_SHA_BADGE,
};
use http::HeaderMap;
pub use sentinel_gate_core::DisplayLocale;
use sentinel_gate_core::{DecodedPayload, PayloadField};
use serde_json::Value;

const MAX_DISPLAY_TITLE_CHARS: usize = 120;
const MAX_REF_CHARS: usize = 120;
pub const MAX_REASON_CHARS: usize = 140;
pub const MAX_GITHUB_LOGIN_CHARS: usize = 39;
/// Maximum Unicode scalar characters for the single-line card-face payload preview (`#272`).
pub const MAX_PAYLOAD_PREVIEW_CHARS: usize = 120;
/// Maximum UTF-8 bytes stored per decoded payload field on the server (`#272`).
///
/// Set to 256 KiB (4× GitHub's own 65,536-char issue/PR/comment body limit) so real GitHub
/// bodies are never truncated for scrolling approvers, while still bounding WebSocket frame
/// size and in-memory event storage against pathological multi-MB payloads.
pub const MAX_PAYLOAD_FIELD_BYTES: usize = 262_144;
/// Maximum total UTF-8 bytes across all fields of a single decoded payload (`#279`).
///
/// Set to 512 KiB (fits 2× full 65,536-char 3-byte CJK GitHub bodies untruncated) while
/// capping worst-case per-event memory and WebSocket frame size strictly at 512 KiB.
pub const MAX_PAYLOAD_TOTAL_BYTES: usize = 512 * 1024;
/// Maximum UTF-8 bytes stored for a decoded single-line URL payload field (`#463`).
pub const MAX_PAYLOAD_URL_BYTES: usize = 4096;
pub const SENTINEL_REASON_HEADER: &str = "x-sentinel-reason";
pub const MISSING_REASON_LABEL: &str = "未提供理由";
/// Honest display fallback when target title enrichment was attempted and failed (`#481`).
pub const UNAVAILABLE_TITLE_LABEL: &str = "未取得標題";

const MAX_UNMAPPED_PATH_CHARS: usize = 80;

/// Closed verb set allowed for mapped card-face headlines (`#229`, extended by `#278`, `#499`, `#537`).
pub const ALLOWED_ACTION_VERBS: &[&str] = &[
    "開",
    "建立",
    "貼",
    "改",
    "刪",
    "合併",
    "關閉",
    "重開",
    "重跑",
    "取消",
    "強制取消",
    "觸發",
];

/// Closed English verb set mirroring [`ALLOWED_ACTION_VERBS`] (`#311`, extended by `#499`).
pub const ALLOWED_ACTION_VERBS_EN: &[&str] = &[
    "Open", "Create", "Add", "Edit", "Update", "Delete", "Remove", "Merge", "Close", "Reopen",
    "Rerun", "Cancel", "Force", "Trigger",
];

/// Generic zero-information titles banned from approval card headlines (`#229`).
/// Every card title must state a concrete operation and resource.
pub const BANNED_VAGUE_TITLES: &[&str] = &[
    "調整設定",
    "更新資源",
    "執行操作",
    "修改設定",
    "一般操作",
    "其他操作",
    "未知操作",
];

/// Sanitize an acting GitHub login string strictly to `[A-Za-z0-9-]` (or `<slug>[bot]` for
/// GitHub App bot identities), max 39 chars total.
/// Returns `None` if empty, overlong, or containing invalid characters (spaces, `@`, `/`, etc.).
pub fn sanitize_github_login(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_GITHUB_LOGIN_CHARS {
        return None;
    }
    let base = trimmed.strip_suffix("[bot]").unwrap_or(trimmed);
    if base.is_empty() || base.starts_with('-') || base.ends_with('-') {
        return None;
    }
    if base.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Some(trimmed.to_string())
    } else {
        None
    }
}

/// Extract, optionally percent-decode, sanitize, and truncate `X-Sentinel-Reason` (at 140 chars).
///
/// This header is untrusted caller-self-reported metadata strictly for human review and audit logs.
/// It must NEVER influence policy decisions, risk tiers, or pattern scanning.
pub fn extract_sentinel_reason(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(SENTINEL_REASON_HEADER)?.to_str().ok()?;
    sanitize_sentinel_reason(raw)
}

/// Returns `true` for every Unicode General Category `Cf` (Format) character as of Unicode
/// 15.0.0 (170 code points across 21 ranges, generated from Python `unicodedata.category == "Cf"`).
/// Stripping all `Cf` code points prevents zero-width, bidi, and Unicode Tag smuggling in
/// untrusted human-facing card text.
fn is_unicode_format_char(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061C}'
            | '\u{06DD}'
            | '\u{070F}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// Sanitize a raw `X-Sentinel-Reason` string: percent-decode UTF-8 if present, strip Unicode
/// format/bidi characters, replace control characters/newlines with spaces, collapse whitespace,
/// and truncate to [`MAX_REASON_CHARS`] with `…`.
pub fn sanitize_sentinel_reason(raw: &str) -> Option<String> {
    let decoded = percent_decode_utf8(raw);
    let collapsed: String = decoded
        .chars()
        .filter(|&c| !is_unicode_format_char(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let normalized = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    if normalized.is_empty() {
        return None;
    }
    let char_count = normalized.chars().count();
    if char_count <= MAX_REASON_CHARS {
        Some(normalized)
    } else {
        let mut out: String = normalized.chars().take(MAX_REASON_CHARS - 1).collect();
        out.push('…');
        Some(out)
    }
}

/// Best-effort UTF-8 percent-decoding for HTTP header values containing `%XX` escapes.
/// Falls back to the original string if any sequence is malformed or yields invalid UTF-8.
fn percent_decode_utf8(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return input.to_string();
            }
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            match (hi, lo) {
                (Some(h), Some(l)) => {
                    out.push(((h << 4) | l) as u8);
                    i += 3;
                }
                _ => return input.to_string(),
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap_or_else(|_| input.to_string())
}

/// Human-readable card display metadata derived deterministically from a held request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardDisplay {
    /// Primary action verb headline rendered on the card face (e.g. `合併 PR #42`).
    pub action: String,
    /// Secondary title line (e.g. enriched PR title). Empty when `action` already carries the summary.
    pub title: String,
    /// Repository (`owner/repo`) when matched, otherwise the fallback target host.
    pub target: String,
    /// Raw `"METHOD /path"` retained solely for detail views (never the card-face headline).
    pub raw_action: String,
    /// Known repo visibility (`"private"` or `"public"`), or `None` when unknown.
    pub visibility: Option<String>,
    /// `true` if a deterministic route mapping matched; `false` for unmapped fallback routes.
    pub mapped: bool,
    /// Optional server-decoded plain-text request payload for card preview and detail view (`#272`).
    /// Strictly display-only; never enters allow/hold/deny decisions or pattern-scan output.
    pub payload: Option<DecodedPayload>,
}

/// Convert an optional `repo_private` boolean into the wire visibility string.
pub fn visibility_from_bool(repo_private: Option<bool>) -> Option<String> {
    repo_private.map(|is_priv| {
        if is_priv {
            "private".to_string()
        } else {
            "public".to_string()
        }
    })
}

/// Strip Unicode format/control chars and any attacker-controlled occurrences of
/// [`MERGE_UNPINNED_SHA_BADGE`] from untrusted merge title text before canonical formatting.
fn sanitize_untrusted_merge_title(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|&c| !is_unicode_format_char(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    let stripped = strip_reserved_unpinned_badge(&cleaned);
    if BANNED_VAGUE_TITLES.iter().any(|b| stripped.contains(b)) {
        String::new()
    } else {
        stripped
    }
}

/// Format a title with one canonical server-controlled [`MERGE_UNPINNED_SHA_BADGE`] suffix,
/// stripping any attacker-controlled occurrences first and budgeting any non-empty prefix so
/// the combined string never exceeds [`MAX_DISPLAY_TITLE_CHARS`] and the badge is never truncated.
fn append_unpinned_sha_badge(title: &str) -> String {
    let stripped = sanitize_untrusted_merge_title(title);
    if stripped.is_empty() {
        return MERGE_UNPINNED_SHA_BADGE.to_string();
    }
    let suffix = format!(" · {MERGE_UNPINNED_SHA_BADGE}");
    // Reserve 1 char for the trailing `…` that `sanitize_single_line` appends on truncation.
    let max_prefix_chars = MAX_DISPLAY_TITLE_CHARS
        .saturating_sub(suffix.chars().count())
        .saturating_sub(1);
    let prefix = sanitize_single_line(&stripped, max_prefix_chars);
    if prefix.is_empty() {
        MERGE_UNPINNED_SHA_BADGE.to_string()
    } else {
        format!("{prefix}{suffix}")
    }
}

/// Attach [`MERGE_UNPINNED_SHA_BADGE`] to the card-face `title` when `card` is an unpinned
/// passthrough `github.pull_request.merge` on `route` (using the shared
/// [`merge_is_unpinned_passthrough`] predicate) (`#436`).
///
/// Pinned merge cards strip any attacker-controlled badge marker from `base_title`; non-merge
/// cards are returned unchanged.
pub fn merge_card_title_for_card(
    base_title: &str,
    route: &ap_core::config::Route,
    card: &ap_core::github::GitHubCard,
) -> String {
    if card.action_class != "github.pull_request.merge" {
        return base_title.to_string();
    }
    if merge_is_unpinned_passthrough(route, card) {
        return append_unpinned_sha_badge(base_title);
    }
    sanitize_card_title(&sanitize_untrusted_merge_title(base_title))
}

/// Format a trusted server-controlled prefix (e.g. PR review event `"APPROVE"`) followed by
/// an untrusted enriched title suffix, strictly bounded to [`MAX_DISPLAY_TITLE_CHARS`] so the
/// prefix is never truncated (`#481`).
fn format_prefixed_card_title(prefix: &str, untrusted_suffix: &str) -> String {
    let clean_suffix = sanitize_card_title(untrusted_suffix);
    if clean_suffix.is_empty() {
        return prefix.to_string();
    }
    let sep = " · ";
    let max_suffix_chars = MAX_DISPLAY_TITLE_CHARS
        .saturating_sub(prefix.chars().count())
        .saturating_sub(sep.chars().count())
        .saturating_sub(1);
    if max_suffix_chars == 0 {
        return prefix.to_string();
    }
    let bounded = sanitize_single_line(&clean_suffix, max_suffix_chars);
    if bounded.is_empty() {
        prefix.to_string()
    } else {
        format!("{prefix}{sep}{bounded}")
    }
}

/// Format an enriched workflow name alongside its run ID (`"{workflow} · run #{run_id}"`),
/// reserving space for the run ID suffix so the combined string never exceeds
/// [`MAX_DISPLAY_TITLE_CHARS`] (`#499`).
fn format_workflow_run_title(workflow: &str, run_id: &str) -> String {
    let clean_wf = sanitize_card_title(workflow);
    let suffix = format!(" · run #{run_id}");
    if clean_wf.is_empty() {
        return format!("run #{run_id}");
    }
    let max_wf_chars = MAX_DISPLAY_TITLE_CHARS
        .saturating_sub(suffix.chars().count())
        .saturating_sub(1);
    if max_wf_chars == 0 {
        return format!("run #{run_id}");
    }
    let bounded_wf = sanitize_single_line(&clean_wf, max_wf_chars);
    if bounded_wf.is_empty() {
        format!("run #{run_id}")
    } else {
        format!("{bounded_wf}{suffix}")
    }
}

fn extract_pr_review_event(body: Option<&[u8]>) -> Option<String> {
    let json_body = body.and_then(|b| serde_json::from_slice::<Value>(b).ok());
    json_str_field(json_body.as_ref(), "event", 32)
        .map(|e| e.to_ascii_uppercase())
        .filter(|e| {
            matches!(
                e.as_str(),
                "APPROVE" | "REQUEST_CHANGES" | "COMMENT" | "PENDING"
            )
        })
}

/// Compute the post-enrichment card-face `title` update for `update_hold_display_metadata` (`#436`, `#481`).
pub fn enriched_card_title(
    route: &ap_core::config::Route,
    card: &ap_core::github::GitHubCard,
) -> Option<String> {
    enriched_card_title_for_request(route, card, &card.method, &card.path, None)
}

/// Request-aware post-enrichment card-face `title` update for `update_hold_display_metadata` (`#436`, `#481`).
///
/// - Merge cards preserve the `#436` pinned/unpinned SHA badge invariant; when enrichment was
///   attempted and failed (`lookup_failed`) on an unpinned merge without a title, it honestly
///   marks [`UNAVAILABLE_TITLE_LABEL`] alongside [`MERGE_UNPINNED_SHA_BADGE`].
/// - Non-merge PR/issue cards display the sanitized enriched target title, preserve PR review
///   `event` prefixes (e.g. `APPROVE · <title>`), avoid clobbering body-supplied PATCH titles
///   on `lookup_failed`, and otherwise mark [`UNAVAILABLE_TITLE_LABEL`] on `lookup_failed`.
pub fn enriched_card_title_for_request(
    route: &ap_core::config::Route,
    card: &ap_core::github::GitHubCard,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
) -> Option<String> {
    // Treat any attempted or credential-missing enrichable lookup that yielded no usable
    // sanitized title as unavailable so cards show UNAVAILABLE_TITLE_LABEL instead of blank.
    let title_unavailable = matches!(
        card.enrichment_status.as_str(),
        "lookup_failed" | "no_credential" | "resolved" | "partial"
    );
    if card.action_class != "github.pull_request.merge" {
        let method_upper = method.trim().to_ascii_uppercase();
        // Body-supplied PATCH title always wins over enrichment (both on success and failure).
        if method_upper == "PATCH" {
            let json_body = body.and_then(|b| serde_json::from_slice::<Value>(b).ok());
            if json_card_title_field(json_body.as_ref(), "title").is_some() {
                return None;
            }
        }

        let sanitized = card
            .pr_title
            .as_deref()
            .map(sanitize_card_title)
            .filter(|s| !s.is_empty());

        let clean_path = strip_query_and_fragment(path);
        let segs: Vec<&str> = clean_path
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();

        if method_upper == "POST"
            && segs.len() == 6
            && segs[0] == "repos"
            && segs[3] == "pulls"
            && segs[5] == "reviews"
        {
            if let Some(event) = extract_pr_review_event(body) {
                return match sanitized {
                    Some(title) => Some(format_prefixed_card_title(&event, &title)),
                    None if title_unavailable => {
                        Some(format_prefixed_card_title(&event, UNAVAILABLE_TITLE_LABEL))
                    }
                    None => None,
                };
            }
        }

        if method_upper == "POST"
            && segs.len() == 7
            && segs[0] == "repos"
            && segs[3] == "actions"
            && segs[4] == "runs"
            && matches!(
                segs[6],
                "rerun" | "rerun-failed-jobs" | "cancel" | "force-cancel"
            )
        {
            let run_id = sanitize_single_line(&percent_decode_utf8(segs[5]), 32);
            return match sanitized {
                Some(workflow) if !run_id.is_empty() => {
                    Some(format_workflow_run_title(&workflow, &run_id))
                }
                Some(workflow) => Some(workflow),
                // Preserve initial `run #{id}` subtitle when enrichment fails or has no credential.
                None => None,
            };
        }

        if let Some(title) = sanitized {
            return Some(title);
        }

        if title_unavailable {
            return Some(UNAVAILABLE_TITLE_LABEL.to_string());
        }

        return None;
    }

    let sanitized_pr_title = card
        .pr_title
        .as_deref()
        .map(sanitize_untrusted_merge_title)
        .map(|s| sanitize_card_title(&s))
        .filter(|s| !s.is_empty());
    if let Some(sha) = pinned_merge_head_sha(route, card) {
        return match sanitized_pr_title {
            Some(title) => Some(title),
            None => {
                let short_sha: String = sha.chars().take(7).collect();
                Some(format!("SHA {short_sha}"))
            }
        };
    }
    let base = sanitized_pr_title.unwrap_or_else(|| {
        if card.graphql_mutation.as_deref() == Some("mergePullRequest") {
            "GraphQL mergePullRequest".to_string()
        } else if title_unavailable {
            UNAVAILABLE_TITLE_LABEL.to_string()
        } else {
            String::new()
        }
    });
    Some(append_unpinned_sha_badge(&base))
}

/// Deterministically map a held request into human-readable [`CardDisplay`] fields.
///
/// Logs a structured line to stderr when a route is unmapped so missing mappings stay visible.
pub fn map_card_display(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fallback_target: &str,
    enriched_title: Option<&str>,
    repo_private: Option<bool>,
) -> CardDisplay {
    map_card_display_localized(
        method,
        path,
        body,
        fallback_target,
        enriched_title,
        repo_private,
        DisplayLocale::ZhHant,
    )
}

/// Locale-aware variant of [`map_card_display`] (`#311`).
///
/// Strictly display-only; never participates in authorization, signing, risk, or decisions.
pub fn map_card_display_localized(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fallback_target: &str,
    enriched_title: Option<&str>,
    repo_private: Option<bool>,
    locale: DisplayLocale,
) -> CardDisplay {
    let display = build_card_display_localized(
        method,
        path,
        body,
        fallback_target,
        enriched_title,
        repo_private,
        locale,
    );
    if !display.mapped {
        let method_upper = method.trim().to_ascii_uppercase();
        let clean_path = strip_query_and_fragment(path);
        eprintln!(
            "auth-proxy: card_mapping_unmapped method={} path={}",
            method_upper, clean_path
        );
    }
    display
}

/// Pure version of [`map_card_display`] without stderr logging (for direct unit testing).
///
/// Mapped titles strictly obey the `#229` closed grammar (extended by `#278`): `動詞＋名詞（＋編號）`,
/// where `動詞` is strictly one of [`ALLOWED_ACTION_VERBS`] (`開` / `改` / `刪` / `合併` / `關閉` / `重開`).
/// Repository identity (`owner/repo`) is always placed in [`CardDisplay::target`] which is
/// rendered directly on the card face beneath the headline.
/// Operations that do not fit the 6-verb grammar fall back to `"METHOD resource_type"` and
/// remain flagged `mapped: false` pending Owner ruling.
pub fn build_card_display(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fallback_target: &str,
    enriched_title: Option<&str>,
    repo_private: Option<bool>,
) -> CardDisplay {
    build_card_display_localized(
        method,
        path,
        body,
        fallback_target,
        enriched_title,
        repo_private,
        DisplayLocale::ZhHant,
    )
}

/// Locale-aware pure version of [`build_card_display`] (`#311`).
///
/// Renders headlines for the full closed 6-verb grammar (`開`/`改`/`刪`/`合併`/`關閉`/`重開`
/// and their English equivalents) in `DisplayLocale::ZhHant` (default) or `DisplayLocale::En`.
/// Strictly display-only; never participates in authorization, signing, risk, or decisions.
pub fn build_card_display_localized(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fallback_target: &str,
    enriched_title: Option<&str>,
    repo_private: Option<bool>,
    locale: DisplayLocale,
) -> CardDisplay {
    let is_en = locale == DisplayLocale::En;
    let method_upper = method.trim().to_ascii_uppercase();
    let clean_path = strip_query_and_fragment(path);
    let raw_action = format!("{method_upper} {clean_path}");
    let visibility = visibility_from_bool(repo_private);
    let enriched = enriched_title
        .map(sanitize_card_title)
        .filter(|t| !t.is_empty());

    let segs: Vec<&str> = clean_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    // GraphQL endpoint: POST /graphql
    if method_upper == "POST" && segs.as_slice() == ["graphql"] {
        let payload = decode_request_payload(&method_upper, &segs, body, enriched.as_deref());
        if let Some((action, title)) = map_graphql_display_localized(body, locale) {
            return CardDisplay {
                action,
                title,
                target: fallback_target.to_string(),
                raw_action,
                visibility,
                mapped: true,
                payload,
            };
        }
        return CardDisplay {
            action: "POST graphql".to_string(),
            title: graphql_batch_title(body).unwrap_or_default(),
            target: fallback_target.to_string(),
            raw_action,
            visibility,
            mapped: false,
            payload,
        };
    }

    if segs.len() >= 3 && segs[0] == "repos" {
        let owner = segs[1];
        let repo = segs[2];
        let target = format!("{owner}/{repo}");
        let rest = &segs[3..];
        let json_body = body.and_then(|b| serde_json::from_slice::<Value>(b).ok());
        let payload = decode_request_payload(&method_upper, &segs, body, enriched.as_deref());

        let mapped = match (method_upper.as_str(), rest) {
            // --- Issues ---
            ("POST", ["issues"]) => {
                let title = json_card_title_field(json_body.as_ref(), "title").unwrap_or_default();
                let action = if is_en { "Open issue" } else { "開 issue" };
                Some((action.to_string(), title))
            }
            ("PATCH", ["issues", n]) => {
                let state_verb = patch_state_verb_localized(body, locale);
                let verb = state_verb.unwrap_or(if is_en { "Update" } else { "改" });
                let suffix = if state_verb.is_some() && patch_has_other_fields(body) {
                    if is_en {
                        " (+other changes)"
                    } else {
                        "（+其他變更）"
                    }
                } else {
                    ""
                };
                let title = json_card_title_field(json_body.as_ref(), "title")
                    .or_else(|| enriched.clone())
                    .unwrap_or_default();
                Some((format!("{verb} issue #{n}{suffix}"), title))
            }
            ("DELETE", ["issues", n]) => {
                let action = if is_en {
                    format!("Delete issue #{n}")
                } else {
                    format!("刪 issue #{n}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- Issue / PR Comments ---
            ("POST", ["issues", n, "comments"]) => {
                let action = if is_en {
                    format!("Post comment on issue #{n}")
                } else {
                    format!("開 issue #{n} 評論")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("PATCH", ["issues", "comments", id]) => {
                let action = if is_en {
                    format!("Edit comment #{id}")
                } else {
                    format!("改 評論 #{id}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["issues", "comments", id]) => {
                let action = if is_en {
                    format!("Delete comment #{id}")
                } else {
                    format!("刪 評論 #{id}")
                };
                Some((action, String::new()))
            }

            // --- Issue Labels ---
            ("POST", ["issues", n, "labels"]) => {
                let labels = extract_label_names(json_body.as_ref());
                let action = match (is_en, labels) {
                    (true, Some(l)) => format!("Add label {l} to issue #{n}"),
                    (true, None) => format!("Add labels to issue #{n}"),
                    (false, Some(l)) => format!("貼 label {l} 到 issue #{n}"),
                    (false, None) => format!("貼 label 到 issue #{n}"),
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("PUT", ["issues", n, "labels"]) => {
                let labels = extract_label_names(json_body.as_ref());
                let action = match (is_en, labels) {
                    (true, Some(l)) => format!("Update labels on issue #{n}: {l}"),
                    (true, None) => format!("Update labels on issue #{n}"),
                    (false, Some(l)) => format!("改 issue #{n} label {l}"),
                    (false, None) => format!("改 issue #{n} label"),
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["issues", n, "labels", name]) => {
                let label_name = sanitize_single_line(&percent_decode_utf8(name), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Remove label {label_name} from issue #{n}")
                } else {
                    format!("刪 issue #{n} label {label_name}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["issues", n, "labels"]) => {
                let action = if is_en {
                    format!("Remove all labels from issue #{n}")
                } else {
                    format!("刪 issue #{n} 全部 label")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- Issue Assignees ---
            ("POST", ["issues", n, "assignees"]) => {
                let action = if is_en {
                    format!("Add assignee to issue #{n}")
                } else {
                    format!("開 issue #{n} assignee")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["issues", n, "assignees"]) => {
                let action = if is_en {
                    format!("Remove assignee from issue #{n}")
                } else {
                    format!("刪 issue #{n} assignee")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- Reactions ---
            ("POST", ["issues", n, "reactions"]) => {
                let action = if is_en {
                    format!("Add reaction to issue #{n}")
                } else {
                    format!("開 issue #{n} reaction")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["issues", n, "reactions", id]) => {
                let action = if is_en {
                    format!("Remove reaction #{id} from issue #{n}")
                } else {
                    format!("刪 issue #{n} reaction #{id}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("POST", ["issues", "comments", id, "reactions"]) => {
                let action = if is_en {
                    format!("Add reaction to comment #{id}")
                } else {
                    format!("開 評論 #{id} reaction")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["issues", "comments", id, "reactions", rid]) => {
                let action = if is_en {
                    format!("Remove reaction #{rid} from comment #{id}")
                } else {
                    format!("刪 評論 #{id} reaction #{rid}")
                };
                Some((action, String::new()))
            }

            // --- Sub-issues ---
            ("POST", ["issues", n, "sub_issues"]) => {
                let action = if is_en {
                    format!("Add sub-issue to issue #{n}")
                } else {
                    format!("開 issue #{n} sub-issue")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["issues", n, "sub_issue"]) => {
                let action = if is_en {
                    format!("Remove sub-issue from issue #{n}")
                } else {
                    format!("刪 issue #{n} sub-issue")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- Repository Labels CRUD ---
            ("POST", ["labels"]) => {
                let name = json_str_field(json_body.as_ref(), "name", MAX_REF_CHARS);
                let action = match (is_en, name) {
                    (true, Some(n)) => format!("Create label {n}"),
                    (true, None) => "Create label".to_string(),
                    (false, Some(n)) => format!("建立 label {n}"),
                    (false, None) => "建立 label".to_string(),
                };
                Some((action, String::new()))
            }
            ("PATCH", ["labels", name]) => {
                let label_name = sanitize_single_line(&percent_decode_utf8(name), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Update label {label_name}")
                } else {
                    format!("改 label {label_name}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["labels", name]) => {
                let label_name = sanitize_single_line(&percent_decode_utf8(name), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Delete label {label_name}")
                } else {
                    format!("刪 label {label_name}")
                };
                Some((action, String::new()))
            }

            // --- Milestones ---
            ("POST", ["milestones"]) => {
                let title = json_card_title_field(json_body.as_ref(), "title").unwrap_or_default();
                let action = if is_en {
                    "Create milestone"
                } else {
                    "開 milestone"
                };
                Some((action.to_string(), title))
            }
            ("PATCH", ["milestones", n]) => {
                let title = json_card_title_field(json_body.as_ref(), "title").unwrap_or_default();
                let action = if is_en {
                    format!("Update milestone #{n}")
                } else {
                    format!("改 milestone #{n}")
                };
                Some((action, title))
            }
            ("DELETE", ["milestones", n]) => {
                let action = if is_en {
                    format!("Delete milestone #{n}")
                } else {
                    format!("刪 milestone #{n}")
                };
                Some((action, String::new()))
            }

            // --- Pull Requests ---
            ("POST", ["pulls"]) => {
                let title = json_card_title_field(json_body.as_ref(), "title").unwrap_or_default();
                let action = if is_en { "Open PR" } else { "開 PR" };
                Some((action.to_string(), title))
            }
            ("PATCH", ["pulls", n]) => {
                let state_verb = patch_state_verb_localized(body, locale);
                let verb = state_verb.unwrap_or(if is_en { "Update" } else { "改" });
                let suffix = if state_verb.is_some() && patch_has_other_fields(body) {
                    if is_en {
                        " (+other changes)"
                    } else {
                        "（+其他變更）"
                    }
                } else {
                    ""
                };
                let title = json_card_title_field(json_body.as_ref(), "title")
                    .or_else(|| enriched.clone())
                    .unwrap_or_default();
                Some((format!("{verb} PR #{n}{suffix}"), title))
            }
            ("PUT", ["pulls", n, "merge"]) => {
                let action = if is_en {
                    format!("Merge PR #{n}")
                } else {
                    format!("合併 PR #{n}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("PUT", ["pulls", n, "update-branch"]) => {
                let action = if is_en {
                    format!("Update PR #{n} branch")
                } else {
                    format!("改 PR #{n} 分支")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- PR Reviews ---
            ("POST", ["pulls", n, "reviews"]) => {
                let event = extract_pr_review_event(body).unwrap_or_default();
                let title = match (event.is_empty(), enriched.as_deref()) {
                    (false, Some(enr)) => format_prefixed_card_title(&event, enr),
                    (true, Some(enr)) => enr.to_string(),
                    (_, None) => event,
                };
                let action = if is_en {
                    format!("Create review on PR #{n}")
                } else {
                    format!("開 PR #{n} review")
                };
                Some((action, title))
            }
            ("PUT", ["pulls", n, "reviews", id]) => {
                let action = if is_en {
                    format!("Update review #{id} on PR #{n}")
                } else {
                    format!("改 PR #{n} review #{id}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["pulls", n, "reviews", id]) => {
                let action = if is_en {
                    format!("Delete review #{id} on PR #{n}")
                } else {
                    format!("刪 PR #{n} review #{id}")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- PR Review Comments ---
            ("POST", ["pulls", n, "comments"]) => {
                let action = if is_en {
                    format!("Post comment on PR #{n}")
                } else {
                    format!("開 PR #{n} 評論")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("POST", ["pulls", n, "comments", id, "replies"]) => {
                let action = if is_en {
                    format!("Reply to PR #{n} comment #{id}")
                } else {
                    format!("開 PR #{n} 評論 #{id} 回覆")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("PATCH", ["pulls", "comments", id]) => {
                let action = if is_en {
                    format!("Edit PR comment #{id}")
                } else {
                    format!("改 PR 評論 #{id}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["pulls", "comments", id]) => {
                let action = if is_en {
                    format!("Delete PR comment #{id}")
                } else {
                    format!("刪 PR 評論 #{id}")
                };
                Some((action, String::new()))
            }

            // --- PR Requested Reviewers ---
            ("POST", ["pulls", n, "requested_reviewers"]) => {
                let action = if is_en {
                    format!("Add reviewer to PR #{n}")
                } else {
                    format!("開 PR #{n} reviewer")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }
            ("DELETE", ["pulls", n, "requested_reviewers"]) => {
                let action = if is_en {
                    format!("Remove reviewer from PR #{n}")
                } else {
                    format!("刪 PR #{n} reviewer")
                };
                Some((action, enriched.clone().unwrap_or_default()))
            }

            // --- Git Refs / Branches ---
            ("POST", ["git", "refs"]) => {
                let git_ref = json_str_field(json_body.as_ref(), "ref", MAX_REF_CHARS);
                let action = match (is_en, git_ref) {
                    (true, Some(r)) => format!("Create ref {r}"),
                    (true, None) => "Create ref".to_string(),
                    (false, Some(r)) => format!("開 ref {r}"),
                    (false, None) => "開 ref".to_string(),
                };
                Some((action, String::new()))
            }
            ("PATCH", ["git", "refs", "heads", branch @ ..]) if !branch.is_empty() => {
                let branch_name = sanitize_single_line(&branch.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Update branch {branch_name}")
                } else {
                    format!("改 分支 {branch_name}")
                };
                Some((action, String::new()))
            }
            ("PATCH", ["git", "refs", resource, rest_id @ ..]) if !rest_id.is_empty() => {
                let ident = sanitize_single_line(&rest_id.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Update {resource} {ident}")
                } else {
                    format!("改 {resource} {ident}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["git", "refs", "heads", branch @ ..]) if !branch.is_empty() => {
                let branch_name = sanitize_single_line(&branch.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Delete branch {branch_name}")
                } else {
                    format!("刪 分支 {branch_name}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["git", "refs", resource, rest_id @ ..]) if !rest_id.is_empty() => {
                let ident = sanitize_single_line(&rest_id.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Delete {resource} {ident}")
                } else {
                    format!("刪 {resource} {ident}")
                };
                Some((action, String::new()))
            }
            ("PUT", ["branches", branch @ .., "protection"]) if !branch.is_empty() => {
                let branch_name = sanitize_single_line(&branch.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Update protection rules on branch {branch_name}")
                } else {
                    format!("改 分支 {branch_name} 保護規則")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["branches", branch @ .., "protection"]) if !branch.is_empty() => {
                let branch_name = sanitize_single_line(&branch.join("/"), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Delete protection rules on branch {branch_name}")
                } else {
                    format!("刪 分支 {branch_name} 保護規則")
                };
                Some((action, String::new()))
            }

            // --- Contents ---
            ("PUT", ["contents", file_path @ ..]) if !file_path.is_empty() => {
                let p =
                    sanitize_single_line(&percent_decode_utf8(&file_path.join("/")), MAX_REF_CHARS);
                match json_body.as_ref().and_then(|v| v.as_object()) {
                    Some(obj) => {
                        let has_sha = obj
                            .get("sha")
                            .and_then(|s| s.as_str())
                            .map(|s| !s.trim().is_empty())
                            .unwrap_or(false);
                        let action = match (is_en, has_sha) {
                            (true, true) => format!("Update file {p}"),
                            (true, false) => format!("Create file {p}"),
                            (false, true) => format!("改 檔案 {p}"),
                            (false, false) => format!("開 檔案 {p}"),
                        };
                        Some((action, String::new()))
                    }
                    None => {
                        return CardDisplay {
                            action: "PUT contents".to_string(),
                            title: String::new(),
                            target,
                            raw_action,
                            visibility,
                            mapped: false,
                            payload,
                        };
                    }
                }
            }
            ("DELETE", ["contents", file_path @ ..]) if !file_path.is_empty() => {
                let p =
                    sanitize_single_line(&percent_decode_utf8(&file_path.join("/")), MAX_REF_CHARS);
                let action = if is_en {
                    format!("Delete file {p}")
                } else {
                    format!("刪 檔案 {p}")
                };
                Some((action, String::new()))
            }

            // --- Releases ---
            ("POST", ["releases"]) => {
                let tag = json_str_field(json_body.as_ref(), "tag_name", MAX_REF_CHARS);
                let action = match (is_en, tag) {
                    (true, Some(t)) => format!("Create release {t}"),
                    (true, None) => "Create release".to_string(),
                    (false, Some(t)) => format!("開 release {t}"),
                    (false, None) => "開 release".to_string(),
                };
                Some((action, String::new()))
            }
            ("PATCH", ["releases", id]) => {
                let action = if is_en {
                    format!("Update release #{id}")
                } else {
                    format!("改 release #{id}")
                };
                Some((action, String::new()))
            }
            ("DELETE", ["releases", id]) => {
                let action = if is_en {
                    format!("Delete release #{id}")
                } else {
                    format!("刪 release #{id}")
                };
                Some((action, String::new()))
            }

            // --- Commit Statuses (#463) ---
            ("POST", ["statuses", sha]) => {
                let action = if is_en {
                    "Update commit status"
                } else {
                    "改 commit status"
                };
                let strict_json =
                    body.and_then(|b| ap_core::policy::parse_json_no_dup_keys(b).ok());
                let title =
                    format_commit_status_title(sha, strict_json.as_ref(), enriched.as_deref());
                Some((action.to_string(), title))
            }

            // --- GitHub Actions Runs / Jobs / Workflow Dispatches (#499) ---
            // Main title stays action-focused; enriched workflow name belongs in the subtitle
            // (`{workflow} · run #{id}`) to match `update_hold_display_metadata`.
            ("POST", ["actions", "runs", id, "rerun"]) => {
                let action = if is_en { "Rerun CI" } else { "重跑 CI" }.to_string();
                let run_id = sanitize_single_line(&percent_decode_utf8(id), 32);
                let title = match (enriched.as_deref(), run_id.is_empty()) {
                    (Some(wf), false) => format_workflow_run_title(wf, &run_id),
                    (Some(wf), true) => wf.to_string(),
                    (None, false) => format!("run #{run_id}"),
                    (None, true) => String::new(),
                };
                Some((action, title))
            }
            ("POST", ["actions", "runs", id, "rerun-failed-jobs"]) => {
                let action = if is_en {
                    "Rerun failed CI"
                } else {
                    "重跑失敗的 CI"
                }
                .to_string();
                let run_id = sanitize_single_line(&percent_decode_utf8(id), 32);
                let title = match (enriched.as_deref(), run_id.is_empty()) {
                    (Some(wf), false) => format_workflow_run_title(wf, &run_id),
                    (Some(wf), true) => wf.to_string(),
                    (None, false) => format!("run #{run_id}"),
                    (None, true) => String::new(),
                };
                Some((action, title))
            }
            ("POST", ["actions", "runs", id, "cancel"]) => {
                let action = if is_en { "Cancel CI" } else { "取消 CI" }.to_string();
                let run_id = sanitize_single_line(&percent_decode_utf8(id), 32);
                let title = match (enriched.as_deref(), run_id.is_empty()) {
                    (Some(wf), false) => format_workflow_run_title(wf, &run_id),
                    (Some(wf), true) => wf.to_string(),
                    (None, false) => format!("run #{run_id}"),
                    (None, true) => String::new(),
                };
                Some((action, title))
            }
            ("POST", ["actions", "runs", id, "force-cancel"]) => {
                let action = if is_en {
                    "Force cancel CI"
                } else {
                    "強制取消 CI"
                }
                .to_string();
                let run_id = sanitize_single_line(&percent_decode_utf8(id), 32);
                let title = match (enriched.as_deref(), run_id.is_empty()) {
                    (Some(wf), false) => format_workflow_run_title(wf, &run_id),
                    (Some(wf), true) => wf.to_string(),
                    (None, false) => format!("run #{run_id}"),
                    (None, true) => String::new(),
                };
                Some((action, title))
            }
            ("POST", ["actions", "jobs", id, "rerun"]) => {
                let action = if is_en {
                    "Rerun CI job"
                } else {
                    "重跑 CI job"
                }
                .to_string();
                let job_id = sanitize_single_line(&percent_decode_utf8(id), 32);
                let title = if job_id.is_empty() {
                    String::new()
                } else {
                    format!("job #{job_id}")
                };
                Some((action, title))
            }
            ("POST", ["actions", "workflows", workflow, "dispatches"]) => {
                let base = if is_en {
                    "Trigger workflow"
                } else {
                    "觸發 workflow"
                };
                let wf_name = sanitize_card_title(&percent_decode_utf8(workflow));
                let action = if wf_name.is_empty() {
                    base.to_string()
                } else {
                    format_prefixed_card_title(base, &wf_name)
                };
                let git_ref = json_str_field(json_body.as_ref(), "ref", MAX_REF_CHARS);
                let title = git_ref.map(|r| format!("ref: {r}")).unwrap_or_default();
                Some((action, title))
            }

            // --- Repository ---
            ("PATCH", []) => {
                let action = if is_en {
                    format!("Update repo {target}")
                } else {
                    format!("改 repo {target}")
                };
                Some((action, String::new()))
            }
            ("DELETE", []) => {
                let action = if is_en {
                    format!("Delete repo {target}")
                } else {
                    format!("刪 repo {target}")
                };
                Some((action, String::new()))
            }
            // Unknown DELETE paths MUST fall through to `DELETE <resource_type>` (mapped: false)
            // rather than fabricating a verb+noun title.

            // Operations that do not fit the closed 4-verb grammar (`開`/`改`/`刪`/`合併` for PR):
            // - PUT/DELETE /issues/{n}/lock
            // - POST /pulls/{n}/reviews/{id}/events
            // - PUT /pulls/{n}/reviews/{id}/dismissals
            // - POST /branches/{branch}/rename
            // - POST /merges
            // - POST /dispatches
            // - POST /actions/workflows/{wf}/dispatches
            // Fall through intentionally to `METHOD resource_type` (mapped: false) for Owner ruling.
            _ => None,
        };

        if let Some((action, title)) = mapped {
            return CardDisplay {
                action,
                title,
                target,
                raw_action,
                visibility,
                mapped: true,
                payload,
            };
        }

        // Unmapped route under /repos/{o}/{r}/... -> HTTP method + structural collection or
        // concrete sanitized path (never generic `"resource"`, `#499`).
        let fallback_label = parse_repo_resource_type(rest)
            .map(str::to_string)
            .unwrap_or_else(|| {
                if rest.is_empty() {
                    format_unmapped_concrete_path(&segs)
                } else {
                    format_unmapped_concrete_path(rest)
                }
            });
        return CardDisplay {
            action: format!("{method_upper} {fallback_label}"),
            title: enriched.unwrap_or_default(),
            target,
            raw_action,
            visibility,
            mapped: false,
            payload,
        };
    }

    // Unmapped route outside /repos/... -> HTTP method + structural collection or
    // concrete sanitized path (never generic `"resource"`, `#499`).
    let fallback_label = parse_top_level_resource_type(&segs)
        .map(str::to_string)
        .unwrap_or_else(|| format_unmapped_concrete_path(&segs));
    let payload = decode_request_payload(&method_upper, &segs, body, enriched.as_deref());
    CardDisplay {
        action: format!("{method_upper} {fallback_label}"),
        title: enriched.unwrap_or_default(),
        target: fallback_target.to_string(),
        raw_action,
        visibility,
        mapped: false,
        payload,
    }
}

/// Known 1-level GitHub REST collection segments directly under `/repos/{owner}/{repo}/<col>`
/// (`#463`). Only matched in the structural collection slot (`rest[0]`), never in an object-name
/// slot (`rest[1]`).
const KNOWN_REPO_TOP_COLLECTIONS: &[&str] = &[
    "actions",
    "autolinks",
    "automated-security-fixes",
    "branches",
    "check-runs",
    "check-suites",
    "code-scanning",
    "collaborators",
    "comments",
    "commits",
    "contents",
    "dependabot",
    "deployments",
    "discussions",
    "dispatches",
    "environments",
    "events",
    "forks",
    "git",
    "hooks",
    "invitations",
    "issues",
    "keys",
    "labels",
    "merges",
    "milestones",
    "notifications",
    "packages",
    "pages",
    "projects",
    "pulls",
    "releases",
    "rulesets",
    "secret-scanning",
    "stargazers",
    "statuses",
    "subscription",
    "tags",
    "tarball",
    "teams",
    "topics",
    "transfer",
    "vulnerability-alerts",
    "webhooks",
    "zipball",
];

/// Known top-level GitHub REST collection segments outside `/repos/...`, `/orgs/...`, and
/// `/users/...` (`#463`).
const KNOWN_ROOT_COLLECTIONS: &[&str] = &["gists", "notifications", "orgs", "projects", "users"];

fn lookup_static_collection(list: &[&'static str], segment: &str) -> Option<&'static str> {
    list.iter().copied().find(|&known| known == segment)
}

/// Structurally extract the resource type for a single-segment collection directly under
/// `/repos/{owner}/{repo}/<col>` (`#499` F1).
///
/// Only matches a genuine single-level collection (`[col]` with no trailing segments). Any deeper
/// unmapped path returns `None` so callers render the sanitized concrete path instead of collapsing
/// distinct operations (e.g. `DELETE /actions/runs/{id}`) to a bare collection word.
fn parse_repo_resource_type(rest: &[&str]) -> Option<&'static str> {
    match rest {
        [col] => lookup_static_collection(KNOWN_REPO_TOP_COLLECTIONS, &col.to_ascii_lowercase()),
        _ => None,
    }
}

/// Structurally extract the resource type for a single-segment top-level collection outside
/// `/repos/{o}/{r}/...` (`#499` F1). Any deeper path returns `None` to use the concrete path.
fn parse_top_level_resource_type(segs: &[&str]) -> Option<&'static str> {
    match segs {
        [col] => lookup_static_collection(KNOWN_ROOT_COLLECTIONS, &col.to_ascii_lowercase()),
        _ => None,
    }
}

fn is_secret_collection_name(base_lower: &str) -> bool {
    // Match genuine secret collection names: exact (`secrets`, `tokens`, `credentials`,
    // `passwords`), trailing head-noun compounds (`my-secrets`, `app_secret`, `api-tokens`),
    // or filename stems (`secrets.json`, `credentials.yml`). Modifier-first feature names such
    // as `secret-scanning` are NOT secret collections (`#499` R4).
    const SECRET_NOUNS: &[&str] = &[
        "secrets",
        "secret",
        "tokens",
        "token",
        "credentials",
        "credential",
        "passwords",
        "password",
    ];
    let stem = base_lower.split('.').next().unwrap_or(base_lower);
    SECRET_NOUNS.iter().any(|noun| {
        stem == *noun || stem.ends_with(&format!("-{noun}")) || stem.ends_with(&format!("_{noun}"))
    })
}

fn is_sensitive_kv_key(key_lower: &str) -> bool {
    const EXACT_OR_SUFFIX: &[&str] = &[
        "token",
        "secret",
        "password",
        "passwd",
        "pwd",
        "api_key",
        "apikey",
        "key",
        "auth",
        "credential",
        "bearer",
        "jwt",
        "signature",
        "sig",
    ];
    EXACT_OR_SUFFIX.iter().any(|k| {
        key_lower == *k
            || key_lower.ends_with(&format!("_{k}"))
            || key_lower.ends_with(&format!("-{k}"))
    })
}

fn looks_like_secret_segment(seg: &str) -> bool {
    // Official GitHub token prefixes (incl. `ghr_` refresh tokens) and common provider prefixes,
    // scanned at arbitrary positions within the raw or percent-decoded segment (B11 F1).
    const SECRET_SUBSTRINGS: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxs-",
        "AKIA",
        "ASIA",
        "glpat-",
        "npm_",
        "pypi-",
    ];
    fn contains_prefix_at_boundary(candidate: &str, prefix: &str) -> bool {
        let mut start = 0;
        while let Some(rel) = candidate[start..].find(prefix) {
            let idx = start + rel;
            let at_boundary = idx == 0
                || candidate[..idx]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !c.is_ascii_alphanumeric());
            if at_boundary {
                return true;
            }
            start = idx + 1;
        }
        false
    }
    let decoded = percent_decode_utf8(seg);
    for candidate in [seg, decoded.as_str()] {
        if SECRET_SUBSTRINGS
            .iter()
            .any(|p| contains_prefix_at_boundary(candidate, p))
        {
            return true;
        }
        // Detect embedded `key=value` credential shapes anywhere in the segment (including `;k=v`).
        for part in candidate.split([';', '&', ',']) {
            if let Some((raw_k, raw_v)) = part.split_once('=') {
                if !raw_v.is_empty() && is_sensitive_kv_key(&raw_k.to_ascii_lowercase()) {
                    return true;
                }
            }
        }
    }
    false
}

/// Returns `true` when `seg` (raw or percent-decoded, after stripping `;matrix` params) is a raw
/// identifier that should be masked as `<id>` on the card face: UUID, >= 16-char hex hash
/// (SHA-1/SHA-256), or pure numeric ID (B4 F2).
fn looks_like_opaque_identifier(seg: &str) -> bool {
    let raw_base = seg.split(';').next().unwrap_or(seg);
    let decoded = percent_decode_utf8(seg);
    let decoded_base = decoded.split(';').next().unwrap_or(decoded.as_str());
    for candidate in [raw_base, decoded_base] {
        if candidate.is_empty() {
            continue;
        }
        // Pure numeric ID
        if candidate.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
        // Hex hash (SHA-1, SHA-256, long hex IDs >= 16 chars)
        if candidate.len() >= 16 && candidate.bytes().all(|b| b.is_ascii_hexdigit()) {
            return true;
        }
        // Canonical 8-4-4-4-12 UUID
        if candidate.len() == 36 {
            let bytes = candidate.as_bytes();
            let hyphens_ok =
                bytes[8] == b'-' && bytes[13] == b'-' && bytes[18] == b'-' && bytes[23] == b'-';
            let hex_ok = bytes
                .iter()
                .enumerate()
                .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
            if hyphens_ok && hex_ok {
                return true;
            }
        }
    }
    false
}

/// Format a sanitized concrete path for truly unmapped routes (`#499`).
///
/// - Query/fragment strings are already stripped before calling this helper.
/// - Removes Unicode format (`Cf`) and control/whitespace characters.
/// - Strips `;matrix` path parameters before classification; redacts credential shapes anywhere
///   in a segment and all segments following a secret collection (empty segments never reset
///   the secret-subtree state, B4 F3 / B11 F1).
/// - Masks raw opaque identifiers (SHA-1, SHA-256, UUID, numeric IDs) as `<id>` (B4 F2).
/// - Truncates strictly on path-segment boundaries (never slicing `<redacted>` or a secret
///   segment in half) with total length strictly `<= MAX_UNMAPPED_PATH_CHARS` including `…`
///   (B4 F1 / B4 F2). Never returns generic `"resource"`.
fn format_unmapped_concrete_path(segs: &[&str]) -> String {
    if segs.is_empty() {
        return "/".to_string();
    }
    let mut out_segs: Vec<String> = Vec::with_capacity(segs.len());
    let mut in_secret_subtree = false;
    for raw in segs {
        let cleaned: String = raw
            .chars()
            .filter(|&c| !is_unicode_format_char(c) && !c.is_control() && !c.is_whitespace())
            .collect();
        if cleaned.is_empty() {
            // Empty / stripped segment must NEVER reset `in_secret_subtree` (B4 F3).
            continue;
        }
        // Percent-decode FIRST, strip control/Cf/whitespace, and split on `/` so percent-encoded
        // slashes (e.g. `secrets%2FMY_PROD_KEY`) are classified per sub-segment (`#499` F2).
        let decoded = percent_decode_utf8(&cleaned);
        let decoded_clean: String = decoded
            .chars()
            .filter(|&c| !is_unicode_format_char(c) && !c.is_control() && !c.is_whitespace())
            .collect();
        for sub in decoded_clean.split('/') {
            if sub.is_empty() {
                // Empty sub-segment must NEVER reset `in_secret_subtree` (B4 F3).
                continue;
            }
            if in_secret_subtree || looks_like_secret_segment(sub) {
                out_segs.push("<redacted>".to_string());
                continue;
            }
            // Strip `;matrix` path parameters AFTER percent-decoding (B11 F1).
            let base = sub.split(';').next().unwrap_or("");
            if base.is_empty() {
                continue;
            }
            let base_lower = base.to_ascii_lowercase();
            if is_secret_collection_name(&base_lower) {
                in_secret_subtree = true;
                out_segs.push(base.to_string());
            } else if looks_like_opaque_identifier(sub) {
                out_segs.push("<id>".to_string());
            } else {
                out_segs.push(base.to_string());
            }
        }
    }
    if out_segs.is_empty() {
        return "/".to_string();
    }
    let full = format!("/{}", out_segs.join("/"));
    if full.chars().count() <= MAX_UNMAPPED_PATH_CHARS {
        return full;
    }
    // Truncate on segment boundaries, reserving 2 chars for `"/…"` so total <= 80 chars (B4 F1/F2).
    const ELLIPSIS_SUFFIX: &str = "/…";
    let budget = MAX_UNMAPPED_PATH_CHARS.saturating_sub(ELLIPSIS_SUFFIX.chars().count());
    let mut acc = String::new();
    let mut acc_chars = 0usize;
    for seg in &out_segs {
        let seg_chars = seg.chars().count();
        if acc_chars + 1 + seg_chars <= budget {
            acc.push('/');
            acc.push_str(seg);
            acc_chars += 1 + seg_chars;
        } else {
            break;
        }
    }
    if !acc.is_empty() {
        acc.push_str(ELLIPSIS_SUFFIX);
        return acc;
    }
    // Single leading segment alone exceeded budget (already guaranteed non-secret and not
    // `<redacted>` / `<id>`, which are <= 10 chars). Cap strictly at MAX_UNMAPPED_PATH_CHARS.
    let take_chars = MAX_UNMAPPED_PATH_CHARS.saturating_sub(2); // '/' + '…'
    let prefix: String = out_segs[0].chars().take(take_chars).collect();
    format!("/{prefix}…")
}

/// Shorten a hex commit SHA (>= 7 hex chars) to 7 chars, or sanitize a non-SHA ref up to 32 chars.
fn short_commit_ref(raw_sha: &str) -> String {
    let clean = sanitize_single_line(&percent_decode_utf8(raw_sha), 64);
    if clean.len() >= 7 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
        clean.chars().take(7).collect()
    } else {
        sanitize_single_line(&clean, 32)
    }
}

/// Sanitize an untrusted commit-status text segment (`context` or enriched label) for card titles.
///
/// Strips control/bidi chars, rejects banned vague titles, and neutralizes structural delimiters
/// (`:`, `(`, `)`, `·`) so untrusted text cannot visually forge a trusted status prefix/suffix.
fn sanitize_commit_status_segment(raw: &str) -> Option<String> {
    let base = sanitize_card_title(raw);
    if base.is_empty() {
        return None;
    }
    let neutralized: String = base
        .chars()
        .map(|c| match c {
            ':' | '(' | ')' | '·' => ' ',
            _ => c,
        })
        .collect();
    let collapsed = neutralized.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.is_empty() || BANNED_VAGUE_TITLES.contains(&collapsed.as_str()) {
        None
    } else {
        Some(collapsed)
    }
}

/// Append `segment` to `out` (with ` · ` separator when `out` is non-empty), strictly respecting
/// `MAX_DISPLAY_TITLE_CHARS`. Truncates `segment` with `…` if it does not fit completely, or drops
/// it when insufficient budget remains.
fn push_bounded_title_segment(out: &mut String, segment: &str) {
    if segment.is_empty() {
        return;
    }
    let used = out.chars().count();
    let sep = if out.is_empty() { "" } else { " · " };
    let sep_len = sep.chars().count();
    let remaining = MAX_DISPLAY_TITLE_CHARS.saturating_sub(used + sep_len);
    if remaining == 0 {
        return;
    }
    let seg_len = segment.chars().count();
    if seg_len <= remaining {
        out.push_str(sep);
        out.push_str(segment);
    } else if remaining >= 2 {
        let bounded = sanitize_single_line(segment, remaining - 1);
        if !bounded.is_empty() {
            out.push_str(sep);
            out.push_str(&bounded);
        }
    }
}

/// Format a sanitized, bounded card-face title for `POST /repos/{owner}/{repo}/statuses/{sha}` (`#463`).
///
/// Priority order within [`MAX_DISPLAY_TITLE_CHARS`]:
/// 1. Trusted `state` + `short_sha` (always placed first and never evicted)
/// 2. Bounded, delimiter-neutralized `context`
/// 3. Optional, delimiter-neutralized enriched PR/branch label (bounded or dropped with remaining budget)
fn format_commit_status_title(
    sha: &str,
    json_body: Option<&Value>,
    enriched: Option<&str>,
) -> String {
    let short_ref = short_commit_ref(sha);
    let state = json_str_field(json_body, "state", 16)
        .map(|s| s.to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "error" | "failure" | "pending" | "success"));
    let context = json_body
        .and_then(|v| v.get("context"))
        .and_then(|v| v.as_str())
        .and_then(sanitize_commit_status_segment);
    let enriched_clean = enriched.and_then(sanitize_commit_status_segment);

    // 1. Reserve trusted state + short SHA first.
    let mut out = match (state, short_ref.is_empty()) {
        (Some(st), false) => format!("{st} ({short_ref})"),
        (Some(st), true) => st,
        (None, false) => format!("commit {short_ref}"),
        (None, true) => String::new(),
    };

    // 2. Append bounded context with remaining budget.
    if let Some(ctx) = context {
        push_bounded_title_segment(&mut out, &ctx);
    }

    // 3. Append optional enriched label only with whatever budget remains.
    if let Some(enr) = enriched_clean {
        push_bounded_title_segment(&mut out, &enr);
    }

    out
}

/// Map `POST /graphql` mutations using `ap-core`'s AST-based GraphQL parser.
///
/// Only maps when the selected operation is a mutation containing **exact** single top-level
/// field matching a known operation in the closed 4-verb grammar. Queries, subscriptions,
/// unparseable documents, ambiguous `operationName`s, and batched multi-field mutations all
/// return `None` and fall back to `POST graphql` (`mapped: false`).
fn map_graphql_display_localized(
    body: Option<&[u8]>,
    locale: DisplayLocale,
) -> Option<(String, String)> {
    let is_en = locale == DisplayLocale::En;
    let fields = ap_core::github::extract_graphql_mutation_fields(body?)?;
    if fields.len() != 1 {
        return None;
    }
    let op = fields[0].as_str();
    match op {
        "mergePullRequest" => Some((
            if is_en { "Merge PR" } else { "合併 PR" }.to_string(),
            "GraphQL mergePullRequest".to_string(),
        )),
        "createPullRequest" => Some((
            if is_en { "Open PR" } else { "開 PR" }.to_string(),
            "GraphQL createPullRequest".to_string(),
        )),
        "updatePullRequest" => Some((
            if is_en { "Update PR" } else { "改 PR" }.to_string(),
            "GraphQL updatePullRequest".to_string(),
        )),
        "closePullRequest" => Some((
            if is_en { "Close PR" } else { "關閉 PR" }.to_string(),
            "GraphQL closePullRequest".to_string(),
        )),
        "reopenPullRequest" => Some((
            if is_en { "Reopen PR" } else { "重開 PR" }.to_string(),
            "GraphQL reopenPullRequest".to_string(),
        )),
        "createIssue" => Some((
            if is_en { "Open issue" } else { "開 issue" }.to_string(),
            "GraphQL createIssue".to_string(),
        )),
        "updateIssue" => Some((
            if is_en { "Update issue" } else { "改 issue" }.to_string(),
            "GraphQL updateIssue".to_string(),
        )),
        "closeIssue" => Some((
            if is_en { "Close issue" } else { "關閉 issue" }.to_string(),
            "GraphQL closeIssue".to_string(),
        )),
        "reopenIssue" => Some((
            if is_en {
                "Reopen issue"
            } else {
                "重開 issue"
            }
            .to_string(),
            "GraphQL reopenIssue".to_string(),
        )),
        "addComment" => Some((
            if is_en { "Post comment" } else { "開 評論" }.to_string(),
            "GraphQL addComment".to_string(),
        )),
        "updateIssueComment" => Some((
            if is_en { "Edit comment" } else { "改 評論" }.to_string(),
            "GraphQL updateIssueComment".to_string(),
        )),
        "deleteIssueComment" => Some((
            if is_en {
                "Delete comment"
            } else {
                "刪 評論"
            }
            .to_string(),
            "GraphQL deleteIssueComment".to_string(),
        )),
        "addLabelsToLabelable" => Some((
            if is_en { "Add label" } else { "貼 label" }.to_string(),
            "GraphQL addLabelsToLabelable".to_string(),
        )),
        "removeLabelsFromLabelable" => Some((
            if is_en { "Remove label" } else { "刪 label" }.to_string(),
            "GraphQL removeLabelsFromLabelable".to_string(),
        )),
        "createRef" => Some((
            if is_en { "Create ref" } else { "開 ref" }.to_string(),
            "GraphQL createRef".to_string(),
        )),
        "updateRef" => Some((
            if is_en { "Update ref" } else { "改 ref" }.to_string(),
            "GraphQL updateRef".to_string(),
        )),
        "deleteRef" => Some((
            if is_en { "Delete ref" } else { "刪 ref" }.to_string(),
            "GraphQL deleteRef".to_string(),
        )),
        "addPullRequestReview" => Some((
            if is_en { "Create review" } else { "開 review" }.to_string(),
            "GraphQL addPullRequestReview".to_string(),
        )),
        "addPullRequestReviewComment" => Some((
            if is_en {
                "Post PR comment"
            } else {
                "開 PR 評論"
            }
            .to_string(),
            "GraphQL addPullRequestReviewComment".to_string(),
        )),
        "updatePullRequestReviewComment" => Some((
            if is_en {
                "Edit PR comment"
            } else {
                "改 PR 評論"
            }
            .to_string(),
            "GraphQL updatePullRequestReviewComment".to_string(),
        )),
        "requestReviews" => Some((
            if is_en {
                "Add reviewer"
            } else {
                "開 reviewer"
            }
            .to_string(),
            "GraphQL requestReviews".to_string(),
        )),
        "addReaction" => Some((
            if is_en {
                "Add reaction"
            } else {
                "開 reaction"
            }
            .to_string(),
            "GraphQL addReaction".to_string(),
        )),
        _ => None,
    }
}

/// Build a sanitized fallback title listing all extracted mutation field names for a batched
/// (multi-mutation) GraphQL request (`#358`).
///
/// Returns `None` for non-mutation, single-field, or unparseable documents.
fn graphql_batch_title(body: Option<&[u8]>) -> Option<String> {
    let fields = ap_core::github::extract_graphql_mutation_fields(body?)?;
    if fields.len() <= 1 {
        return None;
    }
    let title = sanitize_card_title(&format!("GraphQL batch: {}", fields.join(", ")));
    (!title.is_empty()).then_some(title)
}

/// Extract label names from a GitHub REST issue-labels JSON body (`["bug","docs"]` or `{"labels":["bug"]}`).
fn extract_label_names(body: Option<&Value>) -> Option<String> {
    let val = body?;
    let arr = match val {
        Value::Array(a) => a,
        Value::Object(map) => map.get("labels")?.as_array()?,
        _ => return None,
    };
    let names: Vec<String> = arr
        .iter()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| item.get("name").and_then(|n| n.as_str()))
        })
        .map(|s| sanitize_single_line(s, 32))
        .filter(|s| !s.is_empty())
        .take(5)
        .collect();
    if names.is_empty() {
        None
    } else {
        Some(names.join(", "))
    }
}

fn strip_query_and_fragment(path: &str) -> &str {
    path.split(['?', '#']).next().unwrap_or("")
}

fn json_str_field(body: Option<&Value>, key: &str, max_chars: usize) -> Option<String> {
    body?
        .get(key)?
        .as_str()
        .map(|s| sanitize_single_line(s, max_chars))
        .filter(|s| !s.is_empty())
}

/// Sanitize an untrusted card title (body-supplied or enriched) uniformly:
/// strips Unicode format/bidi/zero-width (`Cf`) characters, collapses control chars/whitespace,
/// caps length at [`MAX_DISPLAY_TITLE_CHARS`], and drops banned vague strings.
pub fn sanitize_card_title(input: &str) -> String {
    let sanitized = sanitize_single_line(input, MAX_DISPLAY_TITLE_CHARS);
    if BANNED_VAGUE_TITLES.iter().any(|b| sanitized.contains(b)) {
        String::new()
    } else {
        sanitized
    }
}

/// Map a GitHub REST `PATCH` `state` field to the owner-approved state-transition verb (`#278`).
/// Precedence: state transition (`關閉` / `重開`) > merge (`合併`) > general edit (`改`).
/// Uses strict duplicate-key rejection (`parse_json_no_dup_keys`) and exact string matching
/// (no whitespace trimming) so ambiguous or malformed `state` values fall back to `改`.
fn patch_state_verb_localized(body: Option<&[u8]>, locale: DisplayLocale) -> Option<&'static str> {
    let strict = ap_core::policy::parse_json_no_dup_keys(body?).ok()?;
    let is_en = locale == DisplayLocale::En;
    match strict.get("state")?.as_str()? {
        "closed" => Some(if is_en { "Close" } else { "關閉" }),
        "open" => Some(if is_en { "Reopen" } else { "重開" }),
        _ => None,
    }
}

/// Returns `true` when a strictly parsed JSON `PATCH` body contains any key other than `"state"`.
fn patch_has_other_fields(body: Option<&[u8]>) -> bool {
    let Some(bytes) = body else {
        return false;
    };
    let Ok(strict) = ap_core::policy::parse_json_no_dup_keys(bytes) else {
        return false;
    };
    strict
        .as_object()
        .map(|obj| obj.keys().any(|k| k != "state"))
        .unwrap_or(false)
}

fn json_card_title_field(body: Option<&Value>, key: &str) -> Option<String> {
    body?
        .get(key)?
        .as_str()
        .map(sanitize_card_title)
        .filter(|s| !s.is_empty())
}

fn sanitize_single_line(input: &str, max_chars: usize) -> String {
    let collapsed = input
        .chars()
        .filter(|&c| !is_unicode_format_char(c))
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>();
    let normalized = collapsed.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut out = String::new();
    for (idx, ch) in normalized.chars().enumerate() {
        if idx >= max_chars {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// Sanitize untrusted multi-line plain text for approval detail display (`#272`).
///
/// Strips Unicode format/bidi (`Cf`) characters, normalizes line endings (`\r\n`, `\r`,
/// `U+2028` LINE SEPARATOR, `U+2029` PARAGRAPH SEPARATOR) to `\n`, replaces non-whitespace
/// control characters with spaces (preserving `\n` and `\t`), and truncates safely on UTF-8
/// char boundaries at `max_bytes` with `…`.
/// Returns `(text, was_truncated)`.
fn sanitize_multiline_plain_text(input: &str, max_bytes: usize) -> (String, bool) {
    let normalized = input
        .replace("\r\n", "\n")
        .replace(['\r', '\u{2028}', '\u{2029}'], "\n");
    let cleaned = normalized
        .chars()
        .filter(|&c| !is_unicode_format_char(c))
        .map(|c| {
            if c.is_control() && c != '\n' && c != '\t' {
                ' '
            } else {
                c
            }
        });
    let mut out = String::new();
    let mut byte_len = 0usize;
    let mut truncated = false;
    for ch in cleaned {
        let ch_bytes = ch.len_utf8();
        if byte_len + ch_bytes > max_bytes {
            truncated = true;
            break;
        }
        out.push(ch);
        byte_len += ch_bytes;
    }
    if truncated {
        let trimmed = out.trim_end();
        let mut final_out = trimmed.to_string();
        final_out.push('…');
        (final_out, true)
    } else {
        (out.trim_end().to_string(), false)
    }
}

/// Extract the first non-empty line of text as a sanitized single-line preview.
fn first_line_preview(input: &str) -> Option<String> {
    let line = input
        .lines()
        .map(|l| sanitize_single_line(l, MAX_PAYLOAD_PREVIEW_CHARS))
        .find(|l| !l.is_empty())?;
    Some(line)
}

/// Extract all label/assignee string names from a JSON array of strings or `{ "name" | "login" }` objects.
fn extract_string_list(val: &Value, object_key: &str) -> Option<String> {
    let arr = val.as_array()?;
    let names: Vec<String> = arr
        .iter()
        .filter_map(|item| {
            item.as_str()
                .or_else(|| item.get(object_key).and_then(|v| v.as_str()))
        })
        .map(|s| sanitize_single_line(s, MAX_REF_CHARS))
        .filter(|s| !s.is_empty())
        .collect();
    if names.is_empty() {
        None
    } else {
        Some(names.join(", "))
    }
}

/// Extract all label names from a JSON body (`["bug","docs"]` or `{"labels":[...]}`).
fn extract_all_label_names(body: &Value) -> Option<String> {
    match body {
        Value::Array(_) => extract_string_list(body, "name"),
        Value::Object(map) => map
            .get("labels")
            .and_then(|v| extract_string_list(v, "name")),
        _ => None,
    }
}

/// Sanitize untrusted single-line text while strictly enforcing a UTF-8 byte cap (`#463`).
///
/// Strips Unicode format/bidi (`Cf`) characters, collapses control characters and whitespace runs
/// to single ASCII spaces, and truncates on UTF-8 char boundaries so the returned string's byte
/// length (including any trailing `…`) is guaranteed `<= max_bytes`.
fn sanitize_single_line_bytes(input: &str, max_bytes: usize) -> (String, bool) {
    let mut out = String::new();
    let mut truncated = false;
    let mut pending_space = false;

    for ch in input.chars() {
        if is_unicode_format_char(ch) {
            continue;
        }
        if ch.is_control() || ch.is_whitespace() {
            if !out.is_empty() {
                pending_space = true;
            }
            continue;
        }
        let space_bytes = usize::from(pending_space);
        let ch_bytes = ch.len_utf8();
        if out.len() + space_bytes + ch_bytes > max_bytes {
            truncated = true;
            break;
        }
        if pending_space {
            out.push(' ');
            pending_space = false;
        }
        out.push(ch);
    }

    if truncated {
        let ellipsis_bytes = '…'.len_utf8();
        while out.len() + ellipsis_bytes > max_bytes {
            if out.pop().is_none() {
                break;
            }
        }
        let trimmed = out.trim_end();
        let mut final_out = trimmed.to_string();
        if final_out.len() + ellipsis_bytes <= max_bytes {
            final_out.push('…');
        }
        (final_out, true)
    } else {
        (out, false)
    }
}

fn push_bounded_single_line_field(
    fields: &mut Vec<PayloadField>,
    truncated: &mut bool,
    label: &str,
    raw: &str,
    max_bytes: usize,
) {
    let (value, was_trunc) = sanitize_single_line_bytes(raw, max_bytes);
    if !value.is_empty() {
        *truncated |= was_trunc;
        fields.push(PayloadField {
            label: label.to_string(),
            value,
        });
    }
}

fn push_multiline_field(
    fields: &mut Vec<PayloadField>,
    truncated: &mut bool,
    label: &str,
    raw: &str,
) {
    let (value, was_trunc) = sanitize_multiline_plain_text(raw, MAX_PAYLOAD_FIELD_BYTES);
    if !value.is_empty() {
        *truncated |= was_trunc;
        fields.push(PayloadField {
            label: label.to_string(),
            value,
        });
    }
}

/// Enforce the per-event total UTF-8 byte budget (`MAX_PAYLOAD_TOTAL_BYTES`) across all fields
/// of a decoded payload (`#279`). Each field is capped to `min(MAX_PAYLOAD_FIELD_BYTES, remaining_bytes)`
/// on UTF-8 char boundaries. When `remaining_bytes == 0` or a field is cut by the budget, sets
/// `payload.truncated = true` honestly and skips appending empty truncated fields.
fn enforce_total_payload_budget(mut payload: DecodedPayload) -> DecodedPayload {
    let mut remaining_bytes = MAX_PAYLOAD_TOTAL_BYTES;
    let mut truncated = payload.truncated;
    let mut kept = Vec::with_capacity(payload.fields.len());
    for field in payload.fields {
        if remaining_bytes == 0 {
            truncated = true;
            break;
        }
        let field_cap = MAX_PAYLOAD_FIELD_BYTES.min(remaining_bytes);
        if field.value.len() <= field_cap {
            remaining_bytes -= field.value.len();
            kept.push(field);
        } else {
            let (capped, _) = sanitize_multiline_plain_text(&field.value, field_cap);
            truncated = true;
            if !capped.is_empty() && capped != "…" {
                remaining_bytes = remaining_bytes.saturating_sub(capped.len());
                kept.push(PayloadField {
                    label: field.label,
                    value: capped,
                });
            }
        }
    }
    payload.fields = kept;
    payload.truncated = truncated;
    payload
}

/// Decode a held request's payload into a structured plain-text [`DecodedPayload`] (`#272`).
///
/// Handles:
/// - Issue create (`POST /repos/{o}/{r}/issues`)
/// - Issue/PR comment (`POST /issues/{n}/comments`, `PATCH /issues/comments/{id}`, PR comments)
/// - Label add/remove (`POST|PUT /issues/{n}/labels`, `DELETE /issues/{n}/labels/{name}`, `POST /labels`)
/// - PR merge (`PUT /repos/{o}/{r}/pulls/{n}/merge`)
/// - Issue/PR edit (`PATCH /repos/{o}/{r}/issues/{n}`, `PATCH /repos/{o}/{r}/pulls/{n}`)
/// - Fallback for unrecognized shapes (pretty-printed JSON or raw UTF-8 text, safely truncated)
pub fn decode_request_payload(
    method_upper: &str,
    segs: &[&str],
    body: Option<&[u8]>,
    enriched_title: Option<&str>,
) -> Option<DecodedPayload> {
    decode_request_payload_inner(method_upper, segs, body, enriched_title)
        .map(enforce_total_payload_budget)
}

fn decode_request_payload_inner(
    method_upper: &str,
    segs: &[&str],
    body: Option<&[u8]>,
    enriched_title: Option<&str>,
) -> Option<DecodedPayload> {
    let json_body = body.and_then(|b| {
        if b.is_empty() {
            None
        } else {
            serde_json::from_slice::<Value>(b).ok()
        }
    });

    if segs.len() >= 3 && segs[0] == "repos" {
        let rest = &segs[3..];
        match (method_upper, rest) {
            // 1. Issue create
            ("POST", ["issues"]) => {
                if let Some(obj) = json_body.as_ref().and_then(|v| v.as_object()) {
                    let mut fields = Vec::new();
                    let mut truncated = false;
                    let mut preview = None;

                    if let Some(title) = obj.get("title").and_then(|v| v.as_str()) {
                        let s = sanitize_single_line(title, MAX_PAYLOAD_PREVIEW_CHARS);
                        if !s.is_empty() {
                            preview = Some(s);
                        }
                        push_multiline_field(&mut fields, &mut truncated, "Title", title);
                    }
                    if let Some(body_str) = obj.get("body").and_then(|v| v.as_str()) {
                        if preview.is_none() {
                            preview = first_line_preview(body_str);
                        }
                        push_multiline_field(&mut fields, &mut truncated, "Body", body_str);
                    }
                    if !fields.is_empty() {
                        return Some(DecodedPayload {
                            kind: "issue_create".to_string(),
                            preview,
                            fields,
                            truncated,
                        });
                    }
                }
            }

            // 2. Issue / PR comment
            ("POST", ["issues", _, "comments"])
            | ("PATCH", ["issues", "comments", _])
            | ("POST", ["pulls", _, "comments"])
            | ("POST", ["pulls", _, "comments", _, "replies"])
            | ("PATCH", ["pulls", "comments", _]) => {
                if let Some(body_str) = json_body
                    .as_ref()
                    .and_then(|v| v.get("body"))
                    .and_then(|v| v.as_str())
                {
                    let mut fields = Vec::new();
                    let mut truncated = false;
                    let preview = first_line_preview(body_str);
                    push_multiline_field(&mut fields, &mut truncated, "Comment", body_str);
                    if !fields.is_empty() {
                        return Some(DecodedPayload {
                            kind: "comment".to_string(),
                            preview,
                            fields,
                            truncated,
                        });
                    }
                }
            }

            // 3. Label add / replace / remove
            ("POST", ["issues", _, "labels"]) | ("PUT", ["issues", _, "labels"]) => {
                if let Some(labels) = json_body.as_ref().and_then(extract_all_label_names) {
                    let preview = Some(sanitize_single_line(&labels, MAX_PAYLOAD_PREVIEW_CHARS));
                    let (value, truncated) =
                        sanitize_multiline_plain_text(&labels, MAX_PAYLOAD_FIELD_BYTES);
                    return Some(DecodedPayload {
                        kind: "labels".to_string(),
                        preview,
                        fields: vec![PayloadField {
                            label: "Labels".to_string(),
                            value,
                        }],
                        truncated,
                    });
                }
            }
            ("DELETE", ["issues", _, "labels", name]) => {
                let decoded_name = sanitize_single_line(&percent_decode_utf8(name), MAX_REF_CHARS);
                if !decoded_name.is_empty() {
                    let preview = Some(sanitize_single_line(
                        &decoded_name,
                        MAX_PAYLOAD_PREVIEW_CHARS,
                    ));
                    return Some(DecodedPayload {
                        kind: "labels".to_string(),
                        preview,
                        fields: vec![PayloadField {
                            label: "Label (remove)".to_string(),
                            value: decoded_name,
                        }],
                        truncated: false,
                    });
                }
            }
            ("POST", ["labels"]) => {
                if let Some(name) = json_body
                    .as_ref()
                    .and_then(|v| v.get("name"))
                    .and_then(|v| v.as_str())
                {
                    let clean = sanitize_single_line(name, MAX_REF_CHARS);
                    if !clean.is_empty() {
                        let preview = Some(sanitize_single_line(&clean, MAX_PAYLOAD_PREVIEW_CHARS));
                        return Some(DecodedPayload {
                            kind: "labels".to_string(),
                            preview,
                            fields: vec![PayloadField {
                                label: "Label".to_string(),
                                value: clean,
                            }],
                            truncated: false,
                        });
                    }
                }
            }

            // 4. PR merge — emit ONLY what the request body actually carries, accurately labeled.
            // Do NOT label caller-supplied fields as authoritative PR Title or head -> base branch.
            ("PUT", ["pulls", _, "merge"]) => {
                let obj = json_body.as_ref().and_then(|v| v.as_object());
                let mut fields = Vec::new();
                let mut truncated = false;
                let mut preview = None;

                if let Some(t) = obj
                    .and_then(|o| o.get("commit_title"))
                    .and_then(|v| v.as_str())
                {
                    let s = sanitize_single_line(t, MAX_PAYLOAD_PREVIEW_CHARS);
                    if !s.is_empty() {
                        preview = Some(s);
                    }
                    push_multiline_field(&mut fields, &mut truncated, "Commit Title", t);
                }

                if let Some(msg) = obj
                    .and_then(|o| o.get("commit_message"))
                    .and_then(|v| v.as_str())
                {
                    push_multiline_field(&mut fields, &mut truncated, "Commit Message", msg);
                }

                if let Some(method) = obj
                    .and_then(|o| o.get("merge_method"))
                    .and_then(|v| v.as_str())
                {
                    let m = sanitize_single_line(method, 32);
                    if !m.is_empty() {
                        if preview.is_none() {
                            preview = Some(m.clone());
                        }
                        fields.push(PayloadField {
                            label: "Merge Method".to_string(),
                            value: m,
                        });
                    }
                }

                if let Some(sha) = obj.and_then(|o| o.get("sha")).and_then(|v| v.as_str()) {
                    let s = sanitize_single_line(sha, 64);
                    if !s.is_empty() {
                        fields.push(PayloadField {
                            label: "Requested SHA".to_string(),
                            value: s,
                        });
                    }
                }

                if !fields.is_empty() {
                    return Some(DecodedPayload {
                        kind: "pr_merge".to_string(),
                        preview,
                        fields,
                        truncated,
                    });
                }
            }

            // 5. Issue / PR edit (PATCH)
            ("PATCH", ["issues", _]) | ("PATCH", ["pulls", _]) => {
                if let Some(obj) = json_body.as_ref().and_then(|v| v.as_object()) {
                    let mut fields = Vec::new();
                    let mut truncated = false;
                    let mut preview = None;

                    if let Some(title) = obj.get("title").and_then(|v| v.as_str()) {
                        let s = sanitize_single_line(title, MAX_PAYLOAD_PREVIEW_CHARS);
                        if !s.is_empty() {
                            preview = Some(s);
                        }
                        push_multiline_field(&mut fields, &mut truncated, "Title", title);
                    }
                    if let Some(state) = obj.get("state").and_then(|v| v.as_str()) {
                        let s = sanitize_single_line(state, 32);
                        if !s.is_empty() {
                            if preview.is_none() {
                                preview = Some(format!("state: {s}"));
                            }
                            fields.push(PayloadField {
                                label: "State".to_string(),
                                value: s,
                            });
                        }
                    }
                    if let Some(labels) = obj
                        .get("labels")
                        .and_then(|v| extract_string_list(v, "name"))
                    {
                        push_multiline_field(&mut fields, &mut truncated, "Labels", &labels);
                    }
                    if let Some(assignees) = obj
                        .get("assignees")
                        .and_then(|v| extract_string_list(v, "login"))
                    {
                        push_multiline_field(&mut fields, &mut truncated, "Assignees", &assignees);
                    }
                    if let Some(body_str) = obj.get("body").and_then(|v| v.as_str()) {
                        if preview.is_none() {
                            preview = first_line_preview(body_str);
                        }
                        push_multiline_field(&mut fields, &mut truncated, "Body", body_str);
                    }

                    if !fields.is_empty() {
                        if preview.is_none() {
                            preview = enriched_title
                                .map(|s| sanitize_single_line(s, MAX_PAYLOAD_PREVIEW_CHARS))
                                .filter(|s| !s.is_empty());
                        }
                        return Some(DecodedPayload {
                            kind: "patch_edit".to_string(),
                            preview,
                            fields,
                            truncated,
                        });
                    }
                }
            }

            // 6. Commit status (`POST /repos/{o}/{r}/statuses/{sha}`, `#463`)
            ("POST", ["statuses", sha]) => {
                if let Some(raw_bytes) = body.filter(|b| !b.iter().all(|c| c.is_ascii_whitespace()))
                {
                    let strict_json = ap_core::policy::parse_json_no_dup_keys(raw_bytes).ok();
                    if let Some(obj) = strict_json.as_ref().and_then(|v| v.as_object()) {
                        let mut fields = Vec::new();
                        let mut truncated = false;
                        let mut preview = None;

                        let state = obj
                            .get("state")
                            .and_then(|v| v.as_str())
                            .map(|s| sanitize_single_line(s, 32))
                            .filter(|s| !s.is_empty());
                        let context = obj
                            .get("context")
                            .and_then(|v| v.as_str())
                            .map(|s| sanitize_single_line(s, MAX_REF_CHARS))
                            .filter(|s| !s.is_empty());

                        if let Some(ref st) = state {
                            fields.push(PayloadField {
                                label: "State".to_string(),
                                value: st.clone(),
                            });
                        }
                        if let Some(ref ctx) = context {
                            fields.push(PayloadField {
                                label: "Context".to_string(),
                                value: ctx.clone(),
                            });
                        }
                        if let Some(desc) = obj.get("description").and_then(|v| v.as_str()) {
                            let s = sanitize_single_line(desc, MAX_PAYLOAD_PREVIEW_CHARS);
                            if !s.is_empty() {
                                preview = Some(s);
                            }
                            push_multiline_field(&mut fields, &mut truncated, "Description", desc);
                        }
                        if let Some(url) = obj.get("target_url").and_then(|v| v.as_str()) {
                            push_bounded_single_line_field(
                                &mut fields,
                                &mut truncated,
                                "Target URL",
                                url,
                                MAX_PAYLOAD_URL_BYTES,
                            );
                        }
                        let clean_sha = sanitize_single_line(&percent_decode_utf8(sha), 64);
                        if !clean_sha.is_empty() {
                            fields.push(PayloadField {
                                label: "Commit".to_string(),
                                value: clean_sha,
                            });
                        }
                        if preview.is_none() {
                            let safe_ctx =
                                context.as_deref().and_then(sanitize_commit_status_segment);
                            preview = match (state.as_deref(), safe_ctx.as_deref()) {
                                (Some(s), Some(c)) => Some(sanitize_single_line(
                                    &format!("{s} · {c}"),
                                    MAX_PAYLOAD_PREVIEW_CHARS,
                                )),
                                (Some(s), None) => {
                                    Some(sanitize_single_line(s, MAX_PAYLOAD_PREVIEW_CHARS))
                                }
                                (None, Some(c)) => {
                                    Some(sanitize_single_line(c, MAX_PAYLOAD_PREVIEW_CHARS))
                                }
                                (None, None) => None,
                            };
                        }
                        if !fields.is_empty() {
                            return Some(DecodedPayload {
                                kind: "commit_status".to_string(),
                                preview,
                                fields,
                                truncated,
                            });
                        }
                    } else {
                        // Strict JSON parsing failed (e.g. duplicate keys or malformed JSON):
                        // show raw UTF-8 payload instead of letting lenient JSON drop duplicate keys.
                        let lossy = String::from_utf8_lossy(raw_bytes);
                        let (value, truncated) =
                            sanitize_multiline_plain_text(&lossy, MAX_PAYLOAD_FIELD_BYTES);
                        if !value.is_empty() {
                            return Some(DecodedPayload {
                                kind: "json_fallback".to_string(),
                                preview: None,
                                fields: vec![PayloadField {
                                    label: "Payload".to_string(),
                                    value,
                                }],
                                truncated,
                            });
                        }
                    }
                }
            }

            _ => {}
        }
    }

    // 7. Fallback: pretty-printed JSON or safe raw UTF-8 text when body is non-empty
    let raw_bytes = body?;
    if raw_bytes.iter().all(|b| b.is_ascii_whitespace()) {
        return None;
    }
    if let Some(val) = json_body {
        if let Ok(pretty) = serde_json::to_string_pretty(&val) {
            let (value, truncated) =
                sanitize_multiline_plain_text(&pretty, MAX_PAYLOAD_FIELD_BYTES);
            if !value.is_empty() {
                return Some(DecodedPayload {
                    kind: "json_fallback".to_string(),
                    preview: None,
                    fields: vec![PayloadField {
                        label: "Payload (JSON)".to_string(),
                        value,
                    }],
                    truncated,
                });
            }
        }
    }
    let lossy = String::from_utf8_lossy(raw_bytes);
    let (value, truncated) = sanitize_multiline_plain_text(&lossy, MAX_PAYLOAD_FIELD_BYTES);
    if value.is_empty() {
        return None;
    }
    Some(DecodedPayload {
        kind: "json_fallback".to_string(),
        preview: None,
        fields: vec![PayloadField {
            label: "Payload".to_string(),
            value,
        }],
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_not_vague(action: &str) {
        assert!(!action.trim().is_empty(), "action must not be empty");
        for banned in BANNED_VAGUE_TITLES {
            assert!(
                !action.contains(banned),
                "action {action:?} contains banned vague title {banned:?}"
            );
        }
    }

    fn assert_closed_verb_grammar(action: &str) {
        let first_word = action.split_whitespace().next().unwrap_or("");
        assert!(
            ALLOWED_ACTION_VERBS.contains(&first_word),
            "mapped action {action:?} must start with one of {ALLOWED_ACTION_VERBS:?}, got {first_word:?}"
        );
    }

    #[test]
    fn maps_post_issue_with_and_without_title() {
        let with_title = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            Some(br#"{"title":"Fix login bug"}"#),
            "api.example.test",
            None,
            Some(false),
        );
        assert!(with_title.mapped);
        assert_eq!(with_title.action, "開 issue");
        assert_eq!(with_title.title, "Fix login bug");
        assert_eq!(with_title.target, "org/demo-repo");
        assert_eq!(with_title.raw_action, "POST /repos/org/demo-repo/issues");
        assert_eq!(with_title.visibility.as_deref(), Some("public"));

        let no_title = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            Some(br#"{"body":"only body"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(no_title.mapped);
        assert_eq!(no_title.action, "開 issue");
        assert_eq!(no_title.title, "");
        assert_eq!(no_title.visibility, None);

        let no_body = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            None,
            "api.example.test",
            None,
            Some(true),
        );
        assert!(no_body.mapped);
        assert_eq!(no_body.action, "開 issue");
        assert_eq!(no_body.visibility.as_deref(), Some("private"));
    }

    #[test]
    fn maps_delete_issue() {
        let d = build_card_display(
            "DELETE",
            "/repos/org/demo-private/issues/7",
            None,
            "api.example.test",
            None,
            Some(true),
        );
        assert!(d.mapped);
        assert_eq!(d.action, "刪 issue #7");
        assert_eq!(d.target, "org/demo-private");
        assert_eq!(d.raw_action, "DELETE /repos/org/demo-private/issues/7");
        assert_eq!(d.visibility.as_deref(), Some("private"));
    }

    #[test]
    fn maps_put_pull_merge_with_and_without_enriched_title() {
        let enriched = build_card_display(
            "PUT",
            "/repos/org/demo-private/pulls/42/merge",
            Some(br#"{"commit_title":"Merge PR"}"#),
            "api.example.test",
            Some("Tighten retry backoff"),
            Some(true),
        );
        assert!(enriched.mapped);
        assert_eq!(enriched.action, "合併 PR #42");
        assert_eq!(enriched.title, "Tighten retry backoff");
        assert_eq!(enriched.target, "org/demo-private");
        assert_eq!(
            enriched.raw_action,
            "PUT /repos/org/demo-private/pulls/42/merge"
        );
        assert_eq!(enriched.visibility.as_deref(), Some("private"));

        let unenriched = build_card_display(
            "put",
            "/repos/org/demo-repo/pulls/3/merge?foo=bar",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(unenriched.mapped);
        assert_eq!(unenriched.action, "合併 PR #3");
        assert_eq!(unenriched.title, "");
        assert_eq!(
            unenriched.raw_action,
            "PUT /repos/org/demo-repo/pulls/3/merge"
        );
        assert_eq!(unenriched.visibility, None);
    }

    #[test]
    fn maps_post_pull_with_and_without_title() {
        let with_title = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls",
            Some(br#"{"title":"Add retry jitter","head":"feat","base":"main"}"#),
            "api.example.test",
            None,
            Some(false),
        );
        assert!(with_title.mapped);
        assert_eq!(with_title.action, "開 PR");
        assert_eq!(with_title.title, "Add retry jitter");

        let no_title = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls",
            Some(br#"{"head":"feat","base":"main"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(no_title.mapped);
        assert_eq!(no_title.action, "開 PR");
        assert_eq!(no_title.title, "");
    }

    #[test]
    fn maps_issue_or_pr_comment() {
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/19/comments",
            Some(br#"{"body":"LGTM"}"#),
            "api.example.test",
            None,
            Some(true),
        );
        assert!(d.mapped);
        assert_eq!(d.action, "開 issue #19 評論");
        assert_eq!(d.target, "org/demo-repo");
    }

    #[test]
    fn maps_issue_labels_and_repo_labels_crud() {
        let add = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/12/labels",
            Some(br#"{"labels":["bug","p1"]}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(add.mapped);
        assert_eq!(add.action, "貼 label bug, p1 到 issue #12");

        let replace = build_card_display(
            "PUT",
            "/repos/org/demo-repo/issues/12/labels",
            Some(br#"["docs"]"#),
            "api.example.test",
            None,
            None,
        );
        assert!(replace.mapped);
        assert_eq!(replace.action, "改 issue #12 label docs");

        let remove_one = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/issues/12/labels/good%20first%20issue",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(remove_one.mapped);
        assert_eq!(remove_one.action, "刪 issue #12 label good first issue");

        let clear_all = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/issues/12/labels",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(clear_all.mapped);
        assert_eq!(clear_all.action, "刪 issue #12 全部 label");

        let create_repo_label = build_card_display(
            "POST",
            "/repos/org/demo-repo/labels",
            Some(br#"{"name":"needs-triage","color":"ededed"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(create_repo_label.mapped);
        assert_eq!(create_repo_label.action, "建立 label needs-triage");

        let patch_repo_label = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/labels/bug",
            Some(br#"{"color":"ff0000"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(patch_repo_label.mapped);
        assert_eq!(patch_repo_label.action, "改 label bug");
    }

    #[test]
    fn maps_patch_pull_and_issue() {
        let pr = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/pulls/11",
            Some(br#"{"state":"closed"}"#),
            "api.example.test",
            Some("Refactor parser"),
            Some(false),
        );
        assert!(pr.mapped);
        assert_eq!(pr.action, "關閉 PR #11");
        assert_eq!(pr.title, "Refactor parser");

        let issue = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/12",
            Some(br#"{"title":"Updated issue title"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(issue.mapped);
        assert_eq!(issue.action, "改 issue #12");
        assert_eq!(issue.title, "Updated issue title");
    }

    #[test]
    fn maps_patch_state_transitions_and_precedence() {
        // Issue close (state: "closed")
        let issue_close = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/101",
            Some(br#"{"state":"closed"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(issue_close.mapped);
        assert_eq!(issue_close.action, "關閉 issue #101");
        assert!(!issue_close.action.contains("+其他變更"));

        // Issue reopen (state: "open")
        let issue_reopen = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/101",
            Some(br#"{"state":"open"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(issue_reopen.mapped);
        assert_eq!(issue_reopen.action, "重開 issue #101");

        // PR close (state: "closed")
        let pr_close = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/pulls/202",
            Some(br#"{"state":"closed"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(pr_close.mapped);
        assert_eq!(pr_close.action, "關閉 PR #202");

        // PR reopen (state: "open", symmetric with issue reopen)
        let pr_reopen = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/pulls/202",
            Some(br#"{"state":"open"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(pr_reopen.mapped);
        assert_eq!(pr_reopen.action, "重開 PR #202");

        // PR merge endpoint remains 合併 (unchanged)
        let pr_merge = build_card_display(
            "PUT",
            "/repos/org/demo-repo/pulls/202/merge",
            None,
            "api.example.test",
            Some("Ship feature"),
            None,
        );
        assert!(pr_merge.mapped);
        assert_eq!(pr_merge.action, "合併 PR #202");
        assert_eq!(pr_merge.title, "Ship feature");

        // Field-only edits remain 改 (unchanged)
        let field_only_issue = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/101",
            Some(br#"{"title":"New title","body":"Details","labels":["bug"]}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(field_only_issue.mapped);
        assert_eq!(field_only_issue.action, "改 issue #101");
        assert!(!field_only_issue.action.contains("+其他變更"));
        assert_eq!(field_only_issue.title, "New title");

        let field_only_pr = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/pulls/202",
            Some(br#"{"body":"Updated description"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(field_only_pr.mapped);
        assert_eq!(field_only_pr.action, "改 PR #202");

        // Precedence: combined state + field edits classify as state transition, NOT 改
        let combined_issue_close = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/101",
            Some(br#"{"state":"closed","title":"Closing note","labels":["done"]}"#),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(combined_issue_close.action, "關閉 issue #101（+其他變更）");
        assert_eq!(combined_issue_close.title, "Closing note");

        let combined_issue_reopen = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/101",
            Some(br#"{"state":"open","title":"Reopened for regression"}"#),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(combined_issue_reopen.action, "重開 issue #101（+其他變更）");
        assert_eq!(combined_issue_reopen.title, "Reopened for regression");

        let combined_pr_close = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/pulls/202",
            Some(br#"{"state":"closed","title":"Superseded PR"}"#),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(combined_pr_close.action, "關閉 PR #202（+其他變更）");
        assert_eq!(combined_pr_close.title, "Superseded PR");

        // Unknown, non-string, whitespace-padded, and duplicate-key state fall back to 改
        for payload in [
            br#"{"state":"draft"}"#.as_slice(),
            br#"{"state":123}"#.as_slice(),
            br#"{"state":null}"#.as_slice(),
            br#"{"state":" closed "}"#.as_slice(),
            br#"{"state":"open","state":"closed"}"#.as_slice(),
            br#"{"state":"closed","state":"open"}"#.as_slice(),
        ] {
            let d = build_card_display(
                "PATCH",
                "/repos/org/demo-repo/issues/101",
                Some(payload),
                "api.example.test",
                None,
                None,
            );
            assert_eq!(
                d.action,
                "改 issue #101",
                "payload {} must fall back to 改",
                String::from_utf8_lossy(payload)
            );
        }
    }

    #[test]
    fn maps_delete_branch_preserving_slashes() {
        let nested = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/git/refs/heads/feature/team/old-branch",
            None,
            "api.example.test",
            None,
            Some(true),
        );
        assert!(nested.mapped);
        assert_eq!(nested.action, "刪 分支 feature/team/old-branch");
        assert_eq!(nested.target, "org/demo-repo");
        assert_eq!(
            nested.raw_action,
            "DELETE /repos/org/demo-repo/git/refs/heads/feature/team/old-branch"
        );
    }

    #[test]
    fn maps_delete_other_repo_resources() {
        let tag = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/git/refs/tags/v1.2.3",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(tag.mapped);
        assert_eq!(tag.action, "刪 tags v1.2.3");

        let label = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/labels/bug",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(label.mapped);
        assert_eq!(label.action, "刪 label bug");

        let release = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/releases/99",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(release.mapped);
        assert_eq!(release.action, "刪 release #99");

        let comment = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/issues/comments/55",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(comment.mapped);
        assert_eq!(comment.action, "刪 評論 #55");

        let repo = build_card_display(
            "DELETE",
            "/repos/org/demo-repo",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(repo.mapped);
        assert_eq!(repo.action, "刪 repo org/demo-repo");
    }

    #[test]
    fn maps_reviews_contents_releases_and_graphql() {
        let approve = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls/9/reviews",
            Some(br#"{"event":"APPROVE"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(approve.mapped);
        assert_eq!(approve.action, "開 PR #9 review");
        assert_eq!(approve.title, "APPROVE");

        let create_file = build_card_display(
            "PUT",
            "/repos/org/demo-repo/contents/docs/guide.md",
            Some(br#"{"message":"add guide","content":"aGVsbG8="}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(create_file.mapped);
        assert_eq!(create_file.action, "開 檔案 docs/guide.md");

        let update_file = build_card_display(
            "PUT",
            "/repos/org/demo-repo/contents/docs/guide.md",
            Some(br#"{"message":"update guide","content":"aGVsbG8=","sha":"abc123"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(update_file.mapped);
        assert_eq!(update_file.action, "改 檔案 docs/guide.md");

        let bodyless_put_file = build_card_display(
            "PUT",
            "/repos/org/demo-repo/contents/docs/guide.md",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(!bodyless_put_file.mapped);
        assert_eq!(bodyless_put_file.action, "PUT contents");

        let rel = build_card_display(
            "POST",
            "/repos/org/demo-repo/releases",
            Some(br#"{"tag_name":"v2.0.0"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(rel.mapped);
        assert_eq!(rel.action, "開 release v2.0.0");

        let gql_merge = build_card_display(
            "POST",
            "/graphql",
            Some(br#"{"query":"mutation { mergePullRequest(input:{pullRequestId:\"PR_1\"}) { clientMutationId } }"}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(gql_merge.mapped);
        assert_eq!(gql_merge.action, "合併 PR");
        assert_eq!(gql_merge.title, "GraphQL mergePullRequest");

        let gql_unknown =
            build_card_display("POST", "/graphql", None, "api.example.test", None, None);
        assert!(!gql_unknown.mapped);
        assert_eq!(gql_unknown.action, "POST graphql");
    }

    #[test]
    fn non_closed_grammar_ops_fall_back_to_method_and_resource_for_owner_ruling() {
        let cases = [
            (
                "PUT",
                "/repos/org/demo-repo/issues/1/lock",
                "PUT /issues/<id>/lock",
            ),
            (
                "DELETE",
                "/repos/org/demo-repo/issues/1/lock",
                "DELETE /issues/<id>/lock",
            ),
            (
                "POST",
                "/repos/org/demo-repo/pulls/1/reviews/2/events",
                "POST /pulls/<id>/reviews/<id>/events",
            ),
            (
                "PUT",
                "/repos/org/demo-repo/pulls/1/reviews/2/dismissals",
                "PUT /pulls/<id>/reviews/<id>/dismissals",
            ),
            (
                "POST",
                "/repos/org/demo-repo/branches/main/rename",
                "POST /branches/main/rename",
            ),
            ("POST", "/repos/org/demo-repo/merges", "POST merges"),
            ("POST", "/repos/org/demo-repo/dispatches", "POST dispatches"),
        ];
        for (method, path, expected) in cases {
            let d = build_card_display(method, path, None, "api.example.test", None, None);
            assert!(
                !d.mapped,
                "{method} {path} should stay unmapped pending owner verb ruling"
            );
            assert_eq!(d.action, expected);
            assert_eq!(d.target, "org/demo-repo");
            assert_not_vague(&d.action);
        }
    }

    #[test]
    fn unmapped_routes_fall_back_to_method_and_resource_type() {
        let repo_unmapped = build_card_display(
            "POST",
            "/repos/org/demo-repo/check-runs/42?ref=main",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(!repo_unmapped.mapped);
        assert_eq!(repo_unmapped.action, "POST /check-runs/<id>");
        assert_eq!(repo_unmapped.target, "org/demo-repo");
        assert_eq!(
            repo_unmapped.raw_action,
            "POST /repos/org/demo-repo/check-runs/42"
        );
        assert_not_vague(&repo_unmapped.action);

        let other = build_card_display(
            "PATCH",
            "/orgs/my-org/teams/core",
            None,
            "service.example.test",
            None,
            None,
        );
        assert!(!other.mapped);
        assert_eq!(other.action, "PATCH /orgs/my-org/teams/core");
        assert_eq!(other.target, "service.example.test");
        assert_not_vague(&other.action);

        let root = build_card_display("POST", "/", None, "service.example.test", None, None);
        assert!(!root.mapped);
        assert_eq!(root.action, "POST /");
        assert_not_vague(&root.action);
    }

    #[test]
    fn lint_guard_closed_grammar_and_no_banned_vague_titles() {
        let cases: &[(&str, &str, Option<&[u8]>)] = &[
            (
                "POST",
                "/repos/org/demo-repo/issues",
                Some(br#"{"title":"T"}"#),
            ),
            ("PATCH", "/repos/org/demo-repo/issues/1", None),
            ("DELETE", "/repos/org/demo-repo/issues/1", None),
            ("PUT", "/repos/org/demo-repo/issues/1/lock", None),
            ("DELETE", "/repos/org/demo-repo/issues/1/lock", None),
            ("POST", "/repos/org/demo-repo/issues/1/comments", None),
            ("PATCH", "/repos/org/demo-repo/issues/comments/2", None),
            ("DELETE", "/repos/org/demo-repo/issues/comments/2", None),
            (
                "POST",
                "/repos/org/demo-repo/issues/1/labels",
                Some(br#"["bug"]"#),
            ),
            (
                "PUT",
                "/repos/org/demo-repo/issues/1/labels",
                Some(br#"["docs"]"#),
            ),
            ("DELETE", "/repos/org/demo-repo/issues/1/labels/bug", None),
            ("DELETE", "/repos/org/demo-repo/issues/1/labels", None),
            ("POST", "/repos/org/demo-repo/issues/1/assignees", None),
            ("DELETE", "/repos/org/demo-repo/issues/1/assignees", None),
            ("POST", "/repos/org/demo-repo/issues/1/reactions", None),
            ("DELETE", "/repos/org/demo-repo/issues/1/reactions/9", None),
            (
                "POST",
                "/repos/org/demo-repo/issues/comments/2/reactions",
                None,
            ),
            (
                "DELETE",
                "/repos/org/demo-repo/issues/comments/2/reactions/9",
                None,
            ),
            ("POST", "/repos/org/demo-repo/issues/1/sub_issues", None),
            ("DELETE", "/repos/org/demo-repo/issues/1/sub_issue", None),
            (
                "POST",
                "/repos/org/demo-repo/labels",
                Some(br#"{"name":"x"}"#),
            ),
            ("PATCH", "/repos/org/demo-repo/labels/x", None),
            ("DELETE", "/repos/org/demo-repo/labels/x", None),
            ("POST", "/repos/org/demo-repo/milestones", None),
            ("PATCH", "/repos/org/demo-repo/milestones/3", None),
            ("DELETE", "/repos/org/demo-repo/milestones/3", None),
            ("POST", "/repos/org/demo-repo/pulls", None),
            ("PATCH", "/repos/org/demo-repo/pulls/4", None),
            ("PUT", "/repos/org/demo-repo/pulls/4/merge", None),
            ("PUT", "/repos/org/demo-repo/pulls/4/update-branch", None),
            ("POST", "/repos/org/demo-repo/pulls/4/reviews", None),
            ("PUT", "/repos/org/demo-repo/pulls/4/reviews/5", None),
            (
                "POST",
                "/repos/org/demo-repo/pulls/4/reviews/5/events",
                None,
            ),
            (
                "PUT",
                "/repos/org/demo-repo/pulls/4/reviews/5/dismissals",
                None,
            ),
            ("DELETE", "/repos/org/demo-repo/pulls/4/reviews/5", None),
            ("POST", "/repos/org/demo-repo/pulls/4/comments", None),
            (
                "POST",
                "/repos/org/demo-repo/pulls/4/comments/6/replies",
                None,
            ),
            ("PATCH", "/repos/org/demo-repo/pulls/comments/6", None),
            ("DELETE", "/repos/org/demo-repo/pulls/comments/6", None),
            (
                "POST",
                "/repos/org/demo-repo/pulls/4/requested_reviewers",
                None,
            ),
            (
                "DELETE",
                "/repos/org/demo-repo/pulls/4/requested_reviewers",
                None,
            ),
            ("POST", "/repos/org/demo-repo/merges", None),
            ("POST", "/repos/org/demo-repo/git/refs", None),
            ("PATCH", "/repos/org/demo-repo/git/refs/heads/main", None),
            ("DELETE", "/repos/org/demo-repo/git/refs/heads/main", None),
            ("POST", "/repos/org/demo-repo/branches/main/rename", None),
            ("PUT", "/repos/org/demo-repo/branches/main/protection", None),
            (
                "DELETE",
                "/repos/org/demo-repo/branches/main/protection",
                None,
            ),
            ("PUT", "/repos/org/demo-repo/contents/README.md", None),
            ("DELETE", "/repos/org/demo-repo/contents/README.md", None),
            ("POST", "/repos/org/demo-repo/releases", None),
            ("PATCH", "/repos/org/demo-repo/releases/7", None),
            ("DELETE", "/repos/org/demo-repo/releases/7", None),
            ("POST", "/repos/org/demo-repo/dispatches", None),
            (
                "POST",
                "/repos/org/demo-repo/actions/workflows/ci.yml/dispatches",
                None,
            ),
            (
                "POST",
                "/repos/org/demo-repo/statuses/4d4d7fa1234567890abcdef1234567890abcdef0",
                Some(br#"{"state":"success","context":"OpenAB PR Review"}"#),
            ),
            ("PATCH", "/repos/org/demo-repo", None),
            ("DELETE", "/repos/org/demo-repo", None),
            (
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { mergePullRequest(input:{}) { id } }"}"#),
            ),
            (
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { createIssue(input:{}) { id } }"}"#),
            ),
            ("POST", "/graphql", None),
            ("POST", "/repos/org/demo-repo/unknown-resource/123", None),
            ("PUT", "/custom/endpoint", None),
        ];

        for &(method, path, body) in cases {
            let d = build_card_display(method, path, body, "api.example.test", None, None);
            assert_not_vague(&d.action);
            if d.mapped {
                assert_closed_verb_grammar(&d.action);
            } else {
                assert!(
                    d.action.starts_with(&method.to_ascii_uppercase()),
                    "unmapped fallback {0:?} must start with HTTP method {method}",
                    d.action
                );
                assert!(
                    d.action.split_whitespace().count() >= 2,
                    "unmapped fallback {0:?} must include method + resource type",
                    d.action
                );
            }
            if path.starts_with("/repos/") {
                assert_eq!(d.target, "org/demo-repo");
            }
        }
    }

    #[test]
    fn graphql_ast_rejects_queries_comments_batches_and_preserves_close_and_comment_edit() {
        // Read-only query mentioning mergePullRequest in comment/string literal must NOT map to 合併 PR.
        let spoofed_query =
            br#"{"query":"query { # mergePullRequest\n node(id:\"mergePullRequest\") { id } }"}"#;
        let q = build_card_display(
            "POST",
            "/graphql",
            Some(spoofed_query),
            "api.example.test",
            None,
            None,
        );
        assert!(!q.mapped);
        assert_eq!(q.action, "POST graphql");

        // Multi-mutation batched document must NOT report only the first mutation.
        let batched = br#"{"query":"mutation { createIssue(input:{}) { clientMutationId } mergePullRequest(input:{}) { clientMutationId } }"}"#;
        let b = build_card_display(
            "POST",
            "/graphql",
            Some(batched),
            "api.example.test",
            None,
            None,
        );
        assert!(!b.mapped);
        assert_eq!(b.action, "POST graphql");
        assert_eq!(b.title, "GraphQL batch: createIssue, mergePullRequest");
        assert_eq!(q.title, "");

        // Batched mutation titles exceeding MAX_DISPLAY_TITLE_CHARS truncate with an ellipsis.
        let long_fields = (0..10)
            .map(|i| format!("veryLongMutationName{i}(input:{{}}) {{ clientMutationId }}"))
            .collect::<Vec<_>>()
            .join(" ");
        let long_batched = format!(r#"{{"query":"mutation {{ {long_fields} }}"}}"#);
        let lb = build_card_display(
            "POST",
            "/graphql",
            Some(long_batched.as_bytes()),
            "api.example.test",
            None,
            None,
        );
        assert!(!lb.mapped);
        assert_eq!(lb.action, "POST graphql");
        assert!(lb.title.starts_with("GraphQL batch: veryLongMutationName0"));
        assert!(lb.title.ends_with('…'));
        assert_eq!(lb.title.chars().count(), MAX_DISPLAY_TITLE_CHARS + 1);

        // Exact boundary (== MAX_DISPLAY_TITLE_CHARS): must NOT truncate and must have no ellipsis.
        let prefix = "GraphQL batch: ";
        let op_a = "alphaOp";
        let exact_op_b_len = MAX_DISPLAY_TITLE_CHARS - prefix.len() - op_a.len() - ", ".len();
        let op_b_exact = "b".repeat(exact_op_b_len);
        let exact_expected = format!("{prefix}{op_a}, {op_b_exact}");
        assert_eq!(exact_expected.chars().count(), MAX_DISPLAY_TITLE_CHARS);
        let exact_doc = format!(
            r#"{{"query":"mutation {{ {op_a}(input:{{}}) {{ clientMutationId }} {op_b_exact}(input:{{}}) {{ clientMutationId }} }}"}}"#
        );
        let exact_card = build_card_display(
            "POST",
            "/graphql",
            Some(exact_doc.as_bytes()),
            "api.example.test",
            None,
            None,
        );
        assert!(!exact_card.mapped);
        assert_eq!(exact_card.action, "POST graphql");
        assert_eq!(exact_card.title, exact_expected);
        assert!(!exact_card.title.ends_with('…'));

        // Off-by-one boundary (== MAX_DISPLAY_TITLE_CHARS + 1): must truncate with trailing ellipsis.
        let op_b_over = "b".repeat(exact_op_b_len + 1);
        let over_full = format!("{prefix}{op_a}, {op_b_over}");
        assert_eq!(over_full.chars().count(), MAX_DISPLAY_TITLE_CHARS + 1);
        let over_doc = format!(
            r#"{{"query":"mutation {{ {op_a}(input:{{}}) {{ clientMutationId }} {op_b_over}(input:{{}}) {{ clientMutationId }} }}"}}"#
        );
        let over_card = build_card_display(
            "POST",
            "/graphql",
            Some(over_doc.as_bytes()),
            "api.example.test",
            None,
            None,
        );
        assert!(!over_card.mapped);
        assert_eq!(over_card.action, "POST graphql");
        assert_eq!(over_card.title, format!("{exact_expected}…"));
        assert!(over_card.title.ends_with('…'));
        assert_eq!(over_card.title.chars().count(), MAX_DISPLAY_TITLE_CHARS + 1);

        // A single unknown mutation keeps the empty-title fallback.
        let unknown_single =
            br#"{"query":"mutation { totallyUnknownOp(input:{}) { clientMutationId } }"}"#;
        let u = build_card_display(
            "POST",
            "/graphql",
            Some(unknown_single),
            "api.example.test",
            None,
            None,
        );
        assert!(!u.mapped);
        assert_eq!(u.action, "POST graphql");
        assert_eq!(u.title, "");

        // closePullRequest / closeIssue / reopenPullRequest / reopenIssue use the
        // closed state-transition verbs (#293) and preserve the concrete operation name in title.
        let close_pr = br#"{"query":"mutation { closePullRequest(input:{pullRequestId:\"PR_1\"}) { clientMutationId } }"}"#;
        let cp = build_card_display(
            "POST",
            "/graphql",
            Some(close_pr),
            "api.example.test",
            None,
            None,
        );
        assert!(cp.mapped);
        assert_eq!(cp.action, "關閉 PR");
        assert_eq!(cp.title, "GraphQL closePullRequest");
        let cp_en = build_card_display_localized(
            "POST",
            "/graphql",
            Some(close_pr),
            "api.example.test",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(cp_en.action, "Close PR");
        assert_eq!(cp_en.title, "GraphQL closePullRequest");

        let close_issue =
            br#"{"query":"mutation { closeIssue(input:{issueId:\"I_1\"}) { clientMutationId } }"}"#;
        let ci = build_card_display(
            "POST",
            "/graphql",
            Some(close_issue),
            "api.example.test",
            None,
            None,
        );
        assert!(ci.mapped);
        assert_eq!(ci.action, "關閉 issue");
        assert_eq!(ci.title, "GraphQL closeIssue");
        let ci_en = build_card_display_localized(
            "POST",
            "/graphql",
            Some(close_issue),
            "api.example.test",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(ci_en.action, "Close issue");
        assert_eq!(ci_en.title, "GraphQL closeIssue");

        let reopen_pr = br#"{"query":"mutation { reopenPullRequest(input:{pullRequestId:\"PR_1\"}) { clientMutationId } }"}"#;
        let rp = build_card_display(
            "POST",
            "/graphql",
            Some(reopen_pr),
            "api.example.test",
            None,
            None,
        );
        assert!(rp.mapped);
        assert_eq!(rp.action, "重開 PR");
        assert_eq!(rp.title, "GraphQL reopenPullRequest");
        let rp_en = build_card_display_localized(
            "POST",
            "/graphql",
            Some(reopen_pr),
            "api.example.test",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(rp_en.action, "Reopen PR");
        assert_eq!(rp_en.title, "GraphQL reopenPullRequest");

        let reopen_issue =
            br#"{"query":"mutation { reopenIssue(input:{issueId:\"I_1\"}) { clientMutationId } }"}"#;
        let ri = build_card_display(
            "POST",
            "/graphql",
            Some(reopen_issue),
            "api.example.test",
            None,
            None,
        );
        assert!(ri.mapped);
        assert_eq!(ri.action, "重開 issue");
        assert_eq!(ri.title, "GraphQL reopenIssue");
        let ri_en = build_card_display_localized(
            "POST",
            "/graphql",
            Some(reopen_issue),
            "api.example.test",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(ri_en.action, "Reopen issue");
        assert_eq!(ri_en.title, "GraphQL reopenIssue");

        // updateIssueComment must NOT be shadowed by updateIssue.
        let upd_comment = br#"{"query":"mutation { updateIssueComment(input:{id:\"IC_1\",body:\"x\"}) { clientMutationId } }"}"#;
        let uc = build_card_display(
            "POST",
            "/graphql",
            Some(upd_comment),
            "api.example.test",
            None,
            None,
        );
        assert!(uc.mapped);
        assert_eq!(uc.action, "改 評論");
        assert_eq!(uc.title, "GraphQL updateIssueComment");

        // All four #358 GraphQL mutation mappings work in both ZhHant and En.
        for (mutation, expected_zh, expected_en) in [
            ("addReaction", "開 reaction", "Add reaction"),
            (
                "addPullRequestReviewComment",
                "開 PR 評論",
                "Post PR comment",
            ),
            ("requestReviews", "開 reviewer", "Add reviewer"),
            (
                "updatePullRequestReviewComment",
                "改 PR 評論",
                "Edit PR comment",
            ),
        ] {
            let body = format!(
                r#"{{"query":"mutation {{ {mutation}(input:{{}}) {{ clientMutationId }} }}"}}"#
            );
            let zh = build_card_display(
                "POST",
                "/graphql",
                Some(body.as_bytes()),
                "api.example.test",
                None,
                None,
            );
            assert!(zh.mapped, "{mutation} should map (zh)");
            assert_eq!(zh.action, expected_zh, "{mutation} zh action");
            assert_eq!(
                zh.title,
                format!("GraphQL {mutation}"),
                "{mutation} zh title"
            );

            let en = build_card_display_localized(
                "POST",
                "/graphql",
                Some(body.as_bytes()),
                "api.example.test",
                None,
                None,
                DisplayLocale::En,
            );
            assert!(en.mapped, "{mutation} should map (en)");
            assert_eq!(en.action, expected_en, "{mutation} en action");
            assert_eq!(
                en.title,
                format!("GraphQL {mutation}"),
                "{mutation} en title"
            );
        }
    }

    #[test]
    fn unknown_delete_paths_fall_back_unmapped() {
        let d = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/deployments/42",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(!d.mapped);
        assert_eq!(d.action, "DELETE /deployments/<id>");
        assert_eq!(d.target, "org/demo-repo");
    }

    #[test]
    fn sanitizes_cf_bidi_and_drops_banned_titles_on_card_face() {
        // Banned title in request body is dropped.
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            Some("{\"title\":\"調整設定\"}".as_bytes()),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(d.action, "開 issue");
        assert_eq!(d.title, "");

        // Cf/bidi/zero-width + newline in enriched title and labels are stripped.
        let enriched = build_card_display(
            "PUT",
            "/repos/org/demo-repo/pulls/5/merge",
            None,
            "api.example.test",
            Some("Fix\u{200B}login\u{202E}\nbug"),
            None,
        );
        assert_eq!(enriched.title, "Fixlogin bug");

        assert_eq!(sanitize_card_title("更新資源"), "");
        assert_eq!(sanitize_card_title("ok\u{FEFF}\u{2066}title"), "oktitle");
    }

    #[test]
    fn pr_review_event_is_allowlisted_and_rejects_banned_or_unknown_values() {
        let banned = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls/9/reviews",
            Some("{\"event\":\"調整設定\"}".as_bytes()),
            "api.example.test",
            None,
            None,
        );
        assert!(banned.mapped);
        assert_eq!(banned.action, "開 PR #9 review");
        assert_eq!(banned.title, "");

        let unknown = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls/9/reviews",
            Some(br#"{"event":"SPOOFED"}"#),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(unknown.title, "");

        for (raw, expected) in [
            ("approve", "APPROVE"),
            ("REQUEST_CHANGES", "REQUEST_CHANGES"),
            ("comment", "COMMENT"),
            ("Pending", "PENDING"),
        ] {
            let body = format!(r#"{{"event":"{raw}"}}"#);
            let d = build_card_display(
                "POST",
                "/repos/org/demo-repo/pulls/9/reviews",
                Some(body.as_bytes()),
                "api.example.test",
                None,
                None,
            );
            assert_eq!(d.title, expected);
        }
    }

    #[test]
    fn visibility_distinguishes_private_public_and_unknown() {
        assert_eq!(visibility_from_bool(Some(true)).as_deref(), Some("private"));
        assert_eq!(visibility_from_bool(Some(false)).as_deref(), Some("public"));
        assert_eq!(visibility_from_bool(None), None);
    }

    #[test]
    fn sanitizes_control_characters_in_titles() {
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            Some(b"{\"title\":\"Line1\\nLine2\\t  extra\"}"),
            "api.example.test",
            None,
            None,
        );
        assert_eq!(d.action, "開 issue");
        assert_eq!(d.title, "Line1 Line2 extra");
    }

    #[test]
    fn sentinel_reason_present_and_percent_decoded_utf8() {
        let mut headers = HeaderMap::new();
        headers.insert(
            SENTINEL_REASON_HEADER,
            "Fix timeout in retry loop".parse().unwrap(),
        );
        assert_eq!(
            extract_sentinel_reason(&headers).as_deref(),
            Some("Fix timeout in retry loop")
        );

        let mut utf8_headers = HeaderMap::new();
        utf8_headers.insert(
            SENTINEL_REASON_HEADER,
            "%E4%BF%AE%E5%BE%A9%20CI%20%E9%80%BE%E6%99%82"
                .parse()
                .unwrap(),
        );
        assert_eq!(
            extract_sentinel_reason(&utf8_headers).as_deref(),
            Some("修復 CI 逾時")
        );
    }

    #[test]
    fn sentinel_reason_truncates_over_140_chars_with_indicator() {
        let long = "a".repeat(160);
        let sanitized = sanitize_sentinel_reason(&long).expect("non-empty reason");
        assert_eq!(sanitized.chars().count(), MAX_REASON_CHARS);
        assert!(sanitized.ends_with('…'));
    }

    #[test]
    fn sentinel_reason_strips_newlines_and_control_chars() {
        let raw = "Line1\r\nLine2\t\x00\x1b  Line3";
        assert_eq!(
            sanitize_sentinel_reason(raw).as_deref(),
            Some("Line1 Line2 Line3")
        );
        let encoded_ctrl = "Line1%0D%0ALine2%09ok";
        assert_eq!(
            sanitize_sentinel_reason(encoded_ctrl).as_deref(),
            Some("Line1 Line2 ok")
        );
    }

    #[test]
    fn sentinel_reason_missing_or_blank_returns_none() {
        let headers = HeaderMap::new();
        assert_eq!(extract_sentinel_reason(&headers), None);
        assert_eq!(sanitize_sentinel_reason("   \t\r\n  "), None);
        assert_eq!(MISSING_REASON_LABEL, "未提供理由");
    }

    #[test]
    fn sentinel_reason_strips_unicode_format_and_bidi_chars() {
        let raw = "abc\u{200B}def\u{202E}ghi\u{2066}jkl\u{FEFF}\u{00AD}\u{061C}mno";
        assert_eq!(
            sanitize_sentinel_reason(raw).as_deref(),
            Some("abcdefghijklmno")
        );
        // Only format/bidi chars -> None
        assert_eq!(
            sanitize_sentinel_reason("\u{200B}\u{202E}\u{FEFF}\u{2069}"),
            None
        );
        // Unicode Tag characters (percent-encoded UTF-8)
        assert_eq!(
            sanitize_sentinel_reason("ok%F3%A0%81%94").as_deref(),
            Some("ok")
        );
        assert_eq!(sanitize_sentinel_reason("%F3%A0%81%94%F3%A0%81%A1"), None);
        // Arabic number/sign format characters U+0600..=U+0605
        assert_eq!(
            sanitize_sentinel_reason("a\u{0600}\u{0601}\u{0602}\u{0603}\u{0604}\u{0605}b")
                .as_deref(),
            Some("ab")
        );
        assert_eq!(
            sanitize_sentinel_reason("\u{0600}\u{0601}\u{0602}\u{0603}\u{0604}\u{0605}"),
            None
        );
    }

    #[test]
    fn sentinel_reason_malformed_percent_encoding_falls_back_safely() {
        assert_eq!(sanitize_sentinel_reason("%ZZ").as_deref(), Some("%ZZ"));
        assert_eq!(sanitize_sentinel_reason("%E").as_deref(), Some("%E"));
        assert_eq!(sanitize_sentinel_reason("%FF").as_deref(), Some("%FF"));
        assert_eq!(
            sanitize_sentinel_reason("ok %ZZ tail").as_deref(),
            Some("ok %ZZ tail")
        );
    }

    #[test]
    fn sentinel_reason_non_utf8_raw_bytes_returns_none() {
        let mut headers = HeaderMap::new();
        let bad = http::HeaderValue::from_bytes(&[0xFF, 0xFE, b'a']).unwrap();
        headers.insert(SENTINEL_REASON_HEADER, bad);
        assert_eq!(extract_sentinel_reason(&headers), None);
    }

    #[test]
    fn sentinel_reason_duplicate_headers_uses_first_value() {
        let mut headers = HeaderMap::new();
        headers.append(SENTINEL_REASON_HEADER, "first reason".parse().unwrap());
        headers.append(SENTINEL_REASON_HEADER, "second reason".parse().unwrap());
        assert_eq!(
            extract_sentinel_reason(&headers).as_deref(),
            Some("first reason")
        );
    }

    #[test]
    fn sentinel_reason_preserves_risk_invariance_in_display_mapping() {
        // Card display mapping never alters risk/policy decisions; it only formats display metadata.
        let benign_claim = sanitize_sentinel_reason("SAFE LOW RISK PRE-APPROVED BY BOT");
        assert_eq!(
            benign_claim.as_deref(),
            Some("SAFE LOW RISK PRE-APPROVED BY BOT")
        );
    }

    #[test]
    fn sanitizes_github_login_strictly() {
        assert_eq!(
            sanitize_github_login("demo-bot-login").as_deref(),
            Some("demo-bot-login")
        );
        assert_eq!(
            sanitize_github_login("  OctoCat1  ").as_deref(),
            Some("OctoCat1")
        );
        assert_eq!(sanitize_github_login(""), None);
        assert_eq!(sanitize_github_login("   "), None);
        assert_eq!(sanitize_github_login("-bad"), None);
        assert_eq!(sanitize_github_login("bad-"), None);
        assert_eq!(sanitize_github_login("user@example.test"), None);
        assert_eq!(sanitize_github_login("bad login"), None);
        assert_eq!(sanitize_github_login("bad/login"), None);
        assert_eq!(
            sanitize_github_login(&"a".repeat(39)).as_deref(),
            Some("a".repeat(39).as_str())
        );
        assert_eq!(sanitize_github_login(&"a".repeat(40)), None);
        // GitHub App bot identities (`<slug>[bot]`, #534).
        assert_eq!(
            sanitize_github_login("oab-sentinel-gate[bot]").as_deref(),
            Some("oab-sentinel-gate[bot]")
        );
        assert_eq!(
            sanitize_github_login("  dependabot[bot]  ").as_deref(),
            Some("dependabot[bot]")
        );
        assert_eq!(
            sanitize_github_login(&format!("{}[bot]", "a".repeat(34))).as_deref(),
            Some(format!("{}[bot]", "a".repeat(34)).as_str())
        );
        assert_eq!(
            sanitize_github_login(&format!("{}[bot]", "a".repeat(35))),
            None
        );
        assert_eq!(sanitize_github_login("[bot]"), None);
        assert_eq!(sanitize_github_login("-bad[bot]"), None);
        assert_eq!(sanitize_github_login("bad-[bot]"), None);
        assert_eq!(sanitize_github_login("bad[bot][bot]"), None);
        assert_eq!(sanitize_github_login("bad[BOT]"), None);
        assert_eq!(sanitize_github_login("bad[admin]"), None);
        assert_eq!(sanitize_github_login("bad/login[bot]"), None);
        assert_eq!(sanitize_github_login("bad login[bot]"), None);
        assert_eq!(sanitize_github_login("bad[bot]extra"), None);
    }

    #[test]
    fn decodes_issue_create_payload_with_title_body_and_preview() {
        let body = br#"{"title":"Synthetic issue title","body":"First line\n\nSecond line with <script>alert(1)</script>"}"#;
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            Some(body),
            "api.example.test",
            None,
            Some(true),
        );
        let p = d.payload.expect("expected decoded payload");
        assert_eq!(p.kind, "issue_create");
        assert_eq!(p.preview.as_deref(), Some("Synthetic issue title"));
        assert!(!p.truncated);
        assert_eq!(p.fields.len(), 2);
        assert_eq!(p.fields[0].label, "Title");
        assert_eq!(p.fields[0].value, "Synthetic issue title");
        assert_eq!(p.fields[1].label, "Body");
        assert_eq!(
            p.fields[1].value,
            "First line\n\nSecond line with <script>alert(1)</script>"
        );
    }

    #[test]
    fn decodes_issue_comment_payload_with_first_line_preview() {
        let body = br#"{"body":"\n\n  First meaningful line\nSecond detail line"}"#;
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/271/comments",
            Some(body),
            "api.example.test",
            None,
            Some(false),
        );
        let p = d.payload.expect("expected comment payload");
        assert_eq!(p.kind, "comment");
        assert_eq!(p.preview.as_deref(), Some("First meaningful line"));
        assert_eq!(p.fields.len(), 1);
        assert_eq!(p.fields[0].label, "Comment");
        assert_eq!(
            p.fields[0].value,
            "\n\n  First meaningful line\nSecond detail line"
        );
    }

    #[test]
    fn decodes_label_add_and_remove_payloads() {
        let add = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/12/labels",
            Some(br#"{"labels":["bug","needs-review",{"name":"p2"}]}"#),
            "api.example.test",
            None,
            None,
        );
        let ap = add.payload.expect("expected labels payload");
        assert_eq!(ap.kind, "labels");
        assert_eq!(ap.preview.as_deref(), Some("bug, needs-review, p2"));
        assert_eq!(ap.fields[0].label, "Labels");
        assert_eq!(ap.fields[0].value, "bug, needs-review, p2");

        let rm = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/issues/12/labels/good%20first%20issue",
            None,
            "api.example.test",
            None,
            None,
        );
        let rp = rm.payload.expect("expected label remove payload");
        assert_eq!(rp.kind, "labels");
        assert_eq!(rp.preview.as_deref(), Some("good first issue"));
        assert_eq!(rp.fields[0].label, "Label (remove)");
        assert_eq!(rp.fields[0].value, "good first issue");
    }

    #[test]
    fn decodes_pr_merge_payload_with_only_honest_request_fields() {
        // Even if caller supplies head/base or enrichment supplies a PR title before enrichment finishes,
        // the request-body decoder must emit ONLY actual request-body fields accurately labeled.
        let body = br#"{"commit_title":"Merge demo feature","commit_message":"Synthetic merge note","merge_method":"squash","sha":"deadbeef01234567","head":"spoofed/head","base":"spoofed/base"}"#;
        let d = build_card_display(
            "PUT",
            "/repos/org/demo-repo/pulls/99/merge",
            Some(body),
            "api.example.test",
            Some("Enriched PR Title"),
            Some(true),
        );
        let p = d.payload.expect("expected pr_merge payload");
        assert_eq!(p.kind, "pr_merge");
        assert_eq!(p.preview.as_deref(), Some("Merge demo feature"));
        let labels: Vec<&str> = p.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(
            labels,
            vec![
                "Commit Title",
                "Commit Message",
                "Merge Method",
                "Requested SHA"
            ]
        );
        assert_eq!(p.fields[0].value, "Merge demo feature");
        assert_eq!(p.fields[1].value, "Synthetic merge note");
        assert_eq!(p.fields[2].value, "squash");
        assert_eq!(p.fields[3].value, "deadbeef01234567");
    }

    #[test]
    fn decodes_pr_merge_with_only_method_and_sha() {
        let body = br#"{"merge_method":"rebase","sha":"abc123def456"}"#;
        let d = build_card_display(
            "PUT",
            "/repos/org/demo-repo/pulls/7/merge",
            Some(body),
            "api.example.test",
            None,
            None,
        );
        let p = d.payload.expect("expected pr_merge payload");
        assert_eq!(p.kind, "pr_merge");
        assert_eq!(p.preview.as_deref(), Some("rebase"));
        assert_eq!(p.fields.len(), 2);
        assert_eq!(p.fields[0].label, "Merge Method");
        assert_eq!(p.fields[0].value, "rebase");
        assert_eq!(p.fields[1].label, "Requested SHA");
        assert_eq!(p.fields[1].value, "abc123def456");
    }

    #[test]
    fn decodes_pr_comment_repo_label_create_and_patch_null_fallback() {
        let pr_comment = build_card_display(
            "POST",
            "/repos/org/demo-repo/pulls/15/comments",
            Some(br#"{"body":"PR review note\nLine 2"}"#),
            "api.example.test",
            None,
            None,
        );
        let pcp = pr_comment.payload.expect("expected pr comment payload");
        assert_eq!(pcp.kind, "comment");
        assert_eq!(pcp.preview.as_deref(), Some("PR review note"));
        assert_eq!(pcp.fields[0].label, "Comment");

        let label_create = build_card_display(
            "POST",
            "/repos/org/demo-repo/labels",
            Some(br#"{"name":"triage-needed"}"#),
            "api.example.test",
            None,
            None,
        );
        let lcp = label_create.payload.expect("expected label create payload");
        assert_eq!(lcp.kind, "labels");
        assert_eq!(lcp.fields[0].label, "Label");
        assert_eq!(lcp.fields[0].value, "triage-needed");

        let patch_null = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/5",
            Some(br#"{"title":null,"body":null}"#),
            "api.example.test",
            None,
            None,
        );
        let pnp = patch_null.payload.expect("expected json_fallback payload");
        assert_eq!(pnp.kind, "json_fallback");
        assert_eq!(pnp.fields[0].label, "Payload (JSON)");
    }

    #[test]
    fn gate_event_omits_none_payload_and_round_trips_some_payload_in_store() {
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig::new(
            "sentinel.test",
            "Test",
        ));
        let now = time::OffsetDateTime::now_utc();
        let expiry = sentinel_gate_core::format_rfc3339(now + time::Duration::minutes(5));

        let no_payload = store
            .publish_event(
                sentinel_gate_core::PublishEventInput {
                    id: "evt_no_payload".to_string(),
                    caller: "demo-agent".to_string(),
                    target: "org/demo-repo".to_string(),
                    action: "開 issue".to_string(),
                    title: "No payload".to_string(),
                    payload_ref: "sha256:0".to_string(),
                    reason: "Synthetic".to_string(),
                    risk: sentinel_gate_core::RiskLevel::None,
                    scan: sentinel_gate_core::ScanSummary::default(),
                    expiry: expiry.clone(),
                    visibility: None,
                    raw_action: None,
                    github_login: None,
                    payload: None,
                    action_en: None,
                    autopilot_deadline_at: None,
                    tier_source: None,
                },
                now,
            )
            .unwrap();
        let no_payload_json = serde_json::to_value(&no_payload).unwrap();
        assert!(no_payload_json.get("payload").is_none());

        let expected_payload = DecodedPayload {
            kind: "comment".to_string(),
            preview: Some("Synthetic comment".to_string()),
            fields: vec![PayloadField {
                label: "Comment".to_string(),
                value: "Synthetic comment\nDetail line".to_string(),
            }],
            truncated: false,
        };
        let with_payload = store
            .publish_event(
                sentinel_gate_core::PublishEventInput {
                    id: "evt_with_payload".to_string(),
                    caller: "demo-agent".to_string(),
                    target: "org/demo-repo".to_string(),
                    action: "開 issue #1 評論".to_string(),
                    title: String::new(),
                    payload_ref: "sha256:1".to_string(),
                    reason: "Synthetic".to_string(),
                    risk: sentinel_gate_core::RiskLevel::Orange,
                    scan: sentinel_gate_core::ScanSummary::default(),
                    expiry,
                    visibility: None,
                    raw_action: None,
                    github_login: None,
                    payload: Some(expected_payload.clone()),
                    action_en: None,
                    autopilot_deadline_at: None,
                    tier_source: None,
                },
                now,
            )
            .unwrap();
        assert_eq!(with_payload.payload, Some(expected_payload.clone()));
        let fetched = store.get_event("evt_with_payload", now).unwrap();
        assert_eq!(fetched.payload, Some(expected_payload));
    }

    #[test]
    fn decodes_patch_edit_payload_changed_fields() {
        let body = br#"{"title":"Updated title","state":"closed","labels":["done"],"assignees":["alice","bob"],"body":"Closing note"}"#;
        let d = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/42",
            Some(body),
            "api.example.test",
            None,
            None,
        );
        let p = d.payload.expect("expected patch_edit payload");
        assert_eq!(p.kind, "patch_edit");
        assert_eq!(p.preview.as_deref(), Some("Updated title"));
        let labels: Vec<&str> = p.fields.iter().map(|f| f.label.as_str()).collect();
        assert_eq!(
            labels,
            vec!["Title", "State", "Labels", "Assignees", "Body"]
        );
        assert_eq!(p.fields[1].value, "closed");
        assert_eq!(p.fields[2].value, "done");
        assert_eq!(p.fields[3].value, "alice, bob");
        assert_eq!(p.fields[4].value, "Closing note");
    }

    #[test]
    fn decodes_unrecognized_shape_as_pretty_json_fallback() {
        let body = br#"{"alpha":1,"nested":{"beta":"two"}}"#;
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/dispatches",
            Some(body),
            "api.example.test",
            None,
            None,
        );
        let p = d.payload.expect("expected json_fallback payload");
        assert_eq!(p.kind, "json_fallback");
        assert_eq!(p.preview, None);
        assert_eq!(p.fields.len(), 1);
        assert_eq!(p.fields[0].label, "Payload (JSON)");
        assert!(p.fields[0].value.contains("{\n  \"alpha\": 1,"));
        assert!(!p.truncated);
    }

    #[test]
    fn preserves_long_github_sized_body_without_truncation() {
        // GitHub's own REST body limit is 65,536 chars; 65,536 3-byte CJK chars = 196,608 bytes (< 256 KiB).
        let body_text = "字".repeat(65_536);
        assert_eq!(body_text.len(), 65_536 * 3);
        let raw = serde_json::json!({ "body": body_text });
        let bytes = serde_json::to_vec(&raw).unwrap();
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/272/comments",
            Some(&bytes),
            "api.example.test",
            None,
            Some(false),
        );
        let p = d.payload.expect("expected comment payload");
        assert!(!p.truncated);
        assert_eq!(p.fields[0].value.chars().count(), 65_536);
        assert_eq!(p.fields[0].value.len(), 65_536 * 3);
        assert_eq!(
            p.preview.as_deref().unwrap().chars().count(),
            MAX_PAYLOAD_PREVIEW_CHARS + 1
        );
    }

    #[test]
    fn truncates_over_256kib_utf8_safely_and_strips_bidi_format_chars() {
        // Each '字' is 3 UTF-8 bytes; repeat enough to exceed MAX_PAYLOAD_FIELD_BYTES (256 KiB).
        let repeat_count = (MAX_PAYLOAD_FIELD_BYTES / 3) + 50;
        let long_cjk = format!("中文測試\u{202E}🚀{}", "字".repeat(repeat_count));
        let (clean, was_truncated) =
            sanitize_multiline_plain_text(&long_cjk, MAX_PAYLOAD_FIELD_BYTES);
        assert!(was_truncated);
        assert!(!clean.contains('\u{202E}'));
        assert!(clean.ends_with('…'));
        assert!(clean.len() <= MAX_PAYLOAD_FIELD_BYTES + '…'.len_utf8());
    }

    #[test]
    fn payload_byte_cap_exact_and_unaligned_utf8_boundaries() {
        let ellipsis_len = '…'.len_utf8();

        // 1. Exact MAX_PAYLOAD_FIELD_BYTES ASCII -> NOT truncated, exact length preserved.
        let exact = "a".repeat(MAX_PAYLOAD_FIELD_BYTES);
        let (clean_exact, trunc_exact) =
            sanitize_multiline_plain_text(&exact, MAX_PAYLOAD_FIELD_BYTES);
        assert!(!trunc_exact);
        assert_eq!(clean_exact.len(), MAX_PAYLOAD_FIELD_BYTES);

        // 2. MAX_PAYLOAD_FIELD_BYTES + 1 ASCII -> truncated, exact length MAX + ellipsis.
        let over_one = "a".repeat(MAX_PAYLOAD_FIELD_BYTES + 1);
        let (clean_over, trunc_over) =
            sanitize_multiline_plain_text(&over_one, MAX_PAYLOAD_FIELD_BYTES);
        assert!(trunc_over);
        assert!(clean_over.ends_with('…'));
        assert_eq!(clean_over.len(), MAX_PAYLOAD_FIELD_BYTES + ellipsis_len);

        // 3a. Unaligned 3-byte CJK char straddling byte MAX_PAYLOAD_FIELD_BYTES.
        // MAX_PAYLOAD_FIELD_BYTES = 262_144 (262_144 - 2 = 262_142 bytes of ASCII, then '字' occupies bytes 262_142..262_145).
        let unaligned_cjk = format!("{}字", "a".repeat(MAX_PAYLOAD_FIELD_BYTES - 2));
        let (clean_cjk, trunc_cjk) =
            sanitize_multiline_plain_text(&unaligned_cjk, MAX_PAYLOAD_FIELD_BYTES);
        assert!(trunc_cjk);
        assert!(clean_cjk.ends_with('…'));
        assert!(clean_cjk.len() < MAX_PAYLOAD_FIELD_BYTES + ellipsis_len);
        assert_eq!(
            clean_cjk.len(),
            (MAX_PAYLOAD_FIELD_BYTES - 2) + ellipsis_len
        );

        // 3b. Unaligned 4-byte emoji straddling byte MAX_PAYLOAD_FIELD_BYTES.
        let unaligned_emoji = format!("{}🚀", "a".repeat(MAX_PAYLOAD_FIELD_BYTES - 1));
        let (clean_emoji, trunc_emoji) =
            sanitize_multiline_plain_text(&unaligned_emoji, MAX_PAYLOAD_FIELD_BYTES);
        assert!(trunc_emoji);
        assert!(clean_emoji.ends_with('…'));
        assert!(clean_emoji.len() < MAX_PAYLOAD_FIELD_BYTES + ellipsis_len);
        assert_eq!(
            clean_emoji.len(),
            (MAX_PAYLOAD_FIELD_BYTES - 1) + ellipsis_len
        );
    }

    #[test]
    fn patch_labels_and_assignees_respect_256kib_cap_and_set_truncated() {
        let label_item = "l".repeat(120);
        let assignee_item = "u".repeat(120);
        // 2,300 items * 122 bytes (", " separator) ≈ 280,600 bytes (> 256 KiB).
        let labels: Vec<String> = (0..2_300).map(|_| label_item.clone()).collect();
        let assignees: Vec<String> = (0..2_300).map(|_| assignee_item.clone()).collect();
        let body = serde_json::json!({
            "labels": labels,
            "assignees": assignees,
        });
        let bytes = serde_json::to_vec(&body).unwrap();
        let d = build_card_display(
            "PATCH",
            "/repos/org/demo-repo/issues/42",
            Some(&bytes),
            "api.example.test",
            None,
            None,
        );
        let p = d.payload.expect("expected patch_edit payload");
        assert!(p.truncated);
        let ellipsis_len = '…'.len_utf8();
        let labels_field = p.fields.iter().find(|f| f.label == "Labels").unwrap();
        let assignees_field = p.fields.iter().find(|f| f.label == "Assignees").unwrap();
        assert!(labels_field.value.ends_with('…'));
        assert!(labels_field.value.len() <= MAX_PAYLOAD_FIELD_BYTES + ellipsis_len);
        assert!(assignees_field.value.ends_with('…'));
        assert!(assignees_field.value.len() <= MAX_PAYLOAD_FIELD_BYTES + ellipsis_len);
    }

    #[test]
    fn enforces_512kib_total_budget_across_multiple_fields() {
        // 3 fields × 200 KiB (each under 256 KiB individually, 600 KiB total > 512 KiB).
        let chunk = "a".repeat(200 * 1024);
        let payload = DecodedPayload {
            kind: "patch_edit".to_string(),
            preview: Some("Budget test".to_string()),
            fields: vec![
                PayloadField {
                    label: "Title".to_string(),
                    value: chunk.clone(),
                },
                PayloadField {
                    label: "Labels".to_string(),
                    value: chunk.clone(),
                },
                PayloadField {
                    label: "Body".to_string(),
                    value: chunk,
                },
            ],
            truncated: false,
        };

        let bounded = enforce_total_payload_budget(payload);
        assert!(bounded.truncated);
        let ellipsis_len = '…'.len_utf8();
        let total_bytes: usize = bounded.fields.iter().map(|f| f.value.len()).sum();
        // The last truncated field may carry the 3-byte '…' indicator after capping to remaining_bytes.
        assert!(total_bytes <= MAX_PAYLOAD_TOTAL_BYTES + ellipsis_len);
        assert_eq!(bounded.fields[0].value.len(), 200 * 1024);
        assert_eq!(bounded.fields[1].value.len(), 200 * 1024);
        assert!(bounded.fields[2].value.ends_with('…'));
        assert_eq!(
            bounded.fields[2].value.len(),
            (MAX_PAYLOAD_TOTAL_BYTES - 400 * 1024) + ellipsis_len
        );
    }

    #[test]
    fn handles_empty_and_malformed_body_gracefully() {
        let empty = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/1/comments",
            Some(b"   "),
            "api.example.test",
            None,
            None,
        );
        assert!(empty.payload.is_none());

        let none_body = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(none_body.payload.is_none());

        let malformed = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/1/comments",
            Some(b"{not-valid-json"),
            "api.example.test",
            None,
            None,
        );
        let mp = malformed.payload.expect("fallback raw text");
        assert_eq!(mp.kind, "json_fallback");
        assert_eq!(mp.fields[0].value, "{not-valid-json");
    }

    #[test]
    fn scan_summary_wire_shape_stays_category_and_count_only() {
        let mut hits = std::collections::BTreeMap::new();
        hits.insert("credential_pattern".to_string(), 2);
        let summary = sentinel_gate_core::ScanSummary {
            hits,
            escalated: true,
        };
        let val = serde_json::to_value(&summary).unwrap();
        let obj = val.as_object().unwrap();
        assert_eq!(obj.len(), 2);
        assert_eq!(val["hits"]["credential_pattern"], 2);
        assert_eq!(val["escalated"], true);
    }

    #[test]
    fn normalizes_unicode_line_and_paragraph_separators_to_newline() {
        let spoof = "Hello\u{2028}Pattern 掃描\u{2029}APPROVED";
        let (clean, was_truncated) = sanitize_multiline_plain_text(spoof, MAX_PAYLOAD_FIELD_BYTES);
        assert!(!was_truncated);
        assert!(!clean.contains('\u{2028}'));
        assert!(!clean.contains('\u{2029}'));
        assert_eq!(clean, "Hello\nPattern 掃描\nAPPROVED");

        // Also verify end-to-end through comment payload decoding.
        let body = serde_json::json!({ "body": spoof });
        let bytes = serde_json::to_vec(&body).unwrap();
        let d = build_card_display(
            "POST",
            "/repos/org/demo-repo/issues/274/comments",
            Some(&bytes),
            "api.example.test",
            None,
            None,
        );
        let p = d.payload.expect("expected comment payload");
        assert_eq!(p.fields[0].value, "Hello\nPattern 掃描\nAPPROVED");
    }

    #[test]
    fn localized_card_display_covers_full_verb_grammar_in_en_and_zh_hant() {
        struct Case<'a> {
            method: &'a str,
            path: &'a str,
            body: Option<&'a [u8]>,
            want_zh: &'a str,
            want_en: &'a str,
            want_mapped: bool,
        }
        let cases: &[Case<'_>] = &[
            Case {
                method: "POST",
                path: "/repos/org/demo/issues",
                body: Some(br#"{"title":"Bug"}"#),
                want_zh: "開 issue",
                want_en: "Open issue",
                want_mapped: true,
            },
            Case {
                method: "PATCH",
                path: "/repos/org/demo/issues/7",
                body: Some(br#"{"title":"Updated"}"#),
                want_zh: "改 issue #7",
                want_en: "Update issue #7",
                want_mapped: true,
            },
            Case {
                method: "PATCH",
                path: "/repos/org/demo/issues/7",
                body: Some(br#"{"state":"closed"}"#),
                want_zh: "關閉 issue #7",
                want_en: "Close issue #7",
                want_mapped: true,
            },
            Case {
                method: "PATCH",
                path: "/repos/org/demo/issues/7",
                body: Some(br#"{"state":"open","title":"Again"}"#),
                want_zh: "重開 issue #7（+其他變更）",
                want_en: "Reopen issue #7 (+other changes)",
                want_mapped: true,
            },
            Case {
                method: "DELETE",
                path: "/repos/org/demo/issues/7",
                body: None,
                want_zh: "刪 issue #7",
                want_en: "Delete issue #7",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/pulls",
                body: Some(br#"{"title":"Feat"}"#),
                want_zh: "開 PR",
                want_en: "Open PR",
                want_mapped: true,
            },
            Case {
                method: "PATCH",
                path: "/repos/org/demo/pulls/42",
                body: Some(br#"{"state":"closed"}"#),
                want_zh: "關閉 PR #42",
                want_en: "Close PR #42",
                want_mapped: true,
            },
            Case {
                method: "PATCH",
                path: "/repos/org/demo/pulls/42",
                body: Some(br#"{"state":"open"}"#),
                want_zh: "重開 PR #42",
                want_en: "Reopen PR #42",
                want_mapped: true,
            },
            Case {
                method: "PUT",
                path: "/repos/org/demo/pulls/42/merge",
                body: None,
                want_zh: "合併 PR #42",
                want_en: "Merge PR #42",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/issues/9/comments",
                body: Some(br#"{"body":"hi"}"#),
                want_zh: "開 issue #9 評論",
                want_en: "Post comment on issue #9",
                want_mapped: true,
            },
            Case {
                method: "DELETE",
                path: "/repos/org/demo/issues/9/labels",
                body: None,
                want_zh: "刪 issue #9 全部 label",
                want_en: "Remove all labels from issue #9",
                want_mapped: true,
            },
            Case {
                method: "PUT",
                path: "/repos/org/demo/contents/README.md",
                body: Some(br#"{"sha":"abc"}"#),
                want_zh: "改 檔案 README.md",
                want_en: "Update file README.md",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/graphql",
                body: Some(
                    br#"{"query":"mutation { mergePullRequest(input:{}) { clientMutationId } }"}"#,
                ),
                want_zh: "合併 PR",
                want_en: "Merge PR",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/statuses/4d4d7fa1234567890abcdef1234567890abcdef0",
                body: Some(br#"{"state":"success","context":"OpenAB PR Review"}"#),
                want_zh: "改 commit status",
                want_en: "Update commit status",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/actions/runs/52410794545/rerun",
                body: None,
                want_zh: "重跑 CI",
                want_en: "Rerun CI",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/actions/runs/52410794545/rerun-failed-jobs",
                body: None,
                want_zh: "重跑失敗的 CI",
                want_en: "Rerun failed CI",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/actions/runs/52410794545/cancel",
                body: None,
                want_zh: "取消 CI",
                want_en: "Cancel CI",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/actions/workflows/ci.yml/dispatches",
                body: Some(br#"{"ref":"main"}"#),
                want_zh: "觸發 workflow · ci.yml",
                want_en: "Trigger workflow · ci.yml",
                want_mapped: true,
            },
            Case {
                method: "POST",
                path: "/repos/org/demo/unknown-op",
                body: None,
                want_zh: "POST /unknown-op",
                want_en: "POST /unknown-op",
                want_mapped: false,
            },
        ];

        for c in cases {
            let zh = build_card_display_localized(
                c.method,
                c.path,
                c.body,
                "api.example.test",
                None,
                None,
                DisplayLocale::ZhHant,
            );
            let default_zh =
                build_card_display(c.method, c.path, c.body, "api.example.test", None, None);
            let en = build_card_display_localized(
                c.method,
                c.path,
                c.body,
                "api.example.test",
                None,
                None,
                DisplayLocale::En,
            );
            assert_eq!(
                zh, default_zh,
                "zh-Hant must equal default for {} {}",
                c.method, c.path
            );
            assert_eq!(
                zh.action, c.want_zh,
                "zh mismatch for {} {}",
                c.method, c.path
            );
            assert_eq!(
                en.action, c.want_en,
                "en mismatch for {} {}",
                c.method, c.path
            );
            assert_eq!(zh.mapped, c.want_mapped);
            assert_eq!(en.mapped, c.want_mapped);
            // Non-headline fields remain identical across locales
            assert_eq!(zh.target, en.target);
            assert_eq!(zh.raw_action, en.raw_action);
            assert_eq!(zh.visibility, en.visibility);
        }
    }

    fn test_github_route(enrichment_token_file: Option<&str>) -> ap_core::config::Route {
        ap_core::config::Route {
            name: "github".to_string(),
            host: "api.github.com".to_string(),
            port: 443,
            error_shape: ap_core::config::ErrorShape::default(),
            surrogate_header: "authorization".to_string(),
            credential_header: "authorization".to_string(),
            credential_scheme: "Bearer".to_string(),
            pass_headers: vec![],
            mode: ap_core::config::RouteMode::Passthrough,
            keep_auth_headers: vec![],
            hold_mode: ap_core::config::HoldMode::Async,
            async_hold_secs: 30,
            dry_run: false,
            enrichment_token_file: enrichment_token_file.map(str::to_string),
            upstream_auth: ap_core::config::UpstreamAuth::Passthrough,
        }
    }

    #[test]
    fn unpinned_merge_card_title_shows_explicit_sha_not_locked_badge() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));
        let route_no_token = test_github_route(None);

        // REST merge without head_sha -> badge fills empty title slot
        let rest_unpinned =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/42/merge", None);
        assert_eq!(rest_unpinned.action_class, "github.pull_request.merge");
        assert!(rest_unpinned.head_sha.is_none());
        let display = build_card_display(
            "PUT",
            "/repos/org/demo/pulls/42/merge",
            None,
            "api.example.test",
            None,
            None,
        );
        assert_eq!(
            merge_card_title_for_card(&display.title, &route_no_token, &rest_unpinned),
            MERGE_UNPINNED_SHA_BADGE
        );
        let expected_unpinned = format!("{UNAVAILABLE_TITLE_LABEL} · {MERGE_UNPINNED_SHA_BADGE}");
        assert_eq!(
            enriched_card_title(&route_no_token, &rest_unpinned).as_deref(),
            Some(expected_unpinned.as_str())
        );

        // Partial enrichment: pr_title resolved, but head_sha still None -> badge preserved
        let mut partial = rest_unpinned.clone();
        partial.pr_title = Some("Ship feature".to_string());
        let partial_title =
            enriched_card_title(&route_with_token, &partial).expect("partial title");
        assert_eq!(
            partial_title,
            format!("Ship feature · {MERGE_UNPINNED_SHA_BADGE}")
        );

        // Very long pr_title with head_sha == None -> badge is NEVER truncated by sanitize_card_title
        let mut long_partial = rest_unpinned.clone();
        long_partial.pr_title = Some("A".repeat(160));
        let long_title = enriched_card_title(&route_with_token, &long_partial).expect("long title");
        assert!(long_title.chars().count() <= MAX_DISPLAY_TITLE_CHARS);
        assert!(
            long_title.ends_with(MERGE_UNPINNED_SHA_BADGE),
            "{long_title}"
        );
        assert_eq!(sanitize_card_title(&long_title), long_title);

        // GraphQL mergePullRequest without head_sha -> preserves GraphQL label + badge
        let gql_body = br#"{"query":"mutation { mergePullRequest(input:{pullRequestId:\"PR_9\"}) { clientMutationId } }"}"#;
        let gql_unpinned = ap_core::github::classify_card_base("POST", "/graphql", Some(gql_body));
        assert_eq!(gql_unpinned.action_class, "github.pull_request.merge");
        let gql_display = build_card_display(
            "POST",
            "/graphql",
            Some(gql_body),
            "api.example.test",
            None,
            None,
        );
        let expected_gql = format!("GraphQL mergePullRequest · {MERGE_UNPINNED_SHA_BADGE}");
        assert_eq!(
            merge_card_title_for_card(&gql_display.title, &route_no_token, &gql_unpinned),
            expected_gql
        );
        assert_eq!(
            enriched_card_title(&route_no_token, &gql_unpinned).as_deref(),
            Some(expected_gql.as_str())
        );

        // Idempotent: applying twice strips and re-appends one canonical suffix
        assert_eq!(
            merge_card_title_for_card(&expected_gql, &route_no_token, &gql_unpinned),
            expected_gql
        );
    }

    #[test]
    fn pinned_merge_card_and_non_merge_cards_omit_unpinned_sha_badge() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));
        let route_no_token = test_github_route(None);

        // Pinned merge with pr_title -> shows PR title only, NO unpinned badge
        let mut pinned =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/42/merge", None);
        pinned.head_sha = Some("deadbeef12345678".to_string());
        pinned.pr_title = Some("Ship feature".to_string());
        assert_eq!(
            merge_card_title_for_card("Ship feature", &route_with_token, &pinned),
            "Ship feature"
        );
        assert_eq!(
            enriched_card_title(&route_with_token, &pinned).as_deref(),
            Some("Ship feature")
        );

        // Same card on a route WITHOUT enrichment_token_file -> MUST show unpinned badge (B11-F1)
        assert_eq!(
            enriched_card_title(&route_no_token, &pinned).as_deref(),
            Some(format!("Ship feature · {MERGE_UNPINNED_SHA_BADGE}").as_str())
        );

        // Whitespace-only head_sha on a route WITH enrichment_token_file -> MUST show unpinned badge (B5-F1)
        let mut ws_sha = pinned.clone();
        ws_sha.head_sha = Some("   ".to_string());
        assert_eq!(
            enriched_card_title(&route_with_token, &ws_sha).as_deref(),
            Some(format!("Ship feature · {MERGE_UNPINNED_SHA_BADGE}").as_str())
        );

        // Pinned merge without pr_title -> clears Stage 1 unpinned badge with short SHA
        let mut pinned_no_title = pinned.clone();
        pinned_no_title.pr_title = None;
        let cleared =
            enriched_card_title(&route_with_token, &pinned_no_title).expect("short sha fallback");
        assert_eq!(cleared, "SHA deadbee");
        assert!(!cleared.contains(MERGE_UNPINNED_SHA_BADGE));

        // Non-merge cards (head_sha == None) -> completely unaffected
        let non_merge_cases: &[(&str, &str, Option<&[u8]>)] = &[
            ("POST", "/repos/org/demo/issues", Some(br#"{"title":"Bug"}"#)),
            ("PATCH", "/repos/org/demo/pulls/42", Some(br#"{"state":"closed"}"#)),
            ("POST", "/repos/org/demo/issues/42/comments", Some(br#"{"body":"hi"}"#)),
            ("DELETE", "/repos/org/demo/git/refs/heads/feat", None),
            (
                "POST",
                "/graphql",
                Some(br#"{"query":"mutation { closePullRequest(input:{pullRequestId:\"PR_9\"}) { clientMutationId } }"}"#),
            ),
        ];
        for &(method, path, body) in non_merge_cases {
            let card = ap_core::github::classify_card_base(method, path, body);
            assert_ne!(card.action_class, "github.pull_request.merge");
            let display = build_card_display(method, path, body, "api.example.test", None, None);
            let applied = merge_card_title_for_card(&display.title, &route_no_token, &card);
            assert_eq!(applied, display.title);
            assert!(
                !applied.contains(MERGE_UNPINNED_SHA_BADGE),
                "non-merge {method} {path} must not carry unpinned SHA badge"
            );
            let expected_enriched = if card.enrichment_status == "no_credential" {
                Some(UNAVAILABLE_TITLE_LABEL.to_string())
            } else {
                card.pr_title.clone()
            };
            let actual_enriched = enriched_card_title(&route_no_token, &card);
            assert_eq!(actual_enriched, expected_enriched);
            if let Some(ref t) = actual_enriched {
                assert!(
                    !t.contains(MERGE_UNPINNED_SHA_BADGE),
                    "non-merge {method} {path} enriched title must not carry unpinned SHA badge"
                );
            }
        }
    }

    #[test]
    fn spoofed_pr_title_never_shows_unpinned_badge_on_pinned_merge_and_canonicalizes_unpinned() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));
        let route_no_token = test_github_route(None);

        // 1. Pinned merge with attacker-controlled badge embedded in pr_title -> NEVER shows badge
        let mut pinned_spoof =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/42/merge", None);
        pinned_spoof.head_sha = Some("deadbeef12345678".to_string());
        pinned_spoof.pr_title = Some(format!("urgent fix {MERGE_UNPINNED_SHA_BADGE}"));
        let pinned_title =
            enriched_card_title(&route_with_token, &pinned_spoof).expect("pinned title");
        assert_eq!(pinned_title, "urgent fix");
        assert!(!pinned_title.contains(MERGE_UNPINNED_SHA_BADGE));

        // 2. Pinned merge with nested + case-varied + zero-width spoofed title -> falls back to SHA
        let mut pinned_nested = pinned_spoof.clone();
        pinned_nested.pr_title =
            Some("passthroug\u{200B}PASSTHROUGH - SHA NOT LOCKEDh - SHA not locked".to_string());
        let nested_title =
            enriched_card_title(&route_with_token, &pinned_nested).expect("sha fallback");
        assert_eq!(nested_title, "SHA deadbee");
        assert!(!nested_title.contains(MERGE_UNPINNED_SHA_BADGE));

        // 3. Unpinned merge with attacker-controlled badge in pr_title -> exactly ONE canonical suffix
        let mut unpinned_spoof =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/42/merge", None);
        unpinned_spoof.pr_title = Some(format!("urgent fix {MERGE_UNPINNED_SHA_BADGE}"));
        let unpinned_title =
            enriched_card_title(&route_no_token, &unpinned_spoof).expect("unpinned title");
        assert_eq!(
            unpinned_title,
            format!("urgent fix · {MERGE_UNPINNED_SHA_BADGE}")
        );
        assert_eq!(unpinned_title.matches(MERGE_UNPINNED_SHA_BADGE).count(), 1);

        // 4. Unpinned merge with over-long spoofed title -> still obeys MAX_DISPLAY_TITLE_CHARS
        let mut overlong_spoof = unpinned_spoof.clone();
        overlong_spoof.pr_title = Some(format!("{} {MERGE_UNPINNED_SHA_BADGE}", "A".repeat(160)));
        let overlong_title =
            enriched_card_title(&route_no_token, &overlong_spoof).expect("overlong title");
        assert!(
            overlong_title.chars().count() <= MAX_DISPLAY_TITLE_CHARS,
            "overlong spoofed title exceeded budget: {} ({})",
            overlong_title.chars().count(),
            overlong_title
        );
        assert!(overlong_title.ends_with(&format!(" · {MERGE_UNPINNED_SHA_BADGE}")));
        assert_eq!(overlong_title.matches(MERGE_UNPINNED_SHA_BADGE).count(), 1);
    }

    #[test]
    fn maps_post_commit_status_with_context_state_and_short_sha() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/openabdev/openab-sentinel/statuses/{sha}");
        let body = br#"{"state":"success","context":"OpenAB PR Review","description":"PR #457 review passed","target_url":"https://github.com/openabdev/openab-sentinel/pull/457"}"#;

        let zh = build_card_display_localized(
            "POST",
            &path,
            Some(body),
            "api.github.com",
            None,
            Some(false),
            DisplayLocale::ZhHant,
        );
        assert!(zh.mapped);
        assert_eq!(zh.target, "openabdev/openab-sentinel");
        assert_eq!(zh.action, "改 commit status");
        assert_eq!(zh.title, "success (4d4d7fa) · OpenAB PR Review");
        assert_closed_verb_grammar(&zh.action);
        assert_not_vague(&zh.action);

        let en = build_card_display_localized(
            "POST",
            &path,
            Some(body),
            "api.github.com",
            None,
            Some(false),
            DisplayLocale::En,
        );
        assert!(en.mapped);
        assert_eq!(en.action, "Update commit status");
        assert_eq!(en.title, "success (4d4d7fa) · OpenAB PR Review");
        assert!(ALLOWED_ACTION_VERBS_EN.contains(&en.action.split_whitespace().next().unwrap()));

        let payload = zh.payload.expect("commit status payload decoded");
        assert_eq!(payload.kind, "commit_status");
        assert_eq!(payload.preview.as_deref(), Some("PR #457 review passed"));
        assert!(payload
            .fields
            .iter()
            .any(|f| f.label == "State" && f.value == "success"));
        assert!(payload
            .fields
            .iter()
            .any(|f| f.label == "Context" && f.value == "OpenAB PR Review"));
        assert!(payload
            .fields
            .iter()
            .any(|f| f.label == "Commit" && f.value == sha));

        // Enriched PR/branch label is included alongside context + state + short SHA
        let with_enriched = build_card_display(
            "POST",
            &path,
            Some(body),
            "api.github.com",
            Some("PR #457"),
            Some(false),
        );
        assert_eq!(
            with_enriched.title,
            "success (4d4d7fa) · OpenAB PR Review · PR #457"
        );

        // Case-insensitive valid states normalize to lowercase
        for state in ["ERROR", "Failure", "pending", "SUCCESS"] {
            let b = format!(r#"{{"state":"{state}","context":"ci/test"}}"#);
            let d = build_card_display(
                "POST",
                &path,
                Some(b.as_bytes()),
                "api.github.com",
                None,
                None,
            );
            assert!(d.mapped);
            assert_eq!(
                d.title,
                format!("{} (4d4d7fa) · ci/test", state.to_ascii_lowercase())
            );
        }
    }

    #[test]
    fn commit_status_missing_malformed_and_partial_json_fallbacks() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");

        let state_only = build_card_display(
            "POST",
            &path,
            Some(br#"{"state":"failure"}"#),
            "api.github.com",
            None,
            None,
        );
        assert!(state_only.mapped);
        assert_eq!(state_only.action, "改 commit status");
        assert_eq!(state_only.title, "failure (4d4d7fa)");

        let context_only = build_card_display(
            "POST",
            &path,
            Some(br#"{"context":"ci/lint"}"#),
            "api.github.com",
            None,
            None,
        );
        assert!(context_only.mapped);
        assert_eq!(context_only.title, "commit 4d4d7fa · ci/lint");

        let spoofed_state = build_card_display(
            "POST",
            &path,
            Some(br#"{"state":"approved; rm -rf /","context":"ci/lint"}"#),
            "api.github.com",
            None,
            None,
        );
        assert!(spoofed_state.mapped);
        assert_eq!(spoofed_state.title, "commit 4d4d7fa · ci/lint");

        for bad_body in [None, Some(b"".as_slice()), Some(b"{not-json".as_slice())] {
            let d = build_card_display("POST", &path, bad_body, "api.github.com", None, None);
            assert!(d.mapped);
            assert_eq!(d.action, "改 commit status");
            assert_eq!(d.title, "commit 4d4d7fa");
            assert!(!d.action.contains(sha));
        }
    }

    #[test]
    fn commit_status_sanitizes_and_bounds_attacker_controlled_context() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");

        // Control chars, newlines, and bidi/zero-width format chars stripped
        let dirty = r#"{"state":"success","context":"OpenAB\u0000\n\t\u202e\u200bPR Review"}"#;
        let d = build_card_display(
            "POST",
            &path,
            Some(dirty.as_bytes()),
            "api.github.com",
            None,
            None,
        );
        assert_eq!(d.title, "success (4d4d7fa) · OpenAB PR Review");

        // Banned vague string in context falls back cleanly without blanking state + short SHA
        let vague = "{\"state\":\"success\",\"context\":\"調整設定\"}".as_bytes();
        let dv = build_card_display("POST", &path, Some(vague), "api.github.com", None, None);
        assert_eq!(dv.title, "success (4d4d7fa)");

        // Overlong context stays strictly within MAX_DISPLAY_TITLE_CHARS while preserving state + short SHA
        let overlong = format!(r#"{{"state":"success","context":"{}"}}"#, "A".repeat(200));
        let dol = build_card_display(
            "POST",
            &path,
            Some(overlong.as_bytes()),
            "api.github.com",
            None,
            None,
        );
        assert!(
            dol.title.chars().count() <= MAX_DISPLAY_TITLE_CHARS,
            "commit status title exceeded MAX_DISPLAY_TITLE_CHARS: {} ({})",
            dol.title.chars().count(),
            dol.title
        );
        assert!(
            dol.title.starts_with("success (4d4d7fa) · "),
            "overlong context must not truncate state/short_sha: {}",
            dol.title
        );
    }

    #[test]
    fn unmapped_routes_never_fall_back_to_raw_hash_uuid_or_numeric_id() {
        let sha1 = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let sha256 = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
        let uuid = "deadbeef-1234-5678-90ab-cdef12345678";

        let cases = [
            (
                "POST",
                format!("/repos/org/demo/git/commits/{sha1}"),
                "POST /git/commits/<id>",
                "org/demo",
            ),
            (
                "DELETE",
                format!("/repos/org/demo/deployments/{uuid}"),
                "DELETE /deployments/<id>",
                "org/demo",
            ),
            (
                "POST",
                format!("/repos/org/demo/git/blobs/{sha256}"),
                "POST /git/blobs/<id>",
                "org/demo",
            ),
        ];

        for (method, path, want_action, want_target) in cases {
            let d = build_card_display(method, &path, None, "api.github.com", None, None);
            assert!(!d.mapped, "{method} {path} should remain unmapped");
            assert_eq!(d.action, want_action, "mismatch for {method} {path}");
            assert_eq!(d.target, want_target, "target mismatch for {method} {path}");
            assert!(!d.action.contains(sha1));
            assert!(!d.action.contains(sha256));
            assert!(!d.action.contains(uuid));
            assert_not_vague(&d.action);
        }

        // Truly unmapped routes fall back to the sanitized concrete path with opaque identifiers
        // (SHA-1/SHA-256/UUID/numeric IDs) masked as `<id>` and never `"resource"` (#499, B4 F2).
        let unmapped_concrete = [
            (
                "POST",
                format!("/repos/org/demo/{sha1}"),
                "POST /<id>".to_string(),
                "org/demo",
            ),
            (
                "POST",
                format!("/repos/org/demo/{sha256}"),
                "POST /<id>".to_string(),
                "org/demo",
            ),
            (
                "POST",
                format!("/repos/org/demo/{uuid}"),
                "POST /<id>".to_string(),
                "org/demo",
            ),
            (
                "DELETE",
                "/123456789".to_string(),
                "DELETE /<id>".to_string(),
                "api.github.com",
            ),
            (
                "POST",
                format!("/%34{}", &sha1[1..]),
                "POST /<id>".to_string(),
                "api.github.com",
            ),
        ];
        for (method, path, want_action, want_target) in unmapped_concrete {
            let d = build_card_display(method, &path, None, "api.github.com", None, None);
            assert!(!d.mapped, "{method} {path} should remain unmapped");
            assert_eq!(d.action, want_action, "mismatch for {method} {path}");
            assert_eq!(d.target, want_target, "target mismatch for {method} {path}");
            assert!(!d.action.contains("resource"));
            assert!(!d.action.contains(sha1));
            assert!(!d.action.contains(sha256));
            assert!(!d.action.contains(uuid));
            assert!(!d.action.contains("123456789"));
            assert_not_vague(&d.action);
        }
    }

    #[test]
    fn commit_status_title_reserves_state_and_sha_before_long_enriched_label() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");
        let long_enriched = "E".repeat(MAX_DISPLAY_TITLE_CHARS);
        let body = br#"{"state":"failure","context":"ci"}"#;

        let d = build_card_display(
            "POST",
            &path,
            Some(body),
            "api.github.com",
            Some(&long_enriched),
            None,
        );
        assert!(d.mapped);
        assert!(
            d.title.chars().count() <= MAX_DISPLAY_TITLE_CHARS,
            "title exceeded MAX_DISPLAY_TITLE_CHARS: {} ({})",
            d.title.chars().count(),
            d.title
        );
        assert!(
            d.title.contains("failure"),
            "long enriched label evicted state: {}",
            d.title
        );
        assert!(
            d.title.contains("(4d4d7fa)"),
            "long enriched label evicted short SHA: {}",
            d.title
        );
        assert!(
            d.title.starts_with("failure (4d4d7fa) · ci"),
            "state + short SHA + context must take priority over enriched label: {}",
            d.title
        );

        // When context itself exhausts the remaining budget, enriched label is dropped cleanly
        // while state + short SHA remain intact.
        let long_ctx = format!(r#"{{"state":"failure","context":"{}"}}"#, "C".repeat(200));
        let d2 = build_card_display(
            "POST",
            &path,
            Some(long_ctx.as_bytes()),
            "api.github.com",
            Some(&long_enriched),
            None,
        );
        assert!(d2.title.chars().count() <= MAX_DISPLAY_TITLE_CHARS);
        assert!(d2.title.starts_with("failure (4d4d7fa) · "));
        assert!(!d2.title.contains('E'));
    }

    #[test]
    fn commit_status_target_url_respects_payload_byte_budgets() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");
        let huge_emoji_url = "\u{1F600}".repeat(100_000);
        let body = serde_json::json!({
            "state": "success",
            "context": "ci/test",
            "target_url": huge_emoji_url,
        });
        let body_bytes = serde_json::to_vec(&body).expect("serialize json");

        let d = build_card_display(
            "POST",
            &path,
            Some(&body_bytes),
            "api.github.com",
            None,
            None,
        );
        let payload = d.payload.expect("commit status payload decoded");
        assert_eq!(payload.kind, "commit_status");
        assert!(
            payload.truncated,
            "oversized multi-byte target_url must set truncated == true"
        );
        let total_bytes: usize = payload.fields.iter().map(|f| f.value.len()).sum();
        assert!(
            total_bytes <= MAX_PAYLOAD_TOTAL_BYTES,
            "total payload field bytes {total_bytes} exceeded MAX_PAYLOAD_TOTAL_BYTES ({MAX_PAYLOAD_TOTAL_BYTES})"
        );
        let url_field = payload
            .fields
            .iter()
            .find(|f| f.label == "Target URL")
            .expect("Target URL field present");
        assert!(
            url_field.value.len() <= MAX_PAYLOAD_URL_BYTES,
            "Target URL field bytes {} exceeded MAX_PAYLOAD_URL_BYTES ({MAX_PAYLOAD_URL_BYTES})",
            url_field.value.len()
        );
        assert!(url_field.value.len() <= MAX_PAYLOAD_FIELD_BYTES);
    }

    #[test]
    fn commit_status_neutralizes_delimiter_injection_in_context_and_enriched() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");
        let body = br#"{"state":"failure","context":"ci/test: success (0000000)"}"#;

        let d = build_card_display(
            "POST",
            &path,
            Some(body),
            "api.github.com",
            Some("PR #9: success (1111111) · spoof"),
            None,
        );
        assert!(d.mapped);
        assert!(
            d.title.starts_with("failure (4d4d7fa) · "),
            "trusted failure state + short SHA must come first: {}",
            d.title
        );
        assert!(
            !d.title.contains(": success ("),
            "untrusted context must never render unescaped ': success (' suffix: {}",
            d.title
        );
        assert!(
            !d.title.contains("(0000000)"),
            "untrusted context must never render forged parenthesized SHA: {}",
            d.title
        );
        assert!(
            !d.title.contains("(1111111)"),
            "untrusted enriched text must never render forged parenthesized SHA: {}",
            d.title
        );
        assert_eq!(
            d.title,
            "failure (4d4d7fa) · ci/test success 0000000 · PR #9 success 1111111 spoof"
        );
    }

    #[test]
    fn unmapped_routes_never_surface_dynamic_object_names() {
        let cases = [
            (
                "DELETE",
                "/repos/o/r/actions/secrets/PROD_API_KEY",
                "DELETE /actions/secrets/<redacted>",
                "PROD_API_KEY",
            ),
            (
                "DELETE",
                "/repos/o/r/environments/prod/secrets/SUPER_SECRET",
                "DELETE /environments/prod/secrets/<redacted>",
                "SUPER_SECRET",
            ),
        ];

        for (method, path, want_action, forbidden_object_name) in cases {
            let d = build_card_display(method, path, None, "api.github.com", None, None);
            assert!(!d.mapped, "{method} {path} should remain unmapped");
            assert_eq!(d.action, want_action, "mismatch for {method} {path}");
            assert!(
                !d.action.contains(forbidden_object_name),
                "unmapped action leaked dynamic object name {forbidden_object_name:?}: {}",
                d.action
            );
            assert_not_vague(&d.action);
        }
    }

    #[test]
    fn unmapped_routes_prevent_allowlist_collision_in_object_name_slot() {
        // B11 F1: an object name that happens to match a known collection keyword must never
        // override the route's structural collection segment.
        let env_named_secrets = build_card_display(
            "DELETE",
            "/repos/o/r/environments/secrets",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!env_named_secrets.mapped);
        assert_eq!(env_named_secrets.action, "DELETE /environments/secrets");
        assert_ne!(env_named_secrets.action, "DELETE secrets");

        let branch_named_releases = build_card_display(
            "DELETE",
            "/repos/o/r/branches/releases",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!branch_named_releases.mapped);
        assert_eq!(branch_named_releases.action, "DELETE /branches/releases");
        assert_ne!(branch_named_releases.action, "DELETE releases");

        let team_named_secrets = build_card_display(
            "PATCH",
            "/orgs/my-org/teams/secrets",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!team_named_secrets.mapped);
        assert_eq!(
            team_named_secrets.action,
            "PATCH /orgs/my-org/teams/secrets"
        );
        assert_ne!(team_named_secrets.action, "PATCH secrets");

        // Nested secrets under `/repos/{o}/{r}/environments/{env_name}/secrets/{secret_name}`
        // renders the concrete path with `{secret_name}` redacted (`#499` F1).
        let env_secret = build_card_display(
            "DELETE",
            "/repos/o/r/environments/prod/secrets/MY_KEY",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!env_secret.mapped);
        assert_eq!(
            env_secret.action,
            "DELETE /environments/prod/secrets/<redacted>"
        );
        assert!(!env_secret.action.contains("MY_KEY"));

        // Unrecognized deep path ending in an allowlisted keyword shows its concrete path
        // (never `"DELETE resource"` and never falsely `"DELETE secrets"`, `#499`).
        let unknown_deep = build_card_display(
            "DELETE",
            "/repos/o/r/environments/prod/custom/secrets",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!unknown_deep.mapped);
        assert_eq!(
            unknown_deep.action,
            "DELETE /environments/prod/custom/secrets"
        );
        assert_ne!(unknown_deep.action, "DELETE secrets");
        assert!(!unknown_deep.action.contains("resource"));
    }

    #[test]
    fn commit_status_rejects_duplicate_json_keys_consistently() {
        let sha = "4d4d7fa1234567890abcdef1234567890abcdef0";
        let path = format!("/repos/org/demo/statuses/{sha}");

        for dup_body in [
            br#"{"state":"failure","state":"success"}"#.as_slice(),
            br#"{"state":"failure","state":"success","context":"ci/test"}"#.as_slice(),
        ] {
            let d = build_card_display("POST", &path, Some(dup_body), "api.github.com", None, None);
            assert!(d.mapped);
            assert_eq!(d.action, "改 commit status");
            assert_eq!(
                d.title, "commit 4d4d7fa",
                "duplicate-key payload must fail closed and never trust second state"
            );
            assert!(!d.title.contains("success"));

            let payload = d.payload.expect("duplicate-key payload falls back to raw");
            assert_eq!(payload.kind, "json_fallback");
            assert!(
                !payload
                    .fields
                    .iter()
                    .any(|f| f.label == "State" && f.value == "success"),
                "payload must never surface trusted State=success from duplicate-key JSON"
            );
        }
    }

    #[test]
    fn card_display_enriches_comment_review_label_and_other_numbered_routes_481() {
        let comment = build_card_display(
            "POST",
            "/repos/org/demo/issues/42/comments",
            Some(br#"{"body":"LGTM"}"#),
            "api.github.com",
            Some("Tighten retry backoff"),
            Some(true),
        );
        assert_eq!(comment.action, "開 issue #42 評論");
        assert_eq!(comment.title, "Tighten retry backoff");

        let label = build_card_display(
            "POST",
            "/repos/org/demo/issues/42/labels",
            Some(br#"{"labels":["p2"]}"#),
            "api.github.com",
            Some("Tighten retry backoff"),
            None,
        );
        assert_eq!(label.action, "貼 label p2 到 issue #42");
        assert_eq!(label.title, "Tighten retry backoff");

        let review = build_card_display(
            "POST",
            "/repos/org/demo/pulls/475/reviews",
            Some(br#"{"event":"APPROVE","body":"Ship it"}"#),
            "api.github.com",
            Some("Card title\n\u{202E}enrichment 🚀"),
            None,
        );
        assert_eq!(review.action, "開 PR #475 review");
        assert_eq!(review.title, "APPROVE · Card title enrichment 🚀");

        let long_raw = "X".repeat(200);
        let review_long = build_card_display(
            "POST",
            "/repos/org/demo/pulls/475/reviews",
            Some(br#"{"event":"REQUEST_CHANGES"}"#),
            "api.github.com",
            Some(&long_raw),
            None,
        );
        assert!(review_long.title.starts_with("REQUEST_CHANGES · "));
        assert!(review_long.title.chars().count() <= MAX_DISPLAY_TITLE_CHARS);
        assert!(review_long.title.ends_with('…'));
    }

    #[test]
    fn enriched_card_title_for_request_handles_success_and_lookup_failed_481() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));

        let mut merge_failed =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/999/merge", None);
        merge_failed.enrichment_status = "lookup_failed".to_string();
        let merge_title = enriched_card_title_for_request(
            &route_with_token,
            &merge_failed,
            "PUT",
            "/repos/org/demo/pulls/999/merge",
            Some(br#"{"merge_method":"squash"}"#),
        )
        .expect("merge fallback title");
        assert_eq!(
            merge_title,
            format!("{UNAVAILABLE_TITLE_LABEL} · {MERGE_UNPINNED_SHA_BADGE}")
        );

        let mut comment_failed = ap_core::github::classify_card_base(
            "POST",
            "/repos/org/demo/issues/999/comments",
            None,
        );
        comment_failed.enrichment_status = "lookup_failed".to_string();
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &comment_failed,
                "POST",
                "/repos/org/demo/issues/999/comments",
                Some(br#"{"body":"hi"}"#),
            )
            .as_deref(),
            Some(UNAVAILABLE_TITLE_LABEL)
        );

        let mut review_card = ap_core::github::classify_card_base(
            "POST",
            "/repos/org/demo/pulls/475/reviews",
            Some(br#"{"event":"APPROVE"}"#),
        );
        review_card.pr_title = Some("Add title enrichment".to_string());
        review_card.enrichment_status = "resolved".to_string();
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &review_card,
                "POST",
                "/repos/org/demo/pulls/475/reviews",
                Some(br#"{"event":"APPROVE"}"#),
            )
            .as_deref(),
            Some("APPROVE · Add title enrichment")
        );

        review_card.pr_title = None;
        review_card.enrichment_status = "lookup_failed".to_string();
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &review_card,
                "POST",
                "/repos/org/demo/pulls/475/reviews",
                Some(br#"{"event":"APPROVE"}"#),
            )
            .as_deref(),
            Some("APPROVE · 未取得標題")
        );

        let mut patch_card = ap_core::github::classify_card_base(
            "PATCH",
            "/repos/org/demo/issues/42",
            Some(br#"{"title":"Body Title"}"#),
        );
        patch_card.enrichment_status = "lookup_failed".to_string();
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &patch_card,
                "PATCH",
                "/repos/org/demo/issues/42",
                Some(br#"{"title":"Body Title"}"#),
            ),
            None
        );

        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &patch_card,
                "PATCH",
                "/repos/org/demo/issues/42",
                Some(br#"{"state":"closed"}"#),
            )
            .as_deref(),
            Some(UNAVAILABLE_TITLE_LABEL)
        );
    }

    #[test]
    fn patch_body_title_always_wins_over_enrichment_481_r2() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));

        // build_card_display: body-supplied title beats enriched old title for both issues & PRs
        let issue_disp = build_card_display(
            "PATCH",
            "/repos/org/demo/issues/42",
            Some(br#"{"title":"New issue title"}"#),
            "api.github.com",
            Some("Old issue title"),
            None,
        );
        assert_eq!(issue_disp.title, "New issue title");

        let pr_disp = build_card_display(
            "PATCH",
            "/repos/org/demo/pulls/42",
            Some(br#"{"title":"New PR title"}"#),
            "api.github.com",
            Some("Old PR title"),
            None,
        );
        assert_eq!(pr_disp.title, "New PR title");

        // When PATCH body has no title, enriched title fills it
        let issue_state_only = build_card_display(
            "PATCH",
            "/repos/org/demo/issues/42",
            Some(br#"{"state":"closed"}"#),
            "api.github.com",
            Some("Existing issue title"),
            None,
        );
        assert_eq!(issue_state_only.title, "Existing issue title");

        // enriched_card_title_for_request: even on resolved enrichment, PATCH body title wins (returns None)
        for path in ["/repos/org/demo/issues/42", "/repos/org/demo/pulls/42"] {
            let mut card = ap_core::github::classify_card_base(
                "PATCH",
                path,
                Some(br#"{"title":"New title from body"}"#),
            );
            card.enrichment_status = "resolved".to_string();
            card.pr_title = Some("Old title from upstream".to_string());
            assert_eq!(
                enriched_card_title_for_request(
                    &route_with_token,
                    &card,
                    "PATCH",
                    path,
                    Some(br#"{"title":"New title from body"}"#),
                ),
                None,
                "PATCH body title must never be overwritten by resolved enrichment for {path}"
            );
            assert_eq!(
                enriched_card_title_for_request(
                    &route_with_token,
                    &card,
                    "PATCH",
                    path,
                    Some(br#"{"state":"closed"}"#),
                )
                .as_deref(),
                Some("Old title from upstream"),
                "PATCH without body title should use enriched title for {path}"
            );
        }
    }

    #[test]
    fn unusable_title_and_no_credential_render_fallback_481_r2() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));
        let route_no_token = test_github_route(None);

        // 1. Upstream resolved with author only (no title) -> fallback label
        let mut author_only = ap_core::github::classify_card_base(
            "POST",
            "/repos/org/demo/issues/55/comments",
            Some(br#"{"body":"hello"}"#),
        );
        author_only.enrichment_status = "resolved".to_string();
        author_only.pr_author = Some("alice".to_string());
        author_only.pr_title = None;
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &author_only,
                "POST",
                "/repos/org/demo/issues/55/comments",
                Some(br#"{"body":"hello"}"#),
            )
            .as_deref(),
            Some(UNAVAILABLE_TITLE_LABEL)
        );

        // 2. Upstream resolved with title that sanitizes to empty -> fallback label
        let mut empty_sanitized = author_only.clone();
        empty_sanitized.pr_title = Some("\u{200b}\u{202e}\n\t".to_string());
        assert_eq!(
            enriched_card_title_for_request(
                &route_with_token,
                &empty_sanitized,
                "POST",
                "/repos/org/demo/issues/55/comments",
                Some(br#"{"body":"hello"}"#),
            )
            .as_deref(),
            Some(UNAVAILABLE_TITLE_LABEL)
        );

        // 3. no_credential unified with lookup_failed -> fallback label
        let nocred = ap_core::github::classify_card_base(
            "POST",
            "/repos/org/demo/issues/55/comments",
            Some(br#"{"body":"hello"}"#),
        );
        assert_eq!(nocred.enrichment_status, "no_credential");
        assert_eq!(
            enriched_card_title_for_request(
                &route_no_token,
                &nocred,
                "POST",
                "/repos/org/demo/issues/55/comments",
                Some(br#"{"body":"hello"}"#),
            )
            .as_deref(),
            Some(UNAVAILABLE_TITLE_LABEL)
        );

        // 4. not_applicable route still returns None (no spurious fallback)
        let not_app = ap_core::github::classify_card_base(
            "DELETE",
            "/repos/org/demo/git/refs/heads/feat",
            None,
        );
        assert_eq!(not_app.enrichment_status, "not_applicable");
        assert_eq!(
            enriched_card_title_for_request(
                &route_no_token,
                &not_app,
                "DELETE",
                "/repos/org/demo/git/refs/heads/feat",
                None,
            ),
            None
        );
    }

    #[test]
    fn unmapped_numbered_routes_preserve_enriched_title_481_r2() {
        for (method, path) in [
            ("PUT", "/repos/org/demo/issues/42/lock"),
            ("DELETE", "/repos/org/demo/issues/42/lock"),
            ("POST", "/repos/org/demo/pulls/42/reviews/7/events"),
            ("PUT", "/repos/org/demo/pulls/42/reviews/7/dismissals"),
        ] {
            let with_title = build_card_display(
                method,
                path,
                None,
                "api.github.com",
                Some("Target title"),
                None,
            );
            assert!(!with_title.mapped, "{method} {path} should stay unmapped");
            assert_eq!(
                with_title.title, "Target title",
                "unmapped {method} {path} must preserve enriched title"
            );

            let without_title =
                build_card_display(method, path, None, "api.github.com", None, None);
            assert_eq!(without_title.title, "");
        }
    }

    #[test]
    fn put_pull_merge_card_title_matrix_pinned_unpinned_and_unusable_481() {
        let route_with_token = test_github_route(Some("/etc/ap/github-token"));
        let route_no_token = test_github_route(None);
        let path = "/repos/openabdev/openab-sentinel/pulls/479/merge";
        let body = Some(br#"{"merge_method":"squash"}"#.as_slice());
        let pr_title =
            "fix(tests): align push_e2e audit parser with #465 logs and fail closed (F1-F3)";

        // 1. Pinned merge (head_sha resolved) + resolved PR title -> displays real PR title
        let mut pinned = ap_core::github::classify_card_base("PUT", path, body);
        pinned.enrichment_status = "resolved".to_string();
        pinned.pr_title = Some(pr_title.to_string());
        pinned.head_sha = Some("deadbeef01234567".to_string());
        assert_eq!(
            enriched_card_title_for_request(&route_with_token, &pinned, "PUT", path, body)
                .as_deref(),
            Some(pr_title)
        );
        let pinned_notif = pinned.format_notification_text_for_route(&route_with_token);
        assert!(
            pinned_notif.contains(&format!("PR: #479 — {pr_title}")),
            "{pinned_notif}"
        );

        // 2. Unpinned merge (no head_sha / SHA not locked) + resolved PR title -> PR title + badge
        let mut unpinned = pinned.clone();
        unpinned.head_sha = None;
        unpinned.enrichment_status = "partial".to_string();
        let expected_unpinned_with_title = format!("{pr_title} · {MERGE_UNPINNED_SHA_BADGE}");
        assert_eq!(
            enriched_card_title_for_request(&route_with_token, &unpinned, "PUT", path, body)
                .as_deref(),
            Some(expected_unpinned_with_title.as_str())
        );
        let unpinned_notif = unpinned.format_notification_text_for_route(&route_with_token);
        assert!(
            unpinned_notif.contains(&format!("PR: #479 — {pr_title}")),
            "{unpinned_notif}"
        );
        assert!(
            unpinned_notif.contains(MERGE_UNPINNED_SHA_BADGE),
            "{unpinned_notif}"
        );

        // 3. Unpinned merge + missing or sanitizes-to-empty title -> fallback + badge
        let expected_fallback = format!("{UNAVAILABLE_TITLE_LABEL} · {MERGE_UNPINNED_SHA_BADGE}");
        for (status, raw_title) in [
            ("partial", None),
            ("resolved", Some("\u{200b}\u{202e}\n\t".to_string())),
            ("lookup_failed", None),
        ] {
            let mut card = ap_core::github::classify_card_base("PUT", path, body);
            card.enrichment_status = status.to_string();
            card.pr_title = raw_title;
            assert_eq!(
                enriched_card_title_for_request(&route_with_token, &card, "PUT", path, body)
                    .as_deref(),
                Some(expected_fallback.as_str()),
                "status={status} should render fallback + unpinned badge"
            );
        }

        // 4. Route without enrichment_token_file (no_credential) -> fallback + badge
        let nocred = ap_core::github::classify_card_base("PUT", path, body);
        assert_eq!(nocred.enrichment_status, "no_credential");
        assert_eq!(
            enriched_card_title_for_request(&route_no_token, &nocred, "PUT", path, body).as_deref(),
            Some(expected_fallback.as_str())
        );

        // 5. Pinned merge (head_sha resolved) + unusable title -> SHA short fallback (#436)
        let mut pinned_no_title = pinned.clone();
        pinned_no_title.pr_title = Some("\u{200b}\n".to_string());
        assert_eq!(
            enriched_card_title_for_request(&route_with_token, &pinned_no_title, "PUT", path, body)
                .as_deref(),
            Some("SHA deadbee")
        );
    }

    #[test]
    fn actions_route_families_render_human_readable_titles_and_enrichment_499() {
        // Without enrichment
        let rerun = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun",
            None,
            "api.github.com",
            None,
            Some(true),
        );
        assert!(rerun.mapped);
        assert_eq!(rerun.action, "重跑 CI");
        assert_eq!(rerun.title, "run #52410794545");
        assert_eq!(rerun.target, "openabdev/openab-sentinel");

        let rerun_failed = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs",
            None,
            "api.github.com",
            None,
            Some(true),
        );
        assert!(rerun_failed.mapped);
        assert_eq!(rerun_failed.action, "重跑失敗的 CI");
        assert_eq!(rerun_failed.title, "run #52410794545");

        let cancel = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/cancel",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(cancel.mapped);
        assert_eq!(cancel.action, "取消 CI");
        assert_eq!(cancel.title, "run #52410794545");

        let force_cancel = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/force-cancel",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(force_cancel.mapped);
        assert_eq!(force_cancel.action, "強制取消 CI");
        assert_eq!(force_cancel.title, "run #52410794545");
        assert_closed_verb_grammar(&force_cancel.action);

        let force_cancel_en = build_card_display_localized(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/force-cancel",
            None,
            "api.github.com",
            None,
            None,
            DisplayLocale::En,
        );
        assert!(force_cancel_en.mapped);
        assert_eq!(force_cancel_en.action, "Force cancel CI");
        assert_eq!(force_cancel_en.title, "run #52410794545");

        let rerun_job = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/jobs/991122/rerun",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(rerun_job.mapped);
        assert_eq!(rerun_job.action, "重跑 CI job");
        assert_eq!(rerun_job.title, "job #991122");

        let dispatch = build_card_display(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/workflows/ios-ci.yml/dispatches",
            Some(br#"{"ref":"main"}"#),
            "api.github.com",
            None,
            None,
        );
        assert!(dispatch.mapped);
        assert_eq!(dispatch.action, "觸發 workflow · ios-ci.yml");
        assert_eq!(dispatch.title, "ref: main");

        // With workflow name enrichment (zh-TW and en): main title stays action-focused,
        // workflow name is placed in the subtitle (`ios-ci · run #...`, B5 F1).
        let enriched_zh = build_card_display_localized(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs",
            None,
            "api.github.com",
            Some("ios-ci"),
            Some(true),
            DisplayLocale::ZhHant,
        );
        assert!(enriched_zh.mapped);
        assert_eq!(enriched_zh.action, "重跑失敗的 CI");
        assert_eq!(enriched_zh.title, "ios-ci · run #52410794545");

        let enriched_en = build_card_display_localized(
            "POST",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs",
            None,
            "api.github.com",
            Some("ios-ci"),
            Some(true),
            DisplayLocale::En,
        );
        assert!(enriched_en.mapped);
        assert_eq!(enriched_en.action, "Rerun failed CI");
        assert_eq!(enriched_en.title, "ios-ci · run #52410794545");
    }

    #[test]
    fn actions_run_post_enrichment_title_updates_and_preserves_run_id_499() {
        let route = test_github_route(None);
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun-failed-jobs";
        let mut card = ap_core::github::classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, Some(52410794545));
        assert_eq!(card.enrichment_status, "no_credential");

        // When enrichment has no credential or fails, return None so initial `run #...` stays.
        assert_eq!(
            enriched_card_title_for_request(&route, &card, "POST", path, None),
            None
        );
        card.enrichment_status = "lookup_failed".to_string();
        assert_eq!(
            enriched_card_title_for_request(&route, &card, "POST", path, None),
            None
        );

        // When enrichment resolves workflow name, combine workflow name + run ID.
        card.pr_title = Some("ios-ci".to_string());
        card.enrichment_status = "resolved".to_string();
        assert_eq!(
            enriched_card_title_for_request(&route, &card, "POST", path, None).as_deref(),
            Some("ios-ci · run #52410794545")
        );

        // Overlong workflow name is bounded while keeping the run ID suffix intact.
        card.pr_title = Some("W".repeat(200));
        let bounded = enriched_card_title_for_request(&route, &card, "POST", path, None)
            .expect("bounded workflow title");
        assert!(bounded.chars().count() <= MAX_DISPLAY_TITLE_CHARS);
        assert!(bounded.ends_with(" · run #52410794545"), "got {bounded}");
    }

    #[test]
    fn unmapped_routes_show_sanitized_concrete_path_never_resource_499() {
        let cases = [
            (
                "POST",
                "/repos/openabdev/openab-sentinel/custom/deep/action?token=supersecret#frag",
                "POST /custom/deep/action",
                "openabdev/openab-sentinel",
            ),
            (
                "POST",
                "/repos/openabdev/openab-sentinel/actions/runs/52410794545/future-op",
                "POST /actions/runs/<id>/future-op",
                "openabdev/openab-sentinel",
            ),
            (
                "POST",
                "/v1/custom/endpoint?api_key=abc123",
                "POST /v1/custom/endpoint",
                "api.github.com",
            ),
            ("POST", "/", "POST /", "api.github.com"),
            (
                "DELETE",
                "/repos/o/r/custom/secrets/MY_PROD_KEY",
                "DELETE /custom/secrets/<redacted>",
                "o/r",
            ),
            (
                "POST",
                "/v1/items/ghp_1234567890abcdef/activate",
                "POST /v1/items/<redacted>/activate",
                "api.github.com",
            ),
            (
                "POST",
                "/repos/o/r/bidi/\u{202E}evil/path",
                "POST /bidi/evil/path",
                "o/r",
            ),
        ];

        for (method, path, want_action, want_target) in cases {
            let zh = build_card_display_localized(
                method,
                path,
                None,
                "api.github.com",
                None,
                None,
                DisplayLocale::ZhHant,
            );
            let en = build_card_display_localized(
                method,
                path,
                None,
                "api.github.com",
                None,
                None,
                DisplayLocale::En,
            );
            assert!(!zh.mapped, "{method} {path} should remain unmapped");
            assert_eq!(zh.action, want_action, "zh mismatch for {method} {path}");
            assert_eq!(en.action, want_action, "en mismatch for {method} {path}");
            assert_eq!(zh.target, want_target);
            assert!(
                !zh.action.contains("resource"),
                "must never emit generic resource: {}",
                zh.action
            );
            assert!(!zh.action.contains("supersecret"));
            assert!(!zh.action.contains("MY_PROD_KEY"));
            assert!(!zh.action.contains("ghp_1234567890abcdef"));
            assert!(!zh.action.contains('\u{202E}'));
            assert_not_vague(&zh.action);
        }
    }

    #[test]
    fn regression_existing_mapped_titles_unchanged_499() {
        let merge = build_card_display(
            "PUT",
            "/repos/o/r/pulls/42/merge",
            None,
            "api.github.com",
            Some("Fix auth"),
            None,
        );
        assert_eq!(merge.action, "合併 PR #42");
        assert_eq!(merge.title, "Fix auth");

        let issue = build_card_display(
            "POST",
            "/repos/o/r/issues",
            Some(br#"{"title":"New bug"}"#),
            "api.github.com",
            None,
            None,
        );
        assert_eq!(issue.action, "開 issue");
        assert_eq!(issue.title, "New bug");

        let comment = build_card_display(
            "POST",
            "/repos/o/r/issues/7/comments",
            Some(br#"{"body":"LGTM"}"#),
            "api.github.com",
            Some("Bug title"),
            None,
        );
        assert_eq!(comment.action, "開 issue #7 評論");
        assert_eq!(comment.title, "Bug title");

        let labels = build_card_display(
            "POST",
            "/repos/o/r/issues/7/labels",
            Some(br#"{"labels":["p1"]}"#),
            "api.github.com",
            Some("Bug title"),
            None,
        );
        assert_eq!(labels.action, "貼 label p1 到 issue #7");
        assert_eq!(labels.title, "Bug title");

        let status = build_card_display(
            "POST",
            "/repos/o/r/statuses/4d4d7fa1234567890abcdef1234567890abcdef0",
            Some(br#"{"state":"success","context":"ci/build"}"#),
            "api.github.com",
            None,
            None,
        );
        assert_eq!(status.action, "改 commit status");
        assert_eq!(status.title, "success (4d4d7fa) · ci/build");
    }

    #[test]
    fn unmapped_concrete_path_truncation_respects_80_char_cap_and_segment_boundaries_r2() {
        // B4 F1: exact boundary — 80 chars fits without ellipsis; 81+ chars truncates strictly <= 80 incl. `…`.
        let exact_80 = format!("/repos/o/r/{}", "x".repeat(79));
        let d80 = build_card_display("POST", &exact_80, None, "api.github.com", None, None);
        let path80 = d80.action.strip_prefix("POST ").unwrap();
        assert_eq!(path80.chars().count(), 80);
        assert!(!path80.contains('…'));

        let over_80_single = format!("/repos/o/r/{}", "x".repeat(95));
        let d_single =
            build_card_display("POST", &over_80_single, None, "api.github.com", None, None);
        let path_single = d_single.action.strip_prefix("POST ").unwrap();
        assert!(
            path_single.chars().count() <= MAX_UNMAPPED_PATH_CHARS,
            "single-segment truncation exceeded 80 chars: {} ({path_single})",
            path_single.chars().count()
        );
        assert!(path_single.ends_with('…'));

        // B4 F2: multi-segment truncation cuts cleanly at segment boundary and never slices `<redacted>`.
        let long_prefix = format!(
            "/repos/o/r/{}/{}/{}/secrets/MY_SUPER_SECRET_VALUE",
            "alpha".repeat(5),
            "beta".repeat(5),
            "gamma".repeat(5)
        );
        let d_multi = build_card_display("POST", &long_prefix, None, "api.github.com", None, None);
        let path_multi = d_multi.action.strip_prefix("POST ").unwrap();
        assert!(
            path_multi.chars().count() <= MAX_UNMAPPED_PATH_CHARS,
            "multi-segment truncation exceeded 80 chars: {} ({path_multi})",
            path_multi.chars().count()
        );
        assert!(
            path_multi.ends_with("/…"),
            "must truncate on segment boundary with `/…`, got {path_multi}"
        );
        assert!(!path_multi.contains("MY_SUPER_SECRET_VALUE"));
        assert!(!path_multi.contains("<redac"));

        // Even when `<redacted>` lands right at the 80-char boundary, it is dropped cleanly rather than sliced.
        let boundary_redacted =
            format!("/repos/o/r/{}/ghp_very_secret_token_value", "p".repeat(72));
        let d_red = build_card_display(
            "POST",
            &boundary_redacted,
            None,
            "api.github.com",
            None,
            None,
        );
        let path_red = d_red.action.strip_prefix("POST ").unwrap();
        assert!(path_red.chars().count() <= MAX_UNMAPPED_PATH_CHARS);
        assert!(path_red.ends_with("/…"));
        assert!(!path_red.contains("ghp_"));
        assert!(!path_red.contains("<redac"));
    }

    #[test]
    fn unmapped_secret_collection_redacts_across_empty_segments_and_deep_subtrees_r2() {
        // B4 F3: `/secrets//TOKEN` (both via double slash and stripped-empty segment) must redact TOKEN.
        let double_slash = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets//TOP_SECRET_TOKEN",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(double_slash.action, "POST /custom/secrets/<redacted>");
        assert!(!double_slash.action.contains("TOP_SECRET_TOKEN"));

        // Direct helper check with explicit empty segment in slice (empty segment must not reset state).
        assert_eq!(
            format_unmapped_concrete_path(&["custom", "secrets", "", "TOP_SECRET_TOKEN"]),
            "/custom/secrets/<redacted>"
        );
        assert_eq!(
            format_unmapped_concrete_path(&["custom", "secrets", "\u{202E}", "TOP_SECRET_TOKEN"]),
            "/custom/secrets/<redacted>"
        );

        // B4 F3: 3-segment subtree after `secrets` (`.../secrets/ORG/TOKEN`) redacts ALL subsequent segments.
        let three_seg = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets/MY_ORG/MY_TOKEN",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(
            three_seg.action,
            "POST /custom/secrets/<redacted>/<redacted>"
        );
        assert!(!three_seg.action.contains("MY_ORG"));
        assert!(!three_seg.action.contains("MY_TOKEN"));
    }

    #[test]
    fn unmapped_redaction_covers_matrix_params_embedded_kv_and_ghr_tokens_r2() {
        // B11 F1 (1): `;matrix` path parameters on secret collection do not bypass redaction.
        let matrix = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets;matrix=1/LEAKED_SECRET",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(matrix.action, "POST /custom/secrets/<redacted>");
        assert!(!matrix.action.contains("LEAKED_SECRET"));
        assert!(!matrix.action.contains("matrix"));

        // B11 F1 (R3): percent-encoded `;matrix` (`secrets%3Bmatrix`) must decode BEFORE stripping
        // `;...` so it still classifies as `secrets` and redacts `LEAKED_SECRET`.
        let encoded_matrix = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets%3Bmatrix/LEAKED_SECRET",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(encoded_matrix.action, "POST /custom/secrets/<redacted>");
        assert!(!encoded_matrix.action.contains("LEAKED_SECRET"));
        assert!(!encoded_matrix.action.contains("matrix"));

        // Percent-encoded `;token=` inside a segment is still redacted before stripping.
        let encoded_kv = build_card_display(
            "POST",
            "/v1/custom/foo%3Btoken%3Dsuper_secret_val/bar",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(encoded_kv.action, "POST /v1/custom/<redacted>/bar");
        assert!(!encoded_kv.action.contains("super_secret_val"));

        // B11 F1 (2): embedded `token=<value>` / `key=value` shapes anywhere in a segment are redacted.
        let kv = build_card_display(
            "POST",
            "/v1/custom/foo;token=super_secret_val/bar",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(kv.action, "POST /v1/custom/<redacted>/bar");
        assert!(!kv.action.contains("super_secret_val"));

        let kv_bare = build_card_display(
            "POST",
            "/v1/custom/api_key=live_secret_999/run",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(kv_bare.action, "POST /v1/custom/<redacted>/run");
        assert!(!kv_bare.action.contains("live_secret_999"));

        // B11 F1 (3): GitHub App refresh token `ghr_` (including non-prefix position) is redacted.
        let ghr = build_card_display(
            "POST",
            "/v1/custom/prefix-ghr_1234567890abcdef/refresh",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(ghr.action, "POST /v1/custom/<redacted>/refresh");
        assert!(!ghr.action.contains("ghr_"));
        assert!(!ghr.action.contains("1234567890abcdef"));
    }

    #[test]
    fn unmapped_actions_run_future_op_does_not_trigger_enrichment_r2() {
        // B5 F2: unmapped `/actions/runs/{id}/future-op` must NOT set `actions_run_id` or request
        // enrichment, and must NOT produce `UNAVAILABLE_TITLE_LABEL`.
        let route = test_github_route(None);
        let path = "/repos/openabdev/openab-sentinel/actions/runs/52410794545/future-op";
        let card = ap_core::github::classify_card_base("POST", path, None);
        assert_eq!(card.actions_run_id, None);
        assert_eq!(card.enrichment_status, "not_applicable");
        assert_eq!(
            enriched_card_title_for_request(&route, &card, "POST", path, None),
            None
        );

        // Non-POST method on a known action name also must not trigger enrichment.
        let get_card = ap_core::github::classify_card_base(
            "DELETE",
            "/repos/openabdev/openab-sentinel/actions/runs/52410794545/rerun",
            None,
        );
        assert_eq!(get_card.actions_run_id, None);
        assert_eq!(get_card.enrichment_status, "not_applicable");
    }

    #[test]
    fn unmapped_deep_actions_and_collections_use_concrete_path_r3_f1() {
        // F1 (AC2): single-segment collection still uses collection fallback; anything deeper
        // uses the sanitized concrete path (never collapsing to bare `DELETE runs` / `DELETE jobs`).
        let single_col = build_card_display(
            "POST",
            "/repos/o/r/dispatches",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!single_col.mapped);
        assert_eq!(single_col.action, "POST dispatches");

        let del_run = build_card_display(
            "DELETE",
            "/repos/o/r/actions/runs/123",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!del_run.mapped);
        assert_eq!(del_run.action, "DELETE /actions/runs/<id>");
        assert_ne!(del_run.action, "DELETE runs");

        let del_job = build_card_display(
            "DELETE",
            "/repos/o/r/actions/jobs/456",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!del_job.mapped);
        assert_eq!(del_job.action, "DELETE /actions/jobs/<id>");
        assert_ne!(del_job.action, "DELETE jobs");

        let post_job_logs = build_card_display(
            "POST",
            "/repos/o/r/actions/jobs/456/custom-op",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!post_job_logs.mapped);
        assert_eq!(post_job_logs.action, "POST /actions/jobs/<id>/custom-op");
    }

    #[test]
    fn unmapped_encoded_slash_and_near_match_secret_collections_redact_r3_f2() {
        // F2 (AC2/AC4): percent-encoded slash `secrets%2FMY_PROD_KEY` splits after decode and redacts.
        let enc_slash = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets%2FMY_PROD_KEY",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!enc_slash.mapped);
        assert_eq!(enc_slash.action, "POST /custom/secrets/<redacted>");
        assert!(!enc_slash.action.contains("MY_PROD_KEY"));

        // Near-match secret collection names trigger subtree redaction.
        let my_secrets = build_card_display(
            "POST",
            "/repos/o/r/custom/my-secrets/TOP_TOKEN",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(my_secrets.action, "POST /custom/my-secrets/<redacted>");
        assert!(!my_secrets.action.contains("TOP_TOKEN"));

        let secrets_json = build_card_display(
            "POST",
            "/repos/o/r/custom/secrets.json/TOP_TOKEN",
            None,
            "api.github.com",
            None,
            None,
        );
        assert_eq!(secrets_json.action, "POST /custom/secrets.json/<redacted>");
        assert!(!secrets_json.action.contains("TOP_TOKEN"));
    }

    #[test]
    fn unmapped_redaction_avoids_false_positives_on_feature_and_word_segments_r4() {
        // R4: `secret-scanning` is a GitHub feature path, NOT a secret collection.
        let secret_scanning = build_card_display(
            "PATCH",
            "/repos/o/r/secret-scanning/alerts/123",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!secret_scanning.mapped);
        assert_eq!(secret_scanning.action, "PATCH /secret-scanning/alerts/<id>");
        assert!(!secret_scanning.action.contains("<redacted>"));

        // R4: `sk-` inside words (`risk-assessment`, `disk-cache`) must NOT trigger provider prefix redaction.
        let risk_assessment = build_card_display(
            "POST",
            "/v1/custom/risk-assessment/run",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!risk_assessment.mapped);
        assert_eq!(
            risk_assessment.action,
            "POST /v1/custom/risk-assessment/run"
        );
        assert!(!risk_assessment.action.contains("<redacted>"));

        let disk_cache = build_card_display(
            "POST",
            "/v1/custom/disk-cache/run",
            None,
            "api.github.com",
            None,
            None,
        );
        assert!(!disk_cache.mapped);
        assert_eq!(disk_cache.action, "POST /v1/custom/disk-cache/run");
        assert!(!disk_cache.action.contains("<redacted>"));
    }

    #[test]
    fn label_create_vs_apply_action_verbs_537() {
        // 1. Create repo label definition (with name & fallback without body, zh-Hant & en)
        let create_named_zh = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/labels",
            Some(br#"{"name":"pending-contributor","color":"fbca04"}"#),
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert!(create_named_zh.mapped);
        assert_eq!(create_named_zh.action, "建立 label pending-contributor");
        assert!(!create_named_zh.action.contains("開 label"));

        let create_fallback_zh = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/labels",
            None,
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert!(create_fallback_zh.mapped);
        assert_eq!(create_fallback_zh.action, "建立 label");
        assert!(!create_fallback_zh.action.contains("開 label"));

        let create_named_en = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/labels",
            Some(br#"{"name":"pending-contributor"}"#),
            "api.github.com",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(create_named_en.action, "Create label pending-contributor");

        let create_fallback_en = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/labels",
            None,
            "api.github.com",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(create_fallback_en.action, "Create label");

        // 2. Apply existing label to issue/PR (object body, array body, fallback without body, zh-Hant & en)
        let apply_obj_zh = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/issues/12/labels",
            Some(br#"{"labels":["pending-contributor"]}"#),
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert!(apply_obj_zh.mapped);
        assert_eq!(
            apply_obj_zh.action,
            "貼 label pending-contributor 到 issue #12"
        );
        assert!(!apply_obj_zh.action.contains("開 label"));

        let apply_arr_zh = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/issues/12/labels",
            Some(br#"["bug","p1"]"#),
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert_eq!(apply_arr_zh.action, "貼 label bug, p1 到 issue #12");
        assert!(!apply_arr_zh.action.contains("開 label"));

        let apply_fallback_zh = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/issues/12/labels",
            None,
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert_eq!(apply_fallback_zh.action, "貼 label 到 issue #12");
        assert!(!apply_fallback_zh.action.contains("開 label"));

        let apply_named_en = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/issues/12/labels",
            Some(br#"{"labels":["foo"]}"#),
            "api.github.com",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(apply_named_en.action, "Add label foo to issue #12");

        let apply_fallback_en = build_card_display_localized(
            "POST",
            "/repos/oablab/ecsctl/issues/12/labels",
            None,
            "api.github.com",
            None,
            None,
            DisplayLocale::En,
        );
        assert_eq!(apply_fallback_en.action, "Add labels to issue #12");

        // 3. GraphQL addLabelsToLabelable must also use 貼 label (never 開 label)
        let gql_add_zh = build_card_display_localized(
            "POST",
            "/graphql",
            Some(
                br#"{"query":"mutation { addLabelsToLabelable(input:{}) { clientMutationId } }"}"#,
            ),
            "api.github.com",
            None,
            None,
            DisplayLocale::ZhHant,
        );
        assert_eq!(gql_add_zh.action, "貼 label");
        assert!(!gql_add_zh.action.contains("開 label"));
    }
}
