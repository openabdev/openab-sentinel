//! Deterministic mapping from HTTP method, GitHub REST path, and request body to
//! human-readable Sentinel Gate card display fields (`#126` action-first card face).
//!
//! No LLM or heuristic generation is used here. Raw `METHOD /path` is retained only in
//! [`CardDisplay::raw_action`] for detail views.

use http::HeaderMap;
use serde_json::Value;

const MAX_DISPLAY_TITLE_CHARS: usize = 120;
const MAX_REF_CHARS: usize = 120;
pub const MAX_REASON_CHARS: usize = 140;
pub const MAX_GITHUB_LOGIN_CHARS: usize = 39;
pub const SENTINEL_REASON_HEADER: &str = "x-sentinel-reason";
pub const MISSING_REASON_LABEL: &str = "未提供理由";

/// Sanitize an acting GitHub login string strictly to `[A-Za-z0-9-]`, max 39 chars.
/// Returns `None` if empty, overlong, or containing invalid characters (spaces, `@`, `/`, etc.).
pub fn sanitize_github_login(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_GITHUB_LOGIN_CHARS {
        return None;
    }
    if trimmed.starts_with('-') || trimmed.ends_with('-') {
        return None;
    }
    if trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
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
    let display = build_card_display(
        method,
        path,
        body,
        fallback_target,
        enriched_title,
        repo_private,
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
pub fn build_card_display(
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    fallback_target: &str,
    enriched_title: Option<&str>,
    repo_private: Option<bool>,
) -> CardDisplay {
    let method_upper = method.trim().to_ascii_uppercase();
    let clean_path = strip_query_and_fragment(path);
    let raw_action = format!("{method_upper} {clean_path}");
    let visibility = visibility_from_bool(repo_private);
    let enriched = enriched_title
        .map(|t| sanitize_single_line(t, MAX_DISPLAY_TITLE_CHARS))
        .filter(|t| !t.is_empty());

    let segs: Vec<&str> = clean_path
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();

    if segs.len() >= 3 && segs[0] == "repos" {
        let owner = segs[1];
        let repo = segs[2];
        let target = format!("{owner}/{repo}");
        let rest = &segs[3..];
        let json_body = body.and_then(|b| serde_json::from_slice::<Value>(b).ok());

        let mapped = match (method_upper.as_str(), rest) {
            // POST /repos/{o}/{r}/issues
            ("POST", ["issues"]) => {
                let body_title =
                    json_str_field(json_body.as_ref(), "title", MAX_DISPLAY_TITLE_CHARS);
                let action = match body_title {
                    Some(t) => format!("發 Issue：{t}"),
                    None => "發 Issue".to_string(),
                };
                Some((action, String::new()))
            }

            // DELETE /repos/{o}/{r}/issues/{n}
            ("DELETE", ["issues", n]) => Some((format!("刪除 Issue #{n}"), String::new())),

            // PUT /repos/{o}/{r}/pulls/{n}/merge
            ("PUT", ["pulls", n, "merge"]) => Some((
                format!("合併 PR #{n}"),
                enriched.clone().unwrap_or_default(),
            )),

            // POST /repos/{o}/{r}/pulls
            ("POST", ["pulls"]) => {
                let body_title =
                    json_str_field(json_body.as_ref(), "title", MAX_DISPLAY_TITLE_CHARS);
                let action = match body_title {
                    Some(t) => format!("開 PR：{t}"),
                    None => "開 PR".to_string(),
                };
                Some((action, String::new()))
            }

            // POST /repos/{o}/{r}/issues/{n}/comments
            ("POST", ["issues", n, "comments"]) => {
                Some((format!("在 issue/PR #{n} 留言"), String::new()))
            }

            // PATCH /repos/{o}/{r}/pulls/{n}
            ("PATCH", ["pulls", n]) => {
                let title = enriched
                    .clone()
                    .or_else(|| {
                        json_str_field(json_body.as_ref(), "title", MAX_DISPLAY_TITLE_CHARS)
                    })
                    .unwrap_or_default();
                Some((format!("修改 PR #{n}"), title))
            }

            // PATCH /repos/{o}/{r}/issues/{n}
            ("PATCH", ["issues", n]) => {
                let title = enriched
                    .clone()
                    .or_else(|| {
                        json_str_field(json_body.as_ref(), "title", MAX_DISPLAY_TITLE_CHARS)
                    })
                    .unwrap_or_default();
                Some((format!("修改 Issue #{n}"), title))
            }

            // DELETE /repos/{o}/{r}/git/refs/heads/{branch...} (preserves `/` in branch names)
            ("DELETE", ["git", "refs", "heads", branch @ ..]) if !branch.is_empty() => {
                let branch_name = sanitize_single_line(&branch.join("/"), MAX_REF_CHARS);
                Some((format!("刪除分支 {branch_name}"), String::new()))
            }

            // DELETE any other /repos/{o}/{r}/... resource
            ("DELETE", []) => Some((format!("刪除 repo {target}"), String::new())),
            ("DELETE", [resource]) => Some((format!("刪除 {resource}"), String::new())),
            ("DELETE", ["git", "refs", resource, rest_id @ ..]) if !rest_id.is_empty() => {
                let ident = sanitize_single_line(&rest_id.join("/"), MAX_REF_CHARS);
                Some((format!("刪除 {resource} {ident}"), String::new()))
            }
            ("DELETE", other) => {
                let ident = sanitize_single_line(other[other.len() - 1], MAX_REF_CHARS);
                let resource = other[..other.len() - 1].join("/");
                Some((format!("刪除 {resource} {ident}"), String::new()))
            }

            // POST /repos/{o}/{r}/merges
            ("POST", ["merges"]) => {
                let head = json_str_field(json_body.as_ref(), "head", MAX_REF_CHARS);
                let base = json_str_field(json_body.as_ref(), "base", MAX_REF_CHARS);
                let action = match (head, base) {
                    (Some(h), Some(b)) => format!("合併分支 {h} → {b}"),
                    (Some(h), None) => format!("合併分支 {h}"),
                    (None, Some(b)) => format!("合併分支 → {b}"),
                    (None, None) => "合併分支".to_string(),
                };
                Some((action, String::new()))
            }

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
            };
        }

        // Unmapped route under /repos/{o}/{r}/...
        return CardDisplay {
            action: raw_action.clone(),
            title: String::new(),
            target,
            raw_action,
            visibility,
            mapped: false,
        };
    }

    CardDisplay {
        action: raw_action.clone(),
        title: String::new(),
        target: fallback_target.to_string(),
        raw_action,
        visibility,
        mapped: false,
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

fn sanitize_single_line(input: &str, max_chars: usize) -> String {
    let collapsed = input
        .chars()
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

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(with_title.action, "發 Issue：Fix login bug");
        assert_eq!(with_title.title, "");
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
        assert_eq!(no_title.action, "發 Issue");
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
        assert_eq!(no_body.action, "發 Issue");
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
        assert_eq!(d.action, "刪除 Issue #7");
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
        assert_eq!(with_title.action, "開 PR：Add retry jitter");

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
        assert_eq!(d.action, "在 issue/PR #19 留言");
        assert_eq!(d.target, "org/demo-repo");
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
        assert_eq!(pr.action, "修改 PR #11");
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
        assert_eq!(issue.action, "修改 Issue #12");
        assert_eq!(issue.title, "Updated issue title");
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
        assert_eq!(nested.action, "刪除分支 feature/team/old-branch");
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
        assert_eq!(tag.action, "刪除 tags v1.2.3");

        let label = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/labels/bug",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(label.mapped);
        assert_eq!(label.action, "刪除 labels bug");

        let release = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/releases/99",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(release.mapped);
        assert_eq!(release.action, "刪除 releases 99");

        let comment = build_card_display(
            "DELETE",
            "/repos/org/demo-repo/issues/comments/55",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(comment.mapped);
        assert_eq!(comment.action, "刪除 issues/comments 55");

        let repo = build_card_display(
            "DELETE",
            "/repos/org/demo-repo",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(repo.mapped);
        assert_eq!(repo.action, "刪除 repo org/demo-repo");
    }

    #[test]
    fn maps_post_merges_head_and_base() {
        let full = build_card_display(
            "POST",
            "/repos/org/demo-repo/merges",
            Some(br#"{"head":"feature/a","base":"main"}"#),
            "api.example.test",
            None,
            Some(false),
        );
        assert!(full.mapped);
        assert_eq!(full.action, "合併分支 feature/a → main");

        let missing = build_card_display(
            "POST",
            "/repos/org/demo-repo/merges",
            Some(br#"{}"#),
            "api.example.test",
            None,
            None,
        );
        assert!(missing.mapped);
        assert_eq!(missing.action, "合併分支");
    }

    #[test]
    fn unmapped_routes_fall_back_to_method_and_path() {
        let repo_unmapped = build_card_display(
            "POST",
            "/repos/org/demo-repo/dispatches?ref=main",
            None,
            "api.example.test",
            None,
            None,
        );
        assert!(!repo_unmapped.mapped);
        assert_eq!(repo_unmapped.action, "POST /repos/org/demo-repo/dispatches");
        assert_eq!(repo_unmapped.target, "org/demo-repo");
        assert_eq!(
            repo_unmapped.raw_action,
            "POST /repos/org/demo-repo/dispatches"
        );

        let other = build_card_display(
            "POST",
            "/custom/endpoint",
            None,
            "service.example.test",
            None,
            None,
        );
        assert!(!other.mapped);
        assert_eq!(other.action, "POST /custom/endpoint");
        assert_eq!(other.target, "service.example.test");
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
        assert_eq!(d.action, "發 Issue：Line1 Line2 extra");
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
    }
}
