use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Body;
use bytes::Bytes;
use http::Request;
use http_body_util::BodyExt;

use super::*;
use crate::test_support::{
    buffer_sink, caller_key, client_for, start_upstream, Scratch, Upstream, HOST,
};
use ap_broker::registry::sha256_hex;

const AUTH: &str = "gate.example.test";
const SENTINEL: &str = "SENTINEL-DISCORD-TOKEN-0001";
const PATH_TOKEN: &str = "SENTINEL-PATH-TOKEN-0002";

struct Pt {
    app: Arc<PtApp>,
    key: String,
    audit: Arc<Mutex<Vec<u8>>>,
    up: Upstream,
    _s: Scratch,
}

impl Pt {
    async fn new(tag: &str) -> Pt {
        Self::with(tag, "").await
    }

    async fn with(tag: &str, pt_extra: &str) -> Pt {
        let up = start_upstream().await;
        let s = Scratch::new(tag);
        let key = caller_key();
        let text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1
{pt_extra}

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/", "/xap", "/me"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
paths = ["/up/"]

[probe]
enabled = true
"#,
            sha = sha256_hex(&key),
            port = up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let cfg = ap_core::config::load(&text).expect("valid");
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));
        Pt {
            app,
            key,
            audit,
            up,
            _s: s,
        }
    }

    fn req(&self, method: &str, path: &str) -> http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", AUTH)
            .header("x-ap-caller-key", self.key.as_str())
            .header("authorization", format!("Bot {SENTINEL}"))
    }

    fn audit_text(&self) -> String {
        String::from_utf8_lossy(&self.audit.lock().unwrap()).into_owned()
    }

    fn hits(&self) -> usize {
        self.up.hits.load(Ordering::SeqCst)
    }

    async fn send(&self, r: Request<Body>) -> Result<(http::response::Parts, Bytes), ()> {
        match handle(Arc::clone(&self.app), r).await {
            Ok(resp) => {
                let (p, b) = resp.into_parts();
                let bytes = b.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                Ok((p, bytes))
            }
            Err(_) => Err(()),
        }
    }
}

fn decision(p: &http::response::Parts) -> String {
    p.headers
        .get("x-ap-decision")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default()
}

fn code(b: &Bytes) -> String {
    let v: serde_json::Value = serde_json::from_slice(b).unwrap();
    v["code"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn get_passes_and_upstream_x_ap_headers_are_kept() {
    let t = Pt::new("get").await;
    let (p, b) = t
        .send(t.req("GET", "/discord/xap").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(decision(&p), "denied");
    assert_eq!(p.headers.get("x-ap-other").unwrap(), "kept");
    assert_eq!(p.headers.get("x-plain").unwrap(), "yes");
    assert_eq!(&b[..], b"upstream-body");
}

#[tokio::test]
async fn forwarded_headers_drop_the_caller_key_and_keep_authorization() {
    let t = Pt::new("fwd").await;
    let r = t
        .req("GET", "/discord/api/echo2?x=1")
        .header("x-ap-other", "1")
        .header("forwarded", "for=1")
        .header("tailscale-user-login", "someone")
        .header("cookie", "a=b")
        .body(Body::empty())
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    let names: Vec<String> = v["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h[0].as_str().unwrap().to_string())
        .collect();
    assert!(names.contains(&"authorization".to_string()));
    for gone in [
        "x-ap-caller-key",
        "x-ap-other",
        "forwarded",
        "tailscale-user-login",
        "cookie",
    ] {
        assert!(
            !names.contains(&gone.to_string()),
            "{gone} reached upstream"
        );
    }
    let auth = v["headers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h[0] == "authorization")
        .unwrap();
    assert_eq!(auth[1], format!("Bot {SENTINEL}"));
    assert!(v["path"].as_str().unwrap().ends_with("/api/echo2?x=1"));
    assert!(!t.audit_text().contains(&t.key));
}

#[tokio::test]
async fn write_is_423_no_grant_and_nothing_goes_upstream() {
    let t = Pt::new("post").await;
    let r = t
        .req("POST", "/discord/api/v10/channels/1/messages")
        .header("content-length", "2")
        .body(Body::from("{}"))
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 423);
    assert_eq!(decision(&p), "denied");
    assert_eq!(code(&b), "no_grant");
    assert_eq!(t.hits(), 0);
}

#[tokio::test]
async fn refusal_table() {
    let t = Pt::new("refuse").await;
    let mk = |f: &dyn Fn(http::request::Builder) -> http::request::Builder| {
        f(Request::builder()
            .method("GET")
            .uri("/discord/api/x")
            .header("host", AUTH))
        .body(Body::empty())
        .unwrap()
    };
    let key = t.key.clone();
    let cases: Vec<(&str, Request<Body>, u16, &str, &str)> = vec![
        (
            "missing key",
            mk(&|b| b),
            401,
            "rejected",
            "caller_rejected",
        ),
        (
            "malformed key",
            mk(&|b| b.header("x-ap-caller-key", "apk_short")),
            401,
            "rejected",
            "caller_rejected",
        ),
        (
            "unknown key",
            mk(&|b| b.header("x-ap-caller-key", caller_key())),
            401,
            "rejected",
            "caller_rejected",
        ),
        (
            "duplicate key",
            mk(&|b| {
                b.header("x-ap-caller-key", key.as_str())
                    .header("x-ap-caller-key", key.as_str())
            }),
            401,
            "rejected",
            "caller_rejected",
        ),
        (
            "unknown route",
            Request::builder()
                .uri("/nope/api/x")
                .header("host", AUTH)
                .header("x-ap-caller-key", key.as_str())
                .body(Body::empty())
                .unwrap(),
            423,
            "denied",
            "route_unknown",
        ),
        (
            "duplicate authorization",
            mk(&|b| {
                b.header("x-ap-caller-key", key.as_str())
                    .header("authorization", "a")
                    .header("authorization", "b")
            }),
            400,
            "denied",
            "authorization_duplicate",
        ),
        (
            "connect",
            Request::builder()
                .method("CONNECT")
                .uri("/discord/api/x")
                .header("host", AUTH)
                .body(Body::empty())
                .unwrap(),
            405,
            "denied",
            "connect_refused",
        ),
        (
            "upgrade",
            mk(&|b| b.header("upgrade", "websocket")),
            501,
            "denied",
            "websocket_unsupported",
        ),
        (
            "wrong host",
            Request::builder()
                .uri("/discord/api/x")
                .header("host", "evil.test")
                .header("x-ap-caller-key", key.as_str())
                .body(Body::empty())
                .unwrap(),
            400,
            "denied",
            "host_rejected",
        ),
        (
            "framing",
            mk(&|b| {
                b.header("x-ap-caller-key", key.as_str())
                    .header("content-length", "2")
                    .header("transfer-encoding", "chunked")
            }),
            400,
            "denied",
            "framing_refused",
        ),
    ];
    for (name, req, status, dec, c) in cases {
        let (p, b) = t.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), status, "{name}");
        assert_eq!(decision(&p), dec, "{name}");
        assert_eq!(code(&b), c, "{name}");
    }
    assert_eq!(t.hits(), 0);
}

#[tokio::test]
async fn path_variants_are_refused_with_no_upstream_hit() {
    let t = Pt::new("paths").await;
    for p in [
        "/discord/api/../x",
        "/discord/api/%2e%2e/x",
        "/discord/api/%2e/x",
        "/discord/api%2fx",
        "/discord//api/x",
        "/discord/api/%252e%252e/x",
    ] {
        let (parts, b) = t
            .send(t.req("GET", p).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(parts.status, 400, "{p}");
        assert_eq!(code(&b), "path_ambiguous", "{p}");
        assert_eq!(decision(&parts), "denied");
    }
    assert_eq!(t.hits(), 0);
}

#[tokio::test]
async fn no_sentinel_in_audit_for_any_outcome() {
    let t = Pt::new("sentinel").await;
    let hook = format!("/discord/api/v10/webhooks/1/{PATH_TOKEN}/github");
    let inter = format!("/discord/api/v10/interactions/1/{PATH_TOKEN}/callback");
    let _ = t
        .send(t.req("GET", &hook).body(Body::empty()).unwrap())
        .await;
    let _ = t
        .send(t.req("POST", &inter).body(Body::empty()).unwrap())
        .await;
    let _ = t
        .send(
            t.req("GET", "/discord/api/echo2")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let big = t
        .req("POST", "/discord/up/echo2")
        .header("content-length", "5000")
        .body(Body::empty())
        .unwrap();
    let _ = t.send(big).await;
    let bad = Request::builder()
        .uri("/discord/api/x")
        .header("host", AUTH)
        .header("x-ap-caller-key", "apk_bad")
        .header("authorization", format!("Bot {SENTINEL}"))
        .body(Body::empty())
        .unwrap();
    let _ = t.send(bad).await;
    let text = t.audit_text();
    assert!(!text.is_empty());
    for s in [SENTINEL, PATH_TOKEN, t.key.as_str()] {
        assert!(!text.contains(s), "{s} leaked: {text}");
    }
    assert!(text.contains("<redacted>"));
    assert!(text.contains("\"evidence\""));
    let tr = Trail::new("GET");
    assert!(!format!("{tr:?}").contains(SENTINEL));
}

#[tokio::test]
async fn body_over_declared_cap_is_413() {
    let t = Pt::new("cap").await;
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("content-length", "5000")
        .body(Body::empty())
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 413);
    assert_eq!(code(&b), "body_too_large");
    assert_eq!(t.hits(), 0);
}

fn chan_body() -> (
    tokio::sync::mpsc::Sender<Result<Bytes, std::io::Error>>,
    Body,
) {
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let s = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    (tx, Body::from_stream(s))
}

#[tokio::test]
async fn stall_after_a_prefix_aborts_with_body_failed_after_send() {
    let t = Pt::new("stall1").await;
    let (tx, body) = chan_body();
    tx.send(Ok(Bytes::from_static(b"abc"))).await.unwrap();
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    assert!(t.send(r).await.is_err());
    let text = t.audit_text();
    assert!(text.contains("body_failed_after_send"), "{text}");
    assert_eq!(text.matches("\"decision\"").count(), 1);
    drop(tx);
}

#[tokio::test]
async fn stall_before_the_first_byte_is_503() {
    let t = Pt::new("stall0").await;
    let (tx, body) = chan_body();
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 503);
    assert_eq!(decision(&p), "unavailable");
    assert_eq!(code(&b), "body_read_timeout");
    drop(tx);
}

#[tokio::test]
async fn undeclared_over_cap_after_a_prefix_aborts() {
    let t = Pt::new("over1").await;
    let (tx, body) = chan_body();
    tx.send(Ok(Bytes::from(vec![1u8; 600]))).await.unwrap();
    tx.send(Ok(Bytes::from(vec![1u8; 600]))).await.unwrap();
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    assert!(t.send(r).await.is_err());
    assert!(t.audit_text().contains("body_failed_after_send"));
    drop(tx);
}

#[tokio::test]
async fn undeclared_over_cap_before_any_byte_is_413() {
    let t = Pt::new("over0").await;
    let (tx, body) = chan_body();
    tx.send(Ok(Bytes::from(vec![1u8; 2000]))).await.unwrap();
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 413);
    assert_eq!(code(&b), "body_too_large");
    drop(tx);
}

#[tokio::test]
async fn chunked_body_reaches_upstream_chunked_without_content_length() {
    let t = Pt::new("chunked").await;
    let (tx, body) = chan_body();
    tx.send(Ok(Bytes::from_static(b"hello "))).await.unwrap();
    tx.send(Ok(Bytes::from_static(b"world"))).await.unwrap();
    drop(tx);
    let r = t
        .req("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_eq!(p.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(v["body_len"], 11);
    let names: Vec<&str> = v["headers"]
        .as_array()
        .unwrap()
        .iter()
        .map(|h| h[0].as_str().unwrap())
        .collect();
    assert!(names.contains(&"transfer-encoding"));
    assert!(!names.contains(&"content-length"));
}

#[tokio::test]
async fn unreachable_upstream_is_503_connect_failed() {
    let t = Pt::new("down").await;
    // Point the route at a closed port by rewriting the policy file.
    let text = std::fs::read_to_string(t._s.path().join("policy.toml")).unwrap();
    let dead = text.replace(&format!("port = {}", t.up.addr.port()), "port = 9");
    std::fs::write(t._s.path().join("policy.toml"), dead).unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (p, b) = t
        .send(t.req("GET", "/discord/api/x").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(p.status, 503);
    assert_eq!(code(&b), "connect_failed");
    assert_eq!(decision(&p), "unavailable");
}

#[cfg(feature = "stage1-probe")]
mod probe_tests {
    use super::*;

    async fn probe(t: &Pt, key: bool, path: &str) -> (http::response::Parts, Bytes) {
        let mut b = Request::builder()
            .method("POST")
            .uri(path)
            .header("host", AUTH)
            .header("content-length", "2");
        if key {
            b = b.header("x-ap-caller-key", t.key.as_str());
        }
        t.send(b.body(Body::from("{}")).unwrap()).await.unwrap()
    }

    #[tokio::test]
    async fn probe_needs_a_caller_key() {
        let t = Pt::new("probe-key").await;
        let (p, _) = probe(&t, false, "/__ap_probe/200/1").await;
        assert_eq!(p.status, 401);
        assert_eq!(decision(&p), "rejected");
    }

    #[tokio::test]
    async fn probe_answers_each_status_with_its_decision() {
        let t = Pt::new("probe-status").await;
        for (status, dec) in [
            (200, ""),
            (410, "expired"),
            (423, "denied"),
            (503, "unavailable"),
        ] {
            let (p, _) = probe(&t, true, &format!("/__ap_probe/{status}/1")).await;
            assert_eq!(p.status.as_u16(), status);
            assert_eq!(decision(&p), dec);
            assert!(p.headers.get("retry-after").is_none());
        }
        assert!(t.audit_text().contains("\"event\":\"completed\""));
        assert_eq!(t.hits(), 0);
    }

    #[tokio::test]
    async fn probe_rejects_bad_parameters() {
        let t = Pt::new("probe-bad").await;
        for path in [
            "/__ap_probe/201/1",
            "/__ap_probe/200/7",
            "/__ap_probe/200",
            "/__ap_probe/x/1",
        ] {
            let (p, b) = probe(&t, true, path).await;
            assert_eq!(p.status, 400, "{path}");
            assert_eq!(code(&b), "probe_params");
        }
    }

    #[tokio::test]
    async fn dropping_the_handler_records_client_gone() {
        let t = Pt::new("probe-gone").await;
        let r = Request::builder()
            .method("POST")
            .uri("/__ap_probe/200/10")
            .header("host", AUTH)
            .header("x-ap-caller-key", t.key.as_str())
            .header("content-length", "2")
            .body(Body::from("{}"))
            .unwrap();
        let fut = handle(Arc::clone(&t.app), r);
        let _ = tokio::time::timeout(Duration::from_millis(200), fut).await;
        assert!(t.audit_text().contains("\"event\":\"client_gone\""));
    }
}

// ---- caller key in the path (`/ap/<caller-key>/<route>/<rest>`) ----

impl Pt {
    /// A request carrying the caller key in the path prefix and no caller-key header.
    fn preq(&self, method: &str, path: &str) -> http::request::Builder {
        Request::builder()
            .method(method)
            .uri(format!("/ap/{}{path}", self.key))
            .header("host", AUTH)
            .header("authorization", format!("Bot {SENTINEL}"))
    }
}

/// Exact body, header and content type of a gate refusal.
fn assert_refusal(
    name: &str,
    p: &http::response::Parts,
    b: &Bytes,
    status: u16,
    dec: &str,
    c: &str,
) {
    assert_eq!(p.status.as_u16(), status, "{name}");
    assert_eq!(decision(p), dec, "{name}");
    assert_eq!(
        p.headers.get("content-type").unwrap(),
        "application/json",
        "{name}"
    );
    let want = format!("{{\"ap_decision\":\"{dec}\",\"code\":\"{c}\"}}");
    assert_eq!(std::str::from_utf8(b).unwrap(), want, "{name}");
}

#[tokio::test]
async fn path_key_is_stripped_routed_and_forwarded() {
    let t = Pt::new("pkey").await;
    let (p, b) = t
        .send(
            t.preq("GET", "/discord/api/echo2?x=1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p.status, 200);
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    let path = v["path"].as_str().unwrap();
    assert!(path.ends_with("/api/echo2?x=1"), "{path}");
    assert!(!path.contains("/ap/") && !path.contains(&t.key), "{path}");
    let auth = v["headers"]
        .as_array()
        .unwrap()
        .iter()
        .find(|h| h[0] == "authorization")
        .unwrap();
    assert_eq!(auth[1], format!("Bot {SENTINEL}"));
    assert!(!v.to_string().contains(&t.key));
    let text = t.audit_text();
    assert!(text.contains("\"path\":\"/api/echo2\""), "{text}");
    assert!(!text.contains(&t.key) && !text.contains("/ap/"), "{text}");
}

#[tokio::test]
async fn both_sources_are_ambiguous_even_when_each_is_valid() {
    let t = Pt::new("both").await;
    let r = t
        .preq("GET", "/discord/api/x")
        .header("x-ap-caller-key", t.key.as_str())
        .body(Body::empty())
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_refusal("both", &p, &b, 400, "denied", "caller_key_ambiguous");
    // Also when the header is not a valid key: still exactly-one-source, not a 401.
    let r = t
        .preq("GET", "/discord/api/x")
        .header("x-ap-caller-key", "apk_bad")
        .body(Body::empty())
        .unwrap();
    let (p, b) = t.send(r).await.unwrap();
    assert_refusal("both bad", &p, &b, 400, "denied", "caller_key_ambiguous");
    assert_eq!(t.hits(), 0);
    assert!(!t.audit_text().contains(&t.key));
}

#[tokio::test]
async fn path_key_failures_are_401_and_leak_nothing() {
    let t = Pt::new("pbad").await;
    let other = caller_key();
    let upper = t.key.to_ascii_uppercase();
    let cases = [
        ("unknown", format!("/ap/{other}/discord/api/x")),
        ("short", "/ap/apk_short/discord/api/x".to_string()),
        ("uppercase", format!("/ap/{upper}/discord/api/x")),
        ("no route", "/ap/apk_short/".to_string()),
        ("key only", format!("/ap/{other}")),
    ];
    for (name, path) in cases {
        let r = Request::builder()
            .uri(path)
            .header("host", AUTH)
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal(name, &p, &b, 401, "rejected", "caller_rejected");
        assert!(!String::from_utf8_lossy(&b).contains("apk_"), "{name}");
    }
    // A valid key with no route is refused after authentication, as route_unknown.
    for path in [format!("/ap/{}/", t.key), format!("/ap/{}", t.key)] {
        let r = Request::builder()
            .uri(path.clone())
            .header("host", AUTH)
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        if path.ends_with('/') {
            assert_refusal("no route", &p, &b, 423, "denied", "route_unknown");
        } else {
            assert_eq!(p.status, 401);
        }
    }
    assert_eq!(t.hits(), 0);
    let text = t.audit_text();
    for k in [t.key.as_str(), other.as_str(), "/ap/"] {
        assert!(!text.contains(k), "{k} leaked: {text}");
    }
}

#[tokio::test]
async fn path_form_keeps_the_other_checks() {
    let t = Pt::new("pchecks").await;
    for (path, c) in [
        ("/discord/api/../x", "path_ambiguous"),
        ("/discord/api/%2e%2e/x", "path_ambiguous"),
        ("/nope/api/x", "route_unknown"),
    ] {
        let (p, b) = t
            .send(t.preq("GET", path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(code(&b), c, "{path}");
        assert_eq!(decision(&p), "denied");
    }
    let (p, b) = t
        .send(
            t.preq("POST", "/discord/api/v10/channels/1/messages")
                .header("content-length", "2")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_refusal("write", &p, &b, 423, "denied", "no_grant");
    assert_eq!(t.hits(), 0);
    assert!(!t.audit_text().contains(&t.key));
}

#[tokio::test]
async fn no_path_key_in_audit_for_any_outcome() {
    let t = Pt::new("psentinel").await;
    let hook = format!("/discord/api/v10/webhooks/1/{PATH_TOKEN}/github");
    let _ = t
        .send(t.preq("GET", &hook).body(Body::empty()).unwrap())
        .await;
    let _ = t
        .send(
            t.preq("GET", "/discord/api/echo2")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let _ = t
        .send(
            t.preq("POST", "/discord/up/echo2")
                .header("content-length", "5000")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let _ = t
        .send(
            t.preq("GET", "/discord/api/../x")
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let _ = t
        .send(
            t.preq("GET", "/discord/api/x")
                .header("x-ap-caller-key", t.key.as_str())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
    let (tx, body) = chan_body();
    let r = t
        .preq("POST", "/discord/up/echo2")
        .header("transfer-encoding", "chunked")
        .body(body)
        .unwrap();
    let _ = t.send(r).await;
    drop(tx);
    let text = t.audit_text();
    assert!(!text.is_empty());
    for s in [SENTINEL, PATH_TOKEN, t.key.as_str(), "/ap/"] {
        assert!(!text.contains(s), "{s} leaked: {text}");
    }
    assert!(text.contains("\"evidence\""));
}

#[tokio::test]
async fn path_form_connect_failed_and_policy_unavailable_leak_nothing() {
    let t = Pt::new("pdown").await;
    let policy = t._s.path().join("policy.toml");
    let text = std::fs::read_to_string(&policy).unwrap();
    std::fs::write(
        &policy,
        text.replace(&format!("port = {}", t.up.addr.port()), "port = 9"),
    )
    .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    let (p, b) = t
        .send(t.preq("GET", "/discord/api/x").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_refusal("connect", &p, &b, 503, "unavailable", "connect_failed");
    std::fs::remove_file(&policy).unwrap();
    let (p, b) = t
        .send(t.preq("GET", "/discord/api/x").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_refusal("policy", &p, &b, 503, "unavailable", "policy_unavailable");
    let text = t.audit_text();
    assert!(!text.contains(&t.key) && !text.contains("/ap/"), "{text}");
}

/// Every refusal row of the outcome table (design 3.5), in both caller-key forms: status,
/// `X-AP-Decision` header and the exact fixed JSON body.
#[tokio::test]
async fn every_refusal_row_carries_the_decision_in_header_and_body() {
    let t = Pt::new("rows").await;
    let key = t.key.clone();
    let other = caller_key();
    // (name, form, request, status, decision, code); form 'h' = header, 'p' = path prefix.
    let mut cases: Vec<(String, Request<Body>, u16, &str, &str)> = Vec::new();
    for form in ['h', 'p'] {
        let mk = |method: &str, path: &str| -> http::request::Builder {
            if form == 'h' {
                t.req(method, path)
            } else {
                t.preq(method, path)
            }
        };
        let n = |s: &str| format!("{s} [{form}]");
        cases.push((
            n("401 unknown key"),
            if form == 'h' {
                Request::builder()
                    .uri("/discord/api/x")
                    .header("host", AUTH)
                    .header("x-ap-caller-key", other.as_str())
                    .body(Body::empty())
                    .unwrap()
            } else {
                Request::builder()
                    .uri(format!("/ap/{other}/discord/api/x"))
                    .header("host", AUTH)
                    .body(Body::empty())
                    .unwrap()
            },
            401,
            "rejected",
            "caller_rejected",
        ));
        cases.push((
            n("400 path"),
            mk("GET", "/discord/api/../x").body(Body::empty()).unwrap(),
            400,
            "denied",
            "path_ambiguous",
        ));
        cases.push((
            n("400 authorization dup"),
            mk("GET", "/discord/api/x")
                .header("authorization", "b")
                .body(Body::empty())
                .unwrap(),
            400,
            "denied",
            "authorization_duplicate",
        ));
        cases.push((
            n("400 framing"),
            mk("GET", "/discord/api/x")
                .header("content-length", "2")
                .header("transfer-encoding", "chunked")
                .body(Body::empty())
                .unwrap(),
            400,
            "denied",
            "framing_refused",
        ));
        cases.push((
            n("501 upgrade"),
            mk("GET", "/discord/api/x")
                .header("upgrade", "websocket")
                .body(Body::empty())
                .unwrap(),
            501,
            "denied",
            "websocket_unsupported",
        ));
        cases.push((
            n("413 declared"),
            mk("POST", "/discord/up/echo2")
                .header("content-length", "5000")
                .body(Body::empty())
                .unwrap(),
            413,
            "denied",
            "body_too_large",
        ));
        cases.push((
            n("423 no grant"),
            mk("DELETE", "/discord/api/x").body(Body::empty()).unwrap(),
            423,
            "denied",
            "no_grant",
        ));
        cases.push((
            n("423 route"),
            mk("GET", "/nope/api/x").body(Body::empty()).unwrap(),
            423,
            "denied",
            "route_unknown",
        ));
    }
    cases.push((
        "400 both sources".to_string(),
        t.preq("GET", "/discord/api/x")
            .header("x-ap-caller-key", key.as_str())
            .body(Body::empty())
            .unwrap(),
        400,
        "denied",
        "caller_key_ambiguous",
    ));
    cases.push((
        "400 host".to_string(),
        Request::builder()
            .uri("/discord/api/x")
            .header("host", "evil.test")
            .header("x-ap-caller-key", key.as_str())
            .body(Body::empty())
            .unwrap(),
        400,
        "denied",
        "host_rejected",
    ));
    cases.push((
        "405 connect".to_string(),
        Request::builder()
            .method("CONNECT")
            .uri("/discord/api/x")
            .header("host", AUTH)
            .body(Body::empty())
            .unwrap(),
        405,
        "denied",
        "connect_refused",
    ));
    for (name, req, status, dec, c) in cases {
        let (p, b) = t.send(req).await.unwrap();
        assert_refusal(&name, &p, &b, status, dec, c);
        let text = String::from_utf8_lossy(&b);
        assert!(!text.contains("apk_") && !text.contains(SENTINEL), "{name}");
    }
    assert_eq!(t.hits(), 0);
    let text = t.audit_text();
    for k in [key.as_str(), other.as_str(), "/ap/"] {
        assert!(!text.contains(k), "{k} leaked: {text}");
    }

    // 503 body_read_timeout, in both forms.
    for form in ['h', 'p'] {
        let (tx, body) = chan_body();
        let b = if form == 'h' {
            t.req("POST", "/discord/up/echo2")
        } else {
            t.preq("POST", "/discord/up/echo2")
        };
        let r = b.header("transfer-encoding", "chunked").body(body).unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("503 stall", &p, &b, 503, "unavailable", "body_read_timeout");
        drop(tx);
    }
}

#[cfg(feature = "stage1-probe")]
mod probe_path_tests {
    use super::*;

    async fn probe_p(t: &Pt, path: &str) -> (http::response::Parts, Bytes) {
        let r = t
            .preq("POST", path)
            .header("content-length", "2")
            .body(Body::from("{}"))
            .unwrap();
        t.send(r).await.unwrap()
    }

    #[tokio::test]
    async fn probe_works_under_the_path_form_and_410_body_carries_the_decision() {
        let t = Pt::new("probe-path").await;
        for (status, dec) in [
            (200, ""),
            (410, "expired"),
            (423, "denied"),
            (503, "unavailable"),
        ] {
            let (p, b) = probe_p(&t, &format!("/__ap_probe/{status}/1")).await;
            assert_eq!(p.status.as_u16(), status);
            assert_eq!(decision(&p), dec);
            if status != 200 {
                assert_refusal("probe", &p, &b, status, dec, "probe");
            }
        }
        let (p, b) = probe_p(&t, "/__ap_probe/200/7").await;
        assert_refusal("probe bad", &p, &b, 400, "denied", "probe_params");
        let r = Request::builder()
            .method("POST")
            .uri(format!("/ap/{}/__ap_probe/200/1", caller_key()))
            .header("host", AUTH)
            .header("content-length", "2")
            .body(Body::from("{}"))
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("probe unknown", &p, &b, 401, "rejected", "caller_rejected");
        let r = t
            .preq("POST", "/__ap_probe/200/1")
            .header("x-ap-caller-key", t.key.as_str())
            .header("content-length", "2")
            .body(Body::from("{}"))
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("probe both", &p, &b, 400, "denied", "caller_key_ambiguous");
        let text = t.audit_text();
        assert!(text.contains("\"event\":\"completed\""));
        assert!(!text.contains(&t.key) && !text.contains("/ap/"), "{text}");
        assert_eq!(t.hits(), 0);
    }
}

mod authorization_sha256_tests {
    use super::*;

    const AUTH_VALUE: &str = "Bearer example-placeholder-token-0001";
    const WRONG_AUTH: &str = "Bearer example-placeholder-token-WRONG";
    const BARE_TOKEN: &str = "example-placeholder-token-0001";

    async fn setup(tag: &str, with_caller_key: bool) -> (Pt, String) {
        let up = start_upstream().await;
        let s = Scratch::new(tag);
        let key = caller_key();
        let caller_line = if with_caller_key {
            format!("caller_key_sha256 = \"{}\"\n", sha256_hex(&key))
        } else {
            String::new()
        };
        let text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "auth-caller"
{caller_line}authorization_sha256 = "{auth_sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "auth-caller"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            auth_sha = sha256_hex(AUTH_VALUE),
            port = up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let cfg = ap_core::config::load(&text).expect("valid");
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));
        (
            Pt {
                app,
                key,
                audit,
                up,
                _s: s,
            },
            AUTH_VALUE.to_string(),
        )
    }

    #[tokio::test]
    async fn valid_authorization_without_caller_key_is_admitted_and_forwarded() {
        let (t, auth_val) = setup("auth-sha-ok", false).await;
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/echo2")
            .header("host", AUTH)
            .header("authorization", auth_val.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(t.hits(), 1);
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let auth = v["headers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|h| h[0] == "authorization")
            .expect("authorization header forwarded upstream");
        assert_eq!(auth[1], auth_val.as_str());
        let text = t.audit_text();
        assert!(text.contains("\"identity\":\"auth-caller\""), "{text}");
        assert!(text.contains("\"decision\":\"allow\""), "{text}");
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn wrong_authorization_or_missing_bearer_prefix_is_rejected() {
        let (t, _) = setup("auth-sha-bad", false).await;
        for bad in [WRONG_AUTH, BARE_TOKEN] {
            let r = Request::builder()
                .method("GET")
                .uri("/discord/api/v10/users/@me")
                .header("host", AUTH)
                .header("authorization", bad)
                .body(Body::empty())
                .unwrap();
            let (p, b) = t.send(r).await.unwrap();
            assert_refusal("bad auth", &p, &b, 401, "rejected", "caller_rejected");
            let body_text = std::str::from_utf8(&b).unwrap_or("");
            assert!(
                !body_text.contains(BARE_TOKEN),
                "token leaked in error body"
            );
        }
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn duplicate_authorization_headers_are_rejected() {
        let (t, auth_val) = setup("auth-sha-dup", false).await;
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/v10/users/@me")
            .header("host", AUTH)
            .header("authorization", auth_val.as_str())
            .header("authorization", auth_val.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("dup auth", &p, &b, 400, "denied", "authorization_duplicate");
        let body_text = std::str::from_utf8(&b).unwrap_or("");
        assert!(
            !body_text.contains(BARE_TOKEN),
            "token leaked in error body: {body_text}"
        );
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            text.contains("\"code\":\"authorization_duplicate\""),
            "expected authorization_duplicate in audit: {text}"
        );
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn duplicate_distinct_authorization_headers_are_rejected_without_echo() {
        let (t, auth_val) = setup("auth-sha-dup-distinct", false).await;
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/v10/users/@me")
            .header("host", AUTH)
            .header("authorization", WRONG_AUTH)
            .header("authorization", auth_val.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal(
            "dup distinct auth",
            &p,
            &b,
            400,
            "denied",
            "authorization_duplicate",
        );
        let body_text = std::str::from_utf8(&b).unwrap_or("");
        assert!(
            !body_text.contains(BARE_TOKEN) && !body_text.contains("WRONG"),
            "token leaked in error body: {body_text}"
        );
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            text.contains("\"code\":\"authorization_duplicate\""),
            "expected authorization_duplicate in audit: {text}"
        );
        assert!(
            !text.contains(BARE_TOKEN) && !text.contains("WRONG"),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn invalid_caller_key_does_not_fall_back_to_valid_authorization() {
        let (t, auth_val) = setup("auth-sha-nofallback", true).await;
        let bad_key = caller_key();
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/v10/users/@me")
            .header("host", AUTH)
            .header("x-ap-caller-key", bad_key.as_str())
            .header("authorization", auth_val.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("no fallback", &p, &b, 401, "rejected", "caller_rejected");
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn valid_non_ascii_utf8_authorization_is_admitted_and_forwarded() {
        let auth_val = "Bearer caf\u{00e9}-placeholder-token-0001";
        let up = start_upstream().await;
        let s = Scratch::new("auth-sha-utf8");
        let text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "auth-utf8"
authorization_sha256 = "{auth_sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "auth-utf8"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            auth_sha = sha256_hex(auth_val),
            port = up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let cfg = ap_core::config::load(&text).expect("valid");
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));
        let t = Pt {
            app,
            key: caller_key(),
            audit,
            up,
            _s: s,
        };
        let hv = http::HeaderValue::from_bytes(auth_val.as_bytes()).expect("raw utf8 header bytes");
        assert!(
            hv.to_str().is_err(),
            "precondition: HeaderValue::to_str rejects non-ASCII"
        );
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/echo2")
            .header("host", AUTH)
            .header("authorization", hv)
            .body(Body::empty())
            .unwrap();
        let (p, _b) = t.send(r).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(t.hits(), 1);
        let audit_text = t.audit_text();
        assert!(
            audit_text.contains("\"identity\":\"auth-utf8\""),
            "{audit_text}"
        );
        assert!(
            !audit_text.contains("placeholder-token-0001"),
            "token leaked into audit: {audit_text}"
        );
    }

    #[tokio::test]
    async fn echoed_full_authorization_in_path_or_query_is_refused() {
        let (t, auth_val) = setup("auth-sha-echo-full", false).await;
        let encoded_full = format!("Bearer%20{BARE_TOKEN}");
        for uri in [
            format!("/discord/api/{encoded_full}"),
            format!("/discord/api/echo2?x={encoded_full}"),
        ] {
            let r = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", AUTH)
                .header("authorization", auth_val.as_str())
                .body(Body::empty())
                .unwrap();
            let (p, b) = t.send(r).await.unwrap();
            assert_refusal(
                "echo full auth",
                &p,
                &b,
                400,
                "denied",
                "caller_key_ambiguous",
            );
        }
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn echoed_bearer_token_in_path_or_query_is_refused() {
        let (t, auth_val) = setup("auth-sha-echo-tok", false).await;
        for uri in [
            format!("/discord/api/{BARE_TOKEN}"),
            format!("/discord/api/echo2?token={BARE_TOKEN}"),
        ] {
            let r = Request::builder()
                .method("GET")
                .uri(&uri)
                .header("host", AUTH)
                .header("authorization", auth_val.as_str())
                .body(Body::empty())
                .unwrap();
            let (p, b) = t.send(r).await.unwrap();
            assert_refusal(
                "echo bare token",
                &p,
                &b,
                400,
                "denied",
                "caller_key_ambiguous",
            );
        }
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn invalid_utf8_authorization_is_rejected() {
        let (t, _) = setup("auth-sha-invalid-utf8", false).await;
        let hv = http::HeaderValue::from_bytes(b"Bearer \xff\xfe").expect("raw bytes header");
        assert!(std::str::from_utf8(hv.as_bytes()).is_err());
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/echo2")
            .header("host", AUTH)
            .header("authorization", hv)
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal("invalid utf8", &p, &b, 401, "rejected", "caller_rejected");
        assert_eq!(t.hits(), 0);
    }

    #[tokio::test]
    async fn lowercase_bearer_scheme_is_case_sensitive() {
        let lower_auth = format!("bearer {BARE_TOKEN}");

        // Policy hashed over "Bearer <token>" rejects "bearer <token>".
        let (t_upper, _) = setup("auth-sha-case-upper", false).await;
        let r = Request::builder()
            .method("GET")
            .uri("/discord/api/v10/users/@me")
            .header("host", AUTH)
            .header("authorization", lower_auth.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t_upper.send(r).await.unwrap();
        assert_refusal(
            "lowercase vs Bearer",
            &p,
            &b,
            401,
            "rejected",
            "caller_rejected",
        );
        assert_eq!(t_upper.hits(), 0);
        let text = t_upper.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );

        // Policy hashed over "bearer <token>" admits "bearer <token>" and rejects "Bearer <token>".
        let up = start_upstream().await;
        let s = Scratch::new("auth-sha-case-lower");
        let policy_text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "auth-lower"
authorization_sha256 = "{auth_sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "auth-lower"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            auth_sha = sha256_hex(&lower_auth),
            port = up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &policy_text).unwrap();
        let cfg = ap_core::config::load(&policy_text).expect("valid");
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &policy_text, sink, client_for(&up));
        let t_lower = Pt {
            app,
            key: caller_key(),
            audit,
            up,
            _s: s,
        };

        let r_ok = Request::builder()
            .method("GET")
            .uri("/discord/api/echo2")
            .header("host", AUTH)
            .header("authorization", lower_auth.as_str())
            .body(Body::empty())
            .unwrap();
        let (p_ok, _) = t_lower.send(r_ok).await.unwrap();
        assert_eq!(p_ok.status.as_u16(), 200);
        assert_eq!(t_lower.hits(), 1);

        let r_bad = Request::builder()
            .method("GET")
            .uri("/discord/api/v10/users/@me")
            .header("host", AUTH)
            .header("authorization", AUTH_VALUE)
            .body(Body::empty())
            .unwrap();
        let (p_bad, b_bad) = t_lower.send(r_bad).await.unwrap();
        assert_refusal(
            "Bearer vs lowercase",
            &p_bad,
            &b_bad,
            401,
            "rejected",
            "caller_rejected",
        );
        assert_eq!(t_lower.hits(), 1);
        let text = t_lower.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn invalid_path_form_caller_key_does_not_fall_back_to_valid_authorization() {
        let (t, auth_val) = setup("auth-sha-path-nofallback", true).await;
        let bad_key = caller_key();
        let r = Request::builder()
            .method("GET")
            .uri(format!("/ap/{bad_key}/discord/api/v10/users/@me"))
            .header("host", AUTH)
            .header("authorization", auth_val.as_str())
            .body(Body::empty())
            .unwrap();
        let (p, b) = t.send(r).await.unwrap();
        assert_refusal(
            "path-form no fallback",
            &p,
            &b,
            401,
            "rejected",
            "caller_rejected",
        );
        assert_eq!(t.hits(), 0);
        let text = t.audit_text();
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }

    #[tokio::test]
    async fn held_request_admitted_via_authorization_sha256_has_token_admitted_false() {
        let up = start_upstream().await;
        let s = Scratch::new("auth-sha-hold");
        let policy_text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1
hold_secs = 5
held_body_max_bytes = 1024

[[identity]]
name = "auth-caller"
authorization_sha256 = "{auth_sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "auth-caller"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/hold/*"]
"#,
            auth_sha = sha256_hex(AUTH_VALUE),
            port = up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &policy_text).unwrap();
        let cfg = ap_core::config::load(&policy_text).expect("valid");
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &policy_text, sink, client_for(&up));
        let t = Pt {
            app,
            key: caller_key(),
            audit,
            up,
            _s: s,
        };

        let app_clone = Arc::clone(&t.app);
        let req_task = tokio::spawn(async move {
            let r = Request::builder()
                .method("POST")
                .uri("/discord/hold/item")
                .header("host", AUTH)
                .header("authorization", AUTH_VALUE)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .unwrap();
            let resp = handle(app_clone, r).await.expect("response");
            let (parts, body) = resp.into_parts();
            let bytes = body.collect().await.expect("body").to_bytes();
            (parts, bytes)
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while t.app.hold.pending_len() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for held entry; audit={}",
                t.audit_text()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let mut seen_token_admitted = None;
        t.app.hold.drop_unless(|_, req| {
            seen_token_admitted = Some(req.token_admitted);
            true
        });
        assert_eq!(
            seen_token_admitted,
            Some(false),
            "authorization_sha256-admitted hold must set token_admitted = false"
        );

        let views = t.app.hold.list();
        assert_eq!(views.len(), 1);
        let hold_id = views[0].id.clone();
        let res = t.app.hold.approve(&hold_id, "approver").await;
        assert!(
            matches!(res, crate::hold::ApproveResult::Success),
            "expected Success, got {res:?}"
        );

        let (p, _) = req_task.await.expect("join req task");
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(t.hits(), 1);

        let text = t.audit_text();
        assert!(text.contains("\"identity\":\"auth-caller\""), "{text}");
        let transitions: Vec<String> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .filter_map(|v| v["transition"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            transitions,
            vec!["held", "approved", "forward_started", "completed"],
            "{text}"
        );
        assert!(
            !text.contains(BARE_TOKEN),
            "token leaked into audit: {text}"
        );
    }
}

mod direct_bind_policy_source_tests {
    use super::*;

    fn build_direct_bind_app(
        tag: &str,
        require_users: &str,
        require_tags: &str,
        bound_tag_nodes: Vec<ap_core::config::TagNodeBinding>,
    ) -> (Arc<PtApp>, Scratch) {
        let s = Scratch::new(tag);
        let key = caller_key();
        let text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[direct_bind]
enabled = true
mode = "direct_only"
listen = "100.64.0.10:8444"
cert_dir = "{cert_dir}"
whois_mode = "enforce"
require_users = {require_users}
require_tags = {require_tags}

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            cert_dir = s.path().display(),
            sha = sha256_hex(&key),
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let mut cfg = ap_core::config::load(&text).unwrap();
        cfg.direct_bind
            .as_mut()
            .unwrap()
            .require_tag_nodes
            .extend(bound_tag_nodes);
        let (sink, _audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, reqwest::Client::new());
        (app, s)
    }

    #[test]
    fn direct_bind_policy_source_filters_bound_tags_and_keeps_disjoint_tags() {
        let (app, _s) = build_direct_bind_app(
            "db-policy-filter-overlap",
            "[]",
            r#"["tag:example-bot", "tag:allowed-other"]"#,
            vec![ap_core::config::TagNodeBinding {
                tag: " TAG:Example-Bot ".to_string(),
                node_id: "nExampleNode123".to_string(),
                ip: None,
            }],
        );
        let policy = app.direct_bind_policy_source()().expect("disjoint tag remains");
        assert_eq!(
            policy.require_tags,
            vec!["tag:allowed-other".to_string()],
            "overlapping bound tag must be stripped while disjoint tag remains allowed"
        );
    }

    #[test]
    fn direct_bind_policy_source_returns_none_when_all_tags_are_bound() {
        let (app, _s) = build_direct_bind_app(
            "db-policy-filter-all-bound",
            "[]",
            r#"["tag:example-bot"]"#,
            vec![ap_core::config::TagNodeBinding {
                tag: "TAG:Example-Bot".to_string(),
                node_id: "nExampleNode123".to_string(),
                ip: None,
            }],
        );
        assert!(
            app.direct_bind_policy_source()().is_none(),
            "must fail closed (return None) when all require_tags are bound and require_users is empty"
        );
    }

    #[test]
    fn direct_bind_policy_source_keeps_all_tags_when_tag_nodes_disjoint() {
        let (app, _s) = build_direct_bind_app(
            "db-policy-filter-disjoint",
            "[]",
            r#"["tag:allowed-a", "tag:allowed-b"]"#,
            vec![ap_core::config::TagNodeBinding {
                tag: "tag:other-bound".to_string(),
                node_id: "nExampleNode456".to_string(),
                ip: None,
            }],
        );
        let policy = app.direct_bind_policy_source()().expect("policy must remain active");
        assert_eq!(
            policy.require_tags,
            vec!["tag:allowed-a".to_string(), "tag:allowed-b".to_string()]
        );
    }

    #[test]
    fn direct_bind_policy_result_source_distinguishes_unavailable_reasons() {
        use crate::apns_wiring::PolicyUnavailableReason;

        let (app_all_bound, _s1) = build_direct_bind_app(
            "db-policy-reason-all-bound",
            "[]",
            r#"["tag:secret-bound"]"#,
            vec![ap_core::config::TagNodeBinding {
                tag: "tag:secret-bound".to_string(),
                node_id: "nExampleNode123".to_string(),
                ip: None,
            }],
        );
        assert_eq!(
            app_all_bound.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::AllTagsFilteredByBindings
        );

        // Precedence: when `raw_policy.has_invalid_binding()` is true (blank `require_users`
        // bypassing config validation) and all `require_tags` are bound, report `AllowlistEmpty`
        // (not `AllTagsFilteredByBindings`).
        let s_inv = Scratch::new("db-policy-reason-invalid-precedence");
        let inv_text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[direct_bind]
enabled = true
mode = "direct_only"
listen = "100.64.0.10:8444"
cert_dir = "{cert_dir}"
whois_mode = "enforce"
require_users = []
require_tags = ["tag:secret-bound"]

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            cert_dir = s_inv.path().display(),
            sha = sha256_hex(&caller_key()),
        );
        let inv_path = s_inv.path().join("policy.toml");
        std::fs::write(&inv_path, &inv_text).unwrap();
        let mut inv_cfg = ap_core::config::load(&inv_text).unwrap();
        let inv_db = inv_cfg.direct_bind.as_mut().unwrap();
        inv_db.require_users.push("   ".to_string());
        inv_db
            .require_tag_nodes
            .push(ap_core::config::TagNodeBinding {
                tag: "tag:secret-bound".to_string(),
                node_id: "nExampleNode123".to_string(),
                ip: None,
            });
        let (inv_sink, _inv_audit) = buffer_sink();
        let app_invalid_and_bound = PtApp::new(
            inv_path,
            inv_cfg,
            &inv_text,
            inv_sink,
            reqwest::Client::new(),
        );
        assert_eq!(
            app_invalid_and_bound.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::AllowlistEmpty
        );

        let (app_empty, _s2) = build_direct_bind_app("db-policy-reason-empty", "[]", "[]", vec![]);
        assert_eq!(
            app_empty.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::AllowlistEmpty
        );

        let (app_disabled, _s3) = build_direct_bind_app(
            "db-policy-reason-disabled",
            r#"["alice@example.ts.net"]"#,
            "[]",
            vec![],
        );
        let disabled_path = _s3.path().join("policy.toml");
        let disabled_text = std::fs::read_to_string(&disabled_path)
            .unwrap()
            .replace("enabled = true", "enabled = false");
        std::fs::write(&disabled_path, disabled_text).unwrap();
        assert_eq!(
            app_disabled.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::DirectBindDisabled
        );

        // Missing `[direct_bind]` section -> DirectBindMissing.
        let (app_missing, _s4) = build_direct_bind_app(
            "db-policy-reason-missing",
            r#"["alice@example.ts.net"]"#,
            "[]",
            vec![],
        );
        let missing_path = _s4.path().join("policy.toml");
        let missing_text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "discord"
host = "{HOST}"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
            sha = sha256_hex(&caller_key()),
        );
        std::fs::write(&missing_path, missing_text).unwrap();
        assert_eq!(
            app_missing.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::DirectBindMissing
        );

        // Unreadable / invalid policy.toml -> PolicyLoadFailed.
        std::fs::write(&missing_path, "not valid toml [[[").unwrap();
        assert_eq!(
            app_missing.direct_bind_policy_result_source()().unwrap_err(),
            PolicyUnavailableReason::PolicyLoadFailed
        );
    }
}

#[tokio::test]
async fn ghes_alias_rewrites_when_github_route_present() {
    let up = start_upstream().await;
    let s = Scratch::new("ghes_alias");
    let key = caller_key();
    let text = format!(
        r#"
version = 1

[listen]
proxy = "127.0.0.1:8443"

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["GET"]
paths = ["/repos/"]

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
paths = ["/graphql"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#,
        sha = sha256_hex(&key),
        port = up.addr.port(),
    );
    let path = s.path().join("policy.toml");
    std::fs::write(&path, &text).unwrap();
    let cfg = ap_core::config::load(&text).expect("valid");
    let (sink, audit) = buffer_sink();
    let app = PtApp::new(path, cfg, &text, sink, client_for(&up));

    let send = |method: &str, uri: &str, body: Body| {
        let app = Arc::clone(&app);
        let key = key.clone();
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", AUTH)
            .header("x-ap-caller-key", key)
            .body(body)
            .unwrap();
        async move {
            let resp = handle(app, req).await.unwrap();
            let (p, b) = resp.into_parts();
            let bytes = http_body_util::BodyExt::collect(b)
                .await
                .unwrap()
                .to_bytes();
            (p, bytes)
        }
    };

    // 1. /api/v3/repos/... rewrites to /github/repos/... preserving query string
    let (p, b) = send(
        "GET",
        "/api/v3/repos/org/repo/issues/echo2?state=open",
        Body::empty(),
    )
    .await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&b));
    let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(
        v["path"].as_str(),
        Some("/repos/org/repo/issues/echo2?state=open"),
        "{v}"
    );

    // 2. Canonical REST path & POST /api/graphql rewrite to /github/graphql
    let (p, b) = send("GET", "/api/v3/repos/org/repo/issues", Body::empty()).await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&b));
    let (p, b) = send("POST", "/api/graphql", Body::empty()).await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&b));

    // 3. Exact existing /github/... route stays unchanged
    let (p, b) = send("GET", "/github/repos/org/repo/issues", Body::empty()).await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&b));

    // Non-github /discord/... still resolves to route "discord" (not rewritten)
    let (p, b) = send("GET", "/discord/api/echo", Body::empty()).await;
    assert_ne!(code(&b), "route_unknown", "status={}", p.status);
    assert_ne!(code(&b), "no_grant", "status={}", p.status);

    let hits_after_ok = up.hits.load(std::sync::atomic::Ordering::SeqCst);
    assert!(hits_after_ok >= 1);

    // 4. Non-POST /api/graphql and unrelated /api/v4/... fail closed with route_unknown
    for (method, uri) in [
        ("GET", "/api/graphql"),
        ("GET", "/api/v4/projects"),
        ("GET", "/api/v3foo/bar"),
    ] {
        let (p, b) = send(method, uri, Body::empty()).await;
        assert_refusal(uri, &p, &b, 423, "denied", "route_unknown");
    }

    // 5. Ambiguous paths fail closed with path_ambiguous
    for uri in [
        "//api/v3/repos/org/repo/issues",
        "/api/v3//repos/org/repo/issues",
        "/api/v3/repos/../admin",
        "/api/v3/repos/org%2frepo",
    ] {
        let (p, b) = send("GET", uri, Body::empty()).await;
        assert_refusal(uri, &p, &b, 400, "denied", "path_ambiguous");
    }

    // No extra upstream connections for any rejected request
    assert_eq!(
        up.hits.load(std::sync::atomic::Ordering::SeqCst),
        hits_after_ok
    );

    // Audit log sees canonical route and route-relative paths
    let text = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
    assert!(
        text.contains("\"route\":\"github\"")
            && text.contains("\"path\":\"/repos/org/repo/issues\""),
        "audit missing canonical REST path: {text}"
    );
    assert!(
        text.contains("\"path\":\"/graphql\""),
        "audit missing canonical GraphQL path: {text}"
    );
}

#[tokio::test]
async fn ghes_alias_skipped_when_explicit_api_route_exists() {
    let up = start_upstream().await;
    let s = Scratch::new("ghes_explicit_api");
    let key = caller_key();
    let text = format!(
        r#"
version = 1

[listen]
proxy = "127.0.0.1:8443"

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[route]]
name = "api"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[route]]
name = "github"
host = "github.example.test"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "api"
methods = ["GET"]
paths = ["/v3/"]

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["GET"]
paths = ["/repos/"]
"#,
        sha = sha256_hex(&key),
        port = up.addr.port(),
    );
    let path = s.path().join("policy.toml");
    std::fs::write(&path, &text).unwrap();
    let cfg = ap_core::config::load(&text).expect("valid");
    let (sink, audit) = buffer_sink();
    let app = PtApp::new(path, cfg, &text, sink, client_for(&up));

    let req = Request::builder()
        .method("GET")
        .uri("/api/v3/repos/org/repo/issues/echo2?state=open")
        .header("host", AUTH)
        .header("x-ap-caller-key", &key)
        .body(Body::empty())
        .unwrap();
    let resp = handle(app, req).await.unwrap();
    let (p, b) = resp.into_parts();
    let bytes = b.collect().await.unwrap().to_bytes();
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&bytes));
    let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        v["path"].as_str(),
        Some("/v3/repos/org/repo/issues/echo2?state=open"),
        "expected byte-unchanged path forwarded to explicit api route: {v}"
    );
    let audit_text = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
    assert!(
        audit_text.contains("\"route\":\"api\"")
            && audit_text.contains("\"path\":\"/v3/repos/org/repo/issues/echo2\""),
        "audit must record explicit api route and path: {audit_text}"
    );
    assert!(
        !audit_text.contains("\"route\":\"github\""),
        "must not rewrite to github when explicit api route exists: {audit_text}"
    );
}

#[tokio::test]
async fn ghes_alias_token_pilot_evaluates_canonical_github_route() {
    struct FixedClock(u64);
    impl ap_broker::clock::Clock for FixedClock {
        fn now(&self) -> u64 {
            self.0
        }
    }

    const PILOT_NAME: &str = "pilot-gh";
    const PILOT_AUTH: &str = "Bot pilot-gh-example-token-0001";
    const PILOT_NOW: u64 = 1_797_724_800; // 2026-12-20T00:00:00Z

    let up = start_upstream().await;
    let s = Scratch::new("ghes_token_pilot");
    let text = format!(
        r#"
version = 1

[listen]
proxy = "127.0.0.1:8443"

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1
hold_secs = 5

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"

[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[token_identity]]
name = "{PILOT_NAME}"
route = "github"
token_sha256 = "{sha}"
expires = "2026-12-20"

[[grant]]
identity = "{PILOT_NAME}"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
"#,
        sha = sha256_hex(PILOT_AUTH),
        port = up.addr.port(),
    );
    let path = s.path().join("policy.toml");
    std::fs::write(&path, &text).unwrap();
    let cfg = ap_core::config::load(&text).expect("valid");
    let (sink, audit) = buffer_sink();
    let mut app = PtApp::new(path, cfg, &text, sink, client_for(&up));
    PtApp::set_clock(&mut app, Arc::new(FixedClock(PILOT_NOW)));

    let send_keyless = |uri: &str| {
        let app = Arc::clone(&app);
        let payload = r#"{"title":"hello"}"#;
        let req = Request::builder()
            .method("POST")
            .uri(uri)
            .header("host", AUTH)
            .header("authorization", PILOT_AUTH)
            .header("content-type", "application/json")
            .header("content-length", payload.len())
            .body(Body::from(payload))
            .unwrap();
        async move {
            let resp = handle(app, req).await.unwrap();
            let (p, b) = resp.into_parts();
            let bytes = b.collect().await.unwrap().to_bytes();
            (p, bytes)
        }
    };

    // Unmatched path on /api/v3/... stays caller_rejected (401).
    let (p, b) = send_keyless("/api/v3/repos/org/repo/other").await;
    assert_eq!(p.status, 401, "{}", String::from_utf8_lossy(&b));
    assert_eq!(code(&b), "caller_rejected");

    // Matched path on /api/v3/... evaluates canonical /github/repos/org/repo/issues hold grant.
    let (p, b) = send_keyless("/api/v3/repos/org/repo/issues").await;
    assert_ne!(p.status, 401, "{}", String::from_utf8_lossy(&b));
    assert_ne!(code(&b), "caller_rejected");
    assert_ne!(code(&b), "route_unknown");
    assert_ne!(code(&b), "no_grant");

    let audit_text = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
    assert!(
        audit_text.contains("\"identity\":\"pilot-gh\"")
            && audit_text.contains("\"route\":\"github\"")
            && audit_text.contains("\"path\":\"/repos/org/repo/issues\""),
        "audit must record pilot identity, canonical github route, and canonical path: {audit_text}"
    );
    assert!(
        !audit_text.contains("/api/v3/"),
        "audit must not contain raw /api/v3/ alias path: {audit_text}"
    );
}

#[tokio::test]
async fn ghes_alias_fails_closed_without_github_route() {
    let t = Pt::new("ghes_no_gh").await;
    for (method, path) in [
        ("GET", "/api/v3/repos/org/repo/issues"),
        ("POST", "/api/graphql"),
    ] {
        let (p, b) = t
            .send(t.req(method, path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_refusal(path, &p, &b, 423, "denied", "route_unknown");
    }
    assert_eq!(t.hits(), 0);
}
