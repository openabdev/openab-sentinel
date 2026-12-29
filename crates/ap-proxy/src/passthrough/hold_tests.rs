//! The hold path end to end (design stage 2 acceptance 1 to 6, 8, 13 to 18, 20, 23 to 25 and 29),
//! against a mock TLS upstream that records what it receives.

use std::convert::Infallible;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt;
use http::Request;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use super::pause::Gate;
use super::*;
use crate::approval::PolicySource;
use crate::hold::{ApproveResult, DenyResult, Limits, State};
use crate::notify::{MockNotifier, TEXT};
use crate::test_support::{
    buffer_sink, caller_key, client_for, tls_server_config, Scratch, Upstream, HOST,
};
use ap_broker::clock::ManualClock;
use ap_broker::registry::sha256_hex;

const NOTIFY_BASE: &str = "https://approve.example.test/";
const VIEW_BASE: &str = "https://view.example.test";
const AUTH: &str = "gate.example.test";
const SENTINEL: &str = "SENTINEL-DISCORD-TOKEN-0001";
const PATH_TOKEN: &str = "SENTINEL-PATH-TOKEN-0002";

// The cross-cutting leak suite and refusal table reuse this module's fixture.
#[path = "../leak_tests.rs"]
mod leak_tests;

// The Muse async poll mode.
#[path = "async_tests.rs"]
mod async_tests;

// `best_effort` audit bytes of whole flows, pinned against golden files.
#[path = "golden_flow_tests.rs"]
mod golden_flow_tests;

// `fail_closed`: the durable hold path on both admission paths.
#[path = "durable_tests.rs"]
mod durable_tests;

// ---------------------------------------------------------------- mock upstreams

#[derive(Clone, Debug)]
struct Recorded {
    method: String,
    uri: String,
    headers: Vec<(String, Vec<u8>)>,
    body: Bytes,
}

type MockBody = UnsyncBoxBody<Bytes, io::Error>;

fn full(b: &'static str) -> MockBody {
    Full::new(Bytes::from_static(b.as_bytes()))
        .map_err(|never: Infallible| match never {})
        .boxed_unsync()
}

/// A TLS upstream that records every request it fully receives. The last path segment picks the
/// behaviour: `teapot` answers 418 with `X-AP-*` headers, `reset-after-read` and
/// `reset-before-read` drop the connection, `stall` never answers, `stall-body` sends a head and
/// one chunk and then goes quiet, `trickle` sends a chunk every 300 ms forever.
struct Mock {
    up: Upstream,
    reqs: Arc<Mutex<Vec<Recorded>>>,
}

impl Mock {
    async fn start() -> Mock {
        let (server, ca_der) = tls_server_config(b"http/1.1");
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock");
        let addr = listener.local_addr().expect("mock addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let reqs: Arc<Mutex<Vec<Recorded>>> = Arc::default();
        let (h, r) = (Arc::clone(&hits), Arc::clone(&reqs));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let reqs = Arc::clone(&r);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let svc = service_fn(move |req| serve(req, Arc::clone(&reqs)));
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        });
        Mock {
            up: Upstream::from_parts(addr, hits, ca_der),
            reqs,
        }
    }

    fn recorded(&self) -> Vec<Recorded> {
        self.reqs.lock().unwrap().clone()
    }

    fn hits(&self) -> usize {
        self.up.hits.load(Ordering::SeqCst)
    }
}

async fn serve(
    req: hyper::Request<Incoming>,
    reqs: Arc<Mutex<Vec<Recorded>>>,
) -> Result<hyper::Response<MockBody>, io::Error> {
    let (parts, body) = req.into_parts();
    let tail = parts
        .uri
        .path()
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    if tail == "reset-before-read" {
        return Err(io::Error::other("reset"));
    }
    let body = body
        .collect()
        .await
        .map(|b| b.to_bytes())
        .unwrap_or_default();
    reqs.lock().unwrap().push(Recorded {
        method: parts.method.to_string(),
        uri: parts.uri.to_string(),
        headers: parts
            .headers
            .iter()
            .map(|(n, v)| (n.as_str().to_string(), v.as_bytes().to_vec()))
            .collect(),
        body: body.clone(),
    });
    if parts.method == hyper::Method::POST
        && parts.uri.path() == "/graphql"
        && body.windows(13).any(|w| w == b"PR_enrich_123")
        && body.windows(4).any(|w| w == b"node")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"data":{"node":{"number":42,"title":"GraphQL Merge PR","body":"Merge via GraphQL","headRefOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","additions":12,"deletions":4,"changedFiles":2,"author":{"login":"pahud"},"repository":{"nameWithOwner":"enrich-org/enrich-repo"},"commits":{"nodes":[{"commit":{"oid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","statusCheckRollup":{"state":"SUCCESS"}}}]}}}}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::POST
        && parts.uri.path() == "/graphql"
        && body.windows(13).any(|w| w == b"PR_gql_bind_1")
        && body.windows(4).any(|w| w == b"node")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"data":{"node":{"number":43,"title":"GraphQL Bind PR","body":"Bind headRefOid","headRefOid":"1111111111111111111111111111111111111111","additions":1,"deletions":0,"changedFiles":1,"author":{"login":"pahud"},"repository":{"nameWithOwner":"enrich-org/enrich-repo"},"commits":{"nodes":[{"commit":{"oid":"1111111111111111111111111111111111111111","statusCheckRollup":{"state":"SUCCESS"}}}]}}}}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::POST
        && parts.uri.path() == "/graphql"
        && body.windows(15).any(|w| w == b"PR_gql_toctou_1")
        && body.windows(4).any(|w| w == b"node")
    {
        static GQL_TOCTOU_HITS: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let hit = GQL_TOCTOU_HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let oid = if hit == 0 {
            "1111111111111111111111111111111111111111"
        } else {
            "2222222222222222222222222222222222222222"
        };
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(
                Full::new(Bytes::from(format!(
                    r#"{{"data":{{"node":{{"number":44,"title":"GraphQL TOCTOU PR","body":"Head moves","headRefOid":"{oid}","additions":1,"deletions":0,"changedFiles":1,"author":{{"login":"pahud"}},"repository":{{"nameWithOwner":"enrich-org/enrich-repo"}},"commits":{{"nodes":[{{"commit":{{"oid":"{oid}","statusCheckRollup":{{"state":"SUCCESS"}}}}}}]}}}}}}}}"#
                )))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
            )
            .unwrap());
    }
    if parts.method == hyper::Method::GET && parts.uri.path().starts_with("/repos/title481/") {
        let p = parts.uri.path();
        if p == "/repos/title481/demo/pulls/475" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Ship card title enrichment #481","user":{"login":"pahud"},"head":{"sha":"deadbeef01234567"},"base":{"repo":{"private":true}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/475" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Issue 475: title enrichment","user":{"login":"pahud"},"repository":{"private":true}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/476" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Untrusted\n\u202Etitle\twith\u0007ctrl 🚀","user":{"login":"pahud"}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/pulls/404" || p == "/repos/title481/demo/issues/404" {
            return Ok(hyper::Response::builder()
                .status(404)
                .header("content-type", "application/json")
                .body(full(r#"{"message":"Not Found"}"#))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/500" {
            return Ok(hyper::Response::builder()
                .status(500)
                .body(full("internal error"))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/502" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full("<<<not valid json>>>"))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/504" {
            tokio::time::sleep(Duration::from_millis(2200)).await;
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(r#"{"title":"Too slow"}"#))
                .unwrap());
        }
        if p == "/repos/title481/demo/actions/runs/51001" {
            let auth = parts
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok());
            return match auth {
                Some("Bearer ghp_510_tok_a") => Ok(hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(full(
                        r#"{"name":"private-release-ci","repository":{"private":true}}"#,
                    ))
                    .unwrap()),
                Some("Bearer ghp_510_tok_b") => Ok(hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(full(
                        r#"{"name":"rotated-token-ci","repository":{"private":true}}"#,
                    ))
                    .unwrap()),
                _ => Ok(hyper::Response::builder()
                    .status(404)
                    .header("content-type", "application/json")
                    .body(full(r#"{"message":"Not Found"}"#))
                    .unwrap()),
            };
        }
        if p == "/repos/title481/demo/pulls/496" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Public API fallback PR #496","user":{"login":"pahud"},"head":{"sha":"cafebabe01234567"},"base":{"repo":{"private":false}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/496" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Public API fallback Issue #496","user":{"login":"pahud"},"repository":{"private":false}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/403" || p == "/repos/title481/demo/pulls/403" {
            return Ok(hyper::Response::builder()
                .status(403)
                .header("content-type", "application/json")
                .header("x-ratelimit-remaining", "0")
                .body(full(r#"{"message":"API rate limit exceeded"}"#))
                .unwrap());
        }
        if p == "/repos/title481/demo/pulls/479" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"fix(tests): align push_e2e audit parser with #465 logs and fail closed (F1-F3)","user":{"login":"pahud"},"head":{"sha":"deadbeef01234567"},"base":{"repo":{"private":true}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/pulls/478" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"fix(tests): align push_e2e audit parser with #465 logs and fail closed (F1-F3)","user":{"login":"pahud"},"base":{"repo":{"private":true}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/pulls/480" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"user":{"login":"alice"},"base":{"repo":{"private":false}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/pulls/481" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"\u200B\u202E\n\t","user":{"login":"alice"},"base":{"repo":{"private":false}}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/480" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"user":{"login":"alice"},"repository":{"private":false}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/481" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"\u200B\u202E\n\t","user":{"login":"alice"},"repository":{"private":false}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/482" {
            tokio::time::sleep(Duration::from_millis(120)).await;
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Coalesced issue #482","user":{"login":"alice"},"repository":{"private":false}}"#,
                ))
                .unwrap());
        }
        if p == "/repos/title481/demo/issues/483" || p == "/repos/title481/demo/pulls/483" {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Stale upstream title #483","user":{"login":"alice"},"repository":{"private":false},"base":{"repo":{"private":false}}}"#,
                ))
                .unwrap());
        }
        if let Some(num_str) = p.strip_prefix("/repos/title481/demo/issues/") {
            if let Ok(n) = num_str.parse::<u64>() {
                if (600..620).contains(&n) {
                    tokio::time::sleep(Duration::from_millis(350)).await;
                    return Ok(hyper::Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .body(full(
                            r#"{"title":"Slow distinct","user":{"login":"alice"},"repository":{"private":false}}"#,
                        ))
                        .unwrap());
                }
            }
        }
        if p.contains("/commits/") {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"state":"success","total_count":1,"check_runs":[]}"#,
                ))
                .unwrap());
        }
    }
    if parts.method == hyper::Method::GET
        && (parts.uri.path().starts_with("/repos/pag-fail/")
            || parts.uri.path().starts_with("/repos/pag-pend/")
            || parts.uri.path().starts_with("/repos/pag-trunc/"))
    {
        let p = parts.uri.path();
        let q = parts.uri.query().unwrap_or("");
        if p.ends_with("/pulls/7") {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Paginated PR","user":{"login":"pahud"},"head":{"sha":"sha1"}}"#,
                ))
                .unwrap());
        }
        if p.ends_with("/commits/sha1/status") {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(r#"{"state":"success","total_count":1}"#))
                .unwrap());
        }
        if p.ends_with("/commits/sha1/check-runs") {
            if q.contains("page=2") {
                if p.starts_with("/repos/pag-trunc/") {
                    return Ok(hyper::Response::builder()
                        .status(500)
                        .body(full("upstream error"))
                        .unwrap());
                }
                let run = if p.starts_with("/repos/pag-fail/") {
                    r#"{"check_runs":[{"status":"completed","conclusion":"failure"}],"total_count":31}"#
                } else {
                    r#"{"check_runs":[{"status":"in_progress","conclusion":null}],"total_count":31}"#
                };
                return Ok(hyper::Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(full(run))
                    .unwrap());
            }
            let green_runs: Vec<&str> =
                vec![r#"{"status":"completed","conclusion":"success"}"#; 30];
            let body_json = format!(
                r#"{{"total_count":31,"check_runs":[{}]}}"#,
                green_runs.join(",")
            );
            let next_link = format!("<{p}?per_page=30&page=2>; rel=\"next\"");
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .header("link", next_link)
                .body(
                    Full::new(Bytes::from(body_json))
                        .map_err(|never: Infallible| match never {})
                        .boxed_unsync(),
                )
                .unwrap());
        }
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-fail/enrich-repo/pulls/7"
    {
        return Ok(hyper::Response::builder()
            .status(403)
            .header("content-type", "application/json")
            .body(full(
                r#"{"message":"Resource not accessible by personal access token"}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts
            .uri
            .path()
            .starts_with("/repos/enrich-slow/enrich-repo/pulls/")
    {
        tokio::time::sleep(Duration::from_millis(150)).await;
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"title":"Slow PR","user":{"login":"pahud"}}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-oversize/enrich-repo/pulls/99"
    {
        let pad = "x".repeat(super::MAX_ENRICHMENT_BODY_BYTES + 2048);
        let body = format!(r#"{{"title":"{pad}","user":{{"login":"pahud"}}}}"#);
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(
                Full::new(Bytes::from(body))
                    .map_err(|never: Infallible| match never {})
                    .boxed_unsync(),
            )
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-partial/enrich-repo/pulls/7"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"title":"Partial PR","user":{"login":"pahud"},"head":{"sha":"partialsha"}}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-partial/enrich-repo/commits/partialsha/status"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"state":"pending","total_count":0}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-partial/enrich-repo/commits/partialsha/check-runs"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"check_runs":[],"total_count":0}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-toctou/enrich-repo/pulls/7"
    {
        static TOCTOU_HITS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let hit = TOCTOU_HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let sha = if hit == 0 {
            "1111111111111111111111111111111111111111"
        } else {
            "2222222222222222222222222222222222222222"
        };
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(
                Full::new(Bytes::from(format!(
                    r#"{{"title":"TOCTOU PR","user":{{"login":"pahud"}},"head":{{"sha":"{sha}"}},"changed_files":1,"additions":2,"deletions":0,"body":"Test"}}"#
                )))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
            )
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts
            .uri
            .path()
            .starts_with("/repos/enrich-toctou/enrich-repo/commits/")
        && parts.uri.path().ends_with("/status")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"state":"success","total_count":1}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts
            .uri
            .path()
            .starts_with("/repos/enrich-toctou/enrich-repo/commits/")
        && parts.uri.path().ends_with("/check-runs")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"total_count":1,"check_runs":[{"status":"completed","conclusion":"success"}]}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-unverified/enrich-repo/pulls/7"
    {
        static UNVERIFIED_HITS: std::sync::atomic::AtomicUsize =
            std::sync::atomic::AtomicUsize::new(0);
        let hit = UNVERIFIED_HITS.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        if hit == 0 {
            return Ok(hyper::Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(full(
                    r#"{"title":"Pinned Unverified PR","user":{"login":"pahud"},"head":{"sha":"3333333333333333333333333333333333333333"},"changed_files":1,"additions":2,"deletions":0,"body":"Test"}"#,
                ))
                .unwrap());
        }
        return Ok(hyper::Response::builder()
            .status(503)
            .header("content-type", "application/json")
            .body(full(r#"{"message":"upstream unavailable"}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts
            .uri
            .path()
            .starts_with("/repos/enrich-unverified/enrich-repo/commits/")
        && parts.uri.path().ends_with("/status")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"state":"success","total_count":1}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts
            .uri
            .path()
            .starts_with("/repos/enrich-unverified/enrich-repo/commits/")
        && parts.uri.path().ends_with("/check-runs")
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"total_count":1,"check_runs":[{"status":"completed","conclusion":"success"}]}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET && parts.uri.path() == "/user" {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"login":"demo-actor-login"}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET && parts.uri.path() == "/repos/s4-org/s4-private/pulls/42"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"title":"S4 Private PR","user":{"login":"pr-author-not-actor"},"head":{"sha":"s4sha"},"base":{"repo":{"private":true}},"additions":1,"deletions":0,"changed_files":1}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-org/enrich-repo/pulls/7"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"title":"Ship Phase 2","user":{"login":"pahud"},"head":{"sha":"abc123"},"additions":42,"deletions":10,"changed_files":3,"body":"Implement informed approval cards for held GitHub actions."}"#,
            ))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-org/enrich-repo/commits/abc123/status"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(r#"{"state":"success","total_count":1}"#))
            .unwrap());
    }
    if parts.method == hyper::Method::GET
        && parts.uri.path() == "/repos/enrich-org/enrich-repo/commits/abc123/check-runs"
    {
        return Ok(hyper::Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .body(full(
                r#"{"check_runs":[{"status":"completed","conclusion":"success"}]}"#,
            ))
            .unwrap());
    }
    match tail.as_str() {
        "teapot" => Ok(hyper::Response::builder()
            .status(418)
            .header("x-ap-decision", "denied")
            .header("x-ap-other", "kept")
            .header("x-plain", "yes")
            .body(full("short and stout"))
            .expect("teapot")),
        "reset-after-read" => Err(io::Error::other("reset")),
        "big" => Ok(hyper::Response::new(
            Full::new(Bytes::from(vec![b'x'; 70_000]))
                .map_err(|never: Infallible| match never {})
                .boxed_unsync(),
        )),
        "stall" => std::future::pending().await,
        "stall-body" => {
            let s = futures_util::stream::once(async {
                Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"a")))
            })
            .chain(futures_util::stream::pending());
            Ok(hyper::Response::new(StreamBody::new(s).boxed_unsync()))
        }
        "trickle" => {
            let s = futures_util::stream::unfold((), |()| async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                Some((
                    Ok::<_, io::Error>(Frame::data(Bytes::from_static(b"t"))),
                    (),
                ))
            });
            Ok(hyper::Response::new(StreamBody::new(s).boxed_unsync()))
        }
        _ => Ok(hyper::Response::new(full("ok"))),
    }
}

/// A TLS upstream that completes handshakes and counts the request bytes it receives, answering
/// nothing.
struct Raw {
    up: Upstream,
    accepted: Arc<AtomicUsize>,
    bytes: Arc<AtomicUsize>,
    /// Stamps of the order test (`fail_closed`): the first accepted handshake and the first
    /// request byte, taken from the shared counter. 0 until it happens.
    accept_stamp: Arc<AtomicU64>,
    byte_stamp: Arc<AtomicU64>,
}

impl Raw {
    async fn start() -> Raw {
        Self::start_stamped(None).await
    }

    /// Like `start`, and stamp the first accept and the first request byte from `clock`.
    async fn start_stamped(clock: Option<Arc<AtomicU64>>) -> Raw {
        let (server, ca_der) = tls_server_config(b"http/1.1");
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind raw");
        let addr = listener.local_addr().expect("raw addr");
        let accepted = Arc::new(AtomicUsize::new(0));
        let bytes = Arc::new(AtomicUsize::new(0));
        let accept_stamp = Arc::new(AtomicU64::new(0));
        let byte_stamp = Arc::new(AtomicU64::new(0));
        let (a, b) = (Arc::clone(&accepted), Arc::clone(&bytes));
        let (sa, sb, clk) = (Arc::clone(&accept_stamp), Arc::clone(&byte_stamp), clock);
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                // The stamp is taken at the TCP accept, before the TLS handshake.
                if let Some(c) = &clk {
                    let _ = sa.compare_exchange(
                        0,
                        c.fetch_add(1, Ordering::SeqCst) + 1,
                        Ordering::SeqCst,
                        Ordering::SeqCst,
                    );
                }
                let (acceptor, a, b) = (acceptor.clone(), Arc::clone(&a), Arc::clone(&b));
                let (sb, clk) = (Arc::clone(&sb), clk.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    a.fetch_add(1, Ordering::SeqCst);
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        if let Some(c) = &clk {
                            let _ = sb.compare_exchange(
                                0,
                                c.fetch_add(1, Ordering::SeqCst) + 1,
                                Ordering::SeqCst,
                                Ordering::SeqCst,
                            );
                        }
                        b.fetch_add(n, Ordering::SeqCst);
                    }
                });
            }
        });
        Raw {
            up: Upstream::from_parts(addr, Arc::new(AtomicUsize::new(0)), ca_der),
            accepted,
            bytes,
            accept_stamp,
            byte_stamp,
        }
    }
}

// ---------------------------------------------------------------- audit sink that can fail

#[derive(Clone, Default)]
struct Switch {
    buf: Arc<Mutex<Vec<u8>>>,
    fail_all: Arc<AtomicBool>,
    fail_on: Arc<Mutex<Option<String>>>,
}

impl Write for Switch {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.fail_all.load(Ordering::SeqCst) {
            return Err(io::Error::other("sink down"));
        }
        if let Some(pat) = self.fail_on.lock().unwrap().as_deref() {
            if String::from_utf8_lossy(data).contains(pat) {
                return Err(io::Error::other("sink rejects this line"));
            }
        }
        self.buf.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

// ---------------------------------------------------------------- fixture

struct Opts {
    limits: Limits,
    /// Extra keys inside `[passthrough]`.
    extra: String,
    /// Extra keys inside the `discord` `[[route]]`.
    route_extra: String,
    held_body_max: u64,
    /// Text appended after the grants.
    tail: String,
    port: Option<u16>,
    sink: Option<Switch>,
    notifier: Option<Arc<MockNotifier>>,
    /// Telegram buttons mode: the view link and the buttons.
    buttons: bool,
    /// The durable sink of `audit.mode = "fail_closed"`.
    durable: Option<Arc<crate::durable::DurableSink>>,
}

impl Default for Opts {
    fn default() -> Opts {
        Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 8,
                max_per_identity: 4,
                cooldown: Duration::ZERO,
            },
            extra: String::new(),
            route_extra: String::new(),
            held_body_max: 2048,
            tail: String::new(),
            port: None,
            sink: None,
            notifier: None,
            buttons: false,
            durable: None,
        }
    }
}

struct Ht {
    app: Arc<PtApp>,
    key: String,
    other_key: String,
    audit: Arc<Mutex<Vec<u8>>>,
    policy: std::path::PathBuf,
    _s: Scratch,
}

impl Ht {
    async fn new(tag: &str, up: &Upstream) -> Ht {
        Self::with(tag, up, Opts::default()).await
    }

    async fn with(tag: &str, up: &Upstream, o: Opts) -> Ht {
        let s = Scratch::new(tag);
        let key = caller_key();
        let other_key = caller_key();
        let port = o.port.unwrap_or(up.addr.port());
        let text = format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:8443"

[limits]
max_body_bytes = 1024

[passthrough]
public_authority = "{AUTH}"
body_read_secs = 1
held_body_max_bytes = {max}
{extra}

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{sha}"

[[identity]]
name = "muse-other"
caller_key_sha256 = "{sha2}"

[[route]]
name = "discord"
host = "{HOST}"
port = {port}
mode = "passthrough"
{route_extra}

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/", "/me"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST", "PUT"]
decision = "hold"
path_patterns = ["/hold/*", "/hold/*/messages", "/webhooks/*/*"]

[[grant]]
identity = "muse-other"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/hold/*"]
{tail}
"#,
            max = o.held_body_max,
            extra = o.extra,
            route_extra = o.route_extra,
            tail = o.tail,
            sha = sha256_hex(&key),
            sha2 = sha256_hex(&other_key),
        );
        let policy = s.path().join("policy.toml");
        std::fs::write(&policy, &text).unwrap();
        let cfg = ap_core::config::load(&text).expect("valid policy");
        let enrichment_tokens =
            super::load_enrichment_tokens(&cfg.routes).expect("valid enrichment tokens");
        let (sink, audit) = match o.sink {
            Some(sw) => (AuditSink::new(Box::new(sw.clone())), sw.buf),
            None => buffer_sink(),
        };
        let client = client_for(up);
        let mut app = PtApp::build(
            policy.clone(),
            cfg,
            &text,
            sink,
            client.clone(),
            client,
            o.limits,
        );
        if !enrichment_tokens.is_empty() {
            PtApp::set_enrichment_tokens(&mut app, enrichment_tokens);
        }
        if let Some(d) = o.durable {
            PtApp::set_durable(&mut app, d);
        }
        if let Some(n) = &o.notifier {
            let view = o.buttons.then_some(VIEW_BASE);
            PtApp::set_notifier(&mut app, n.clone(), NOTIFY_BASE, view);
        }
        Ht {
            app,
            key,
            other_key,
            audit,
            policy,
            _s: s,
        }
    }

    fn builder(&self, key: &str, method: &str, path: &str) -> http::request::Builder {
        Request::builder()
            .method(method)
            .uri(path)
            .header("host", AUTH)
            .header("x-ap-caller-key", key)
            .header("authorization", format!("Bot {SENTINEL}"))
    }

    fn post(&self, path: &str, body: &str) -> Request<Body> {
        self.builder(&self.key, "POST", path)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn post_other(&self, path: &str, body: &str) -> Request<Body> {
        self.builder(&self.other_key, "POST", path)
            .header("content-type", "application/json")
            .header("content-length", body.len())
            .body(Body::from(body.to_string()))
            .unwrap()
    }

    fn spawn(
        &self,
        req: Request<Body>,
    ) -> tokio::task::JoinHandle<Result<(http::response::Parts, Bytes), ()>> {
        let app = Arc::clone(&self.app);
        tokio::spawn(async move { collect(handle(app, req).await).await })
    }

    async fn send(&self, req: Request<Body>) -> Result<(http::response::Parts, Bytes), ()> {
        collect(handle(Arc::clone(&self.app), req).await).await
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.audit.lock().unwrap()).into_owned()
    }

    fn lines(&self) -> Vec<serde_json::Value> {
        self.text()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    fn transitions(&self) -> Vec<String> {
        self.lines()
            .iter()
            .filter_map(|v| v["transition"].as_str().map(str::to_string))
            .collect()
    }

    fn count(&self, transition: &str) -> usize {
        self.transitions()
            .iter()
            .filter(|t| *t == transition)
            .count()
    }

    fn held_ids(&self) -> Vec<String> {
        self.lines()
            .iter()
            .filter(|v| v["transition"] == "held")
            .filter_map(|v| v["request_id"].as_str().map(str::to_string))
            .collect()
    }

    /// The id of the `n`th (1-based) `held` record, once it exists.
    async fn held(&self, n: usize) -> String {
        for _ in 0..250 {
            let ids = self.held_ids();
            if ids.len() >= n {
                return ids[n - 1].clone();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("hold {n} never appeared: {}", self.text());
    }

    /// Hold `req`, approve it, and return what the caller saw.
    async fn approved(&self, req: Request<Body>) -> (http::response::Parts, Bytes) {
        let n = self.held_ids().len() + 1;
        let h = self.spawn(req);
        let id = self.held(n).await;
        assert_eq!(
            self.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );
        h.await.unwrap().unwrap()
    }

    async fn serve(&self) -> SocketAddr {
        let l = crate::listener::bind_loopback("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(crate::listener::public::serve_public(
            l,
            Arc::clone(&self.app),
            crate::listener::public::PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(5),
            },
        ));
        addr
    }

    fn assert_clean(&self) {
        let t = self.text();
        for s in [
            SENTINEL,
            PATH_TOKEN,
            self.key.as_str(),
            self.other_key.as_str(),
        ] {
            assert!(!t.contains(s), "{s} leaked into the audit stream: {t}");
        }
    }
}

async fn collect(
    r: Result<Response<Body>, ConnAbort>,
) -> Result<(http::response::Parts, Bytes), ()> {
    match r {
        Ok(resp) => {
            let (p, b) = resp.into_parts();
            let bytes = b.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
            Ok((p, bytes))
        }
        Err(_) => Err(()),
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

async fn until(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..250 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("timed out waiting for {what}");
}

fn header_values<'a>(r: &'a Recorded, name: &str) -> Vec<&'a [u8]> {
    r.headers
        .iter()
        .filter(|(n, _)| n == name)
        .map(|(_, v)| v.as_slice())
        .collect()
}

// ---------------------------------------------------------------- spike: disconnect and milestone

#[tokio::test]
async fn hyper_drops_the_handler_future_when_the_peer_closes() {
    let mock = Mock::start().await;
    let t = Ht::new("spike-drop", &mock.up).await;
    let addr = t.serve().await;
    let mut c = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "POST /discord/hold/ok HTTP/1.1\r\nHost: {AUTH}\r\nx-ap-caller-key: {}\r\nauthorization: Bot {SENTINEL}\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}",
        t.key
    );
    c.write_all(req.as_bytes()).await.unwrap();
    let id = t.held(1).await;
    assert_eq!(t.app.hold.state(&id), Some(State::Pending));
    drop(c);
    until("the entry to be abandoned", || {
        t.app.hold.state(&id) == Some(State::Abandoned)
    })
    .await;
    assert_eq!(t.app.hold.pending_len(), 0);
    assert_eq!(t.app.hold.approve(&id, "alice").await, ApproveResult::Gone);
    assert_eq!(t.count("abandoned"), 1);
    assert_eq!(t.count("abandoned_after_approve"), 0);
    assert_eq!(mock.hits(), 0);
    t.assert_clean();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_request_byte_leaves_before_forward_started_and_approve_waits_for_the_first_chunk() {
    let raw = Raw::start().await;
    let t = Ht::new("milestones", &raw.up).await;
    let gate = Gate::new();
    t.app.pause.set_between_milestones(Arc::clone(&gate));
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    let table = Arc::clone(&t.app.hold);
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    tokio::time::timeout(Duration::from_secs(5), gate.arrived())
        .await
        .expect("handler reached the gap between the milestones");
    tokio::time::sleep(Duration::from_millis(300)).await;
    // Connected, and forward_started is on the record, but not one request byte has arrived.
    assert_eq!(raw.accepted.load(Ordering::SeqCst), 1);
    assert_eq!(raw.bytes.load(Ordering::SeqCst), 0, "a byte left early");
    assert_eq!(t.count("forward_started"), 1);
    assert!(
        !approve.is_finished(),
        "approve returned before the first byte"
    );
    gate.release();
    let result = tokio::time::timeout(Duration::from_secs(5), approve)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result, ApproveResult::Success);
    until("request bytes", || raw.bytes.load(Ordering::SeqCst) > 0).await;
    h.abort();
}

// ---------------------------------------------------------------- 1, 2, 3, 13

#[tokio::test]
async fn nothing_goes_upstream_before_approval_and_exactly_one_request_after() {
    let mock = Mock::start().await;
    let t = Ht::new("before-after", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"content":"hi"}"#));
    let id = t.held(1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(mock.hits(), 0);
    assert!(mock.recorded().is_empty());
    assert_eq!(t.app.hold.state(&id), Some(State::Pending));
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(&b[..], b"ok");
    assert_eq!(mock.recorded().len(), 1);
    assert_eq!(
        t.transitions(),
        ["held", "approved", "forward_started", "completed"]
    );
    t.assert_clean();
}

#[tokio::test]
async fn approved_request_arrives_unchanged_and_the_response_is_verbatim() {
    let mock = Mock::start().await;
    let t = Ht::new("verbatim", &mock.up).await;
    let body = r#"{"content":"hello \u00e9","n":[1,2,3]}"#;
    let req = t
        .builder(&t.key, "POST", "/discord/hold/teapot?a=1&b=%2Fz")
        .header("content-type", "application/json; charset=utf-8")
        .header("accept", "application/json")
        .header("content-length", body.len())
        .header("x-dup", "one")
        .header("x-dup", "two")
        .header("x-keep", "kept")
        .header("expect", "100-continue")
        .header("forwarded", "for=1")
        .header("x-forwarded-for", "1.2.3.4")
        .header("via", "1.1 front")
        .header("cf-ray", "abc")
        .header("tailscale-user-login", "someone")
        .header("cookie", "a=b")
        .header("proxy-authorization", "Basic x")
        .header("x-api-key", "k")
        .header("connection", "x-secret-hop")
        .header("x-secret-hop", "1")
        .body(Body::from(body))
        .unwrap();
    let (p, b) = t.approved(req).await;
    // The upstream response, status, headers and body, including X-AP-* names.
    assert_eq!(p.status, 418);
    assert_eq!(p.headers.get("x-ap-decision").unwrap(), "denied");
    assert_eq!(p.headers.get("x-ap-other").unwrap(), "kept");
    assert_eq!(p.headers.get("x-plain").unwrap(), "yes");
    assert_eq!(&b[..], b"short and stout");
    // The request: one, with the same method, target, body and headers except the stripped ones.
    let recs = mock.recorded();
    assert_eq!(recs.len(), 1);
    let r = &recs[0];
    assert_eq!(r.method, "POST");
    assert!(
        r.uri.ends_with("/hold/teapot?a=1&b=%2Fz"),
        "target changed: {}",
        r.uri
    );
    assert_eq!(&r.body[..], body.as_bytes());
    assert_eq!(
        header_values(r, "authorization"),
        [format!("Bot {SENTINEL}").as_bytes()]
    );
    assert_eq!(header_values(r, "x-dup"), [&b"one"[..], &b"two"[..]]);
    assert_eq!(header_values(r, "x-keep"), [&b"kept"[..]]);
    assert_eq!(
        header_values(r, "content-type"),
        [&b"application/json; charset=utf-8"[..]]
    );
    assert_eq!(
        header_values(r, "content-length"),
        [body.len().to_string().as_bytes()]
    );
    for gone in [
        "x-ap-caller-key",
        "expect",
        "forwarded",
        "x-forwarded-for",
        "via",
        "cf-ray",
        "tailscale-user-login",
        "cookie",
        "proxy-authorization",
        "x-api-key",
        "x-secret-hop",
    ] {
        assert!(header_values(r, gone).is_empty(), "{gone} reached upstream");
    }
    t.assert_clean();
}

#[tokio::test]
async fn caller_key_is_stripped_in_both_forms() {
    let mock = Mock::start().await;
    let t = Ht::new("keystrip", &mock.up).await;
    let by_header = t.post("/discord/hold/a", r#"{"k":"header"}"#);
    let (p, _) = t.approved(by_header).await;
    assert_eq!(p.status, 200);
    let by_path = Request::builder()
        .method("POST")
        .uri(format!("/ap/{}/discord/hold/b", t.key))
        .header("host", AUTH)
        .header("authorization", format!("Bot {SENTINEL}"))
        .header("content-type", "application/json")
        .header("content-length", "2")
        .body(Body::from("{}"))
        .unwrap();
    let (p, _) = t.approved(by_path).await;
    assert_eq!(p.status, 200);
    let recs = mock.recorded();
    assert_eq!(recs.len(), 2);
    for r in &recs {
        assert!(header_values(r, "x-ap-caller-key").is_empty());
        assert!(
            !r.uri.contains("/ap/") && !r.uri.contains(&t.key),
            "{}",
            r.uri
        );
        for (_, v) in &r.headers {
            assert!(!String::from_utf8_lossy(v).contains(&t.key));
        }
    }
    assert!(recs[1].uri.ends_with("/hold/b"));
    t.assert_clean();
}

#[tokio::test]
async fn an_empty_body_is_still_forwarded_and_confirmed() {
    let mock = Mock::start().await;
    let t = Ht::new("empty", &mock.up).await;
    let (p, _) = t.approved(t.post("/discord/hold/ok", "")).await;
    assert_eq!(p.status, 200);
    let recs = mock.recorded();
    assert_eq!(recs.len(), 1);
    assert!(recs[0].body.is_empty());
    // Chunked, because hyper never polls the body of a zero-length request, which would skip
    // milestone 1.
    assert_eq!(
        header_values(&recs[0], "transfer-encoding"),
        [&b"chunked"[..]]
    );
    assert!(header_values(&recs[0], "content-length").is_empty());
    assert_eq!(
        t.transitions(),
        ["held", "approved", "forward_started", "completed"]
    );
}

// ---------------------------------------------------------------- 4, 5, 23

#[tokio::test]
async fn deny_sends_nothing_and_a_cooldown_follows() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.cooldown = Duration::from_secs(30);
    let t = Ht::with("deny", &mock.up, o).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    assert_eq!(t.app.hold.deny(&id, "alice"), DenyResult::Denied);
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 423);
    assert_eq!(decision(&p), "denied");
    assert_eq!(code(&b), "human_denied");
    assert_eq!(mock.hits(), 0);
    assert_eq!(t.transitions(), ["held", "denied"]);
    let denied = t
        .lines()
        .into_iter()
        .find(|v| v["transition"] == "denied")
        .unwrap();
    assert_eq!(denied["approver"], "alice");
    // The slot is free, and the identity is in cooldown.
    assert_eq!(t.app.hold.pending_len(), 0);
    let (p, b) = t.send(t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "cooldown".into())
    );
    // Approving the denied entry changes nothing.
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::AlreadyDecided
    );
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn a_zero_cooldown_lets_the_next_request_be_held_at_once() {
    let mock = Mock::start().await;
    let t = Ht::new("nocool", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    t.app.hold.deny(&id, "alice");
    h.await.unwrap().unwrap();
    let h2 = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id2 = t.held(2).await;
    assert_eq!(t.app.hold.state(&id2), Some(State::Pending));
    t.app.hold.deny(&id2, "alice");
    h2.await.unwrap().unwrap();
}

#[tokio::test]
async fn expiry_answers_410_without_retry_after_and_sends_nothing() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.hold = Duration::from_millis(400);
    o.limits.cooldown = Duration::from_secs(30);
    let t = Ht::with("expire", &mock.up, o).await;
    let start = Instant::now();
    let (p, b) = t.send(t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert!(start.elapsed() >= Duration::from_millis(350));
    assert_eq!(p.status, 410);
    assert_eq!(decision(&p), "expired");
    assert_eq!(code(&b), "expired");
    assert!(p.headers.get("retry-after").is_none());
    assert_eq!(mock.hits(), 0);
    assert_eq!(t.transitions(), ["held", "expired"]);
    let id = t.held(1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Expired
    );
    // An expiry does NOT start cooldown: the next request is held and expires normally (410), not 503 cooldown.
    let (p, b) = t.send(t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert_eq!((p.status.as_u16(), code(&b)), (410, "expired".into()));
}

// ---------------------------------------------------------------- 6, 14, 20

#[tokio::test]
async fn caps_and_unavailable_rows_send_nothing() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.max_per_identity = 1;
    o.limits.max_total = 2;
    let t = Ht::with("caps", &mock.up, o).await;
    let a1 = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    // A second distinct request from the same identity: per-identity cap.
    let (p, b) = t
        .send(t.post("/discord/hold/ok", r#"{"n":2}"#))
        .await
        .unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "identity_cap".into())
    );
    // Another identity is accepted.
    let b1 = t.spawn(t.post_other("/discord/hold/ok", r#"{"n":3}"#));
    t.held(2).await;
    assert_eq!(t.app.hold.pending_len(), 2);
    // Policy file removed: 503 policy_unavailable.
    std::fs::remove_file(&t.policy).unwrap();
    let (p, b) = t
        .send(t.post("/discord/hold/ok", r#"{"n":4}"#))
        .await
        .unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "policy_unavailable".into())
    );
    // Shutdown answers every Pending entry 503 shutdown.
    assert_eq!(t.app.hold.drain_pending(), 2);
    for h in [a1, b1] {
        let (p, b) = h.await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_u16(), decision(&p), code(&b)),
            (503, "unavailable".into(), "shutdown".into())
        );
    }
    assert_eq!(mock.hits(), 0);
    t.assert_clean();
}

#[tokio::test]
async fn a_full_table_refuses_and_a_reload_drop_answers_503() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.max_total = 2;
    let t = Ht::with("full", &mock.up, o).await;
    let a = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let b = t.spawn(t.post("/discord/hold/ok", r#"{"n":2}"#));
    t.held(2).await;
    let (p, body) = t
        .send(t.post_other("/discord/hold/ok", r#"{"n":3}"#))
        .await
        .unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&body)),
        (503, "unavailable".into(), "table_full".into())
    );
    assert_eq!(t.app.hold.drop_all(), 2);
    for h in [a, b] {
        let (p, body) = h.await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_u16(), decision(&p), code(&body)),
            (503, "unavailable".into(), "dropped_on_reload".into())
        );
    }
    assert_eq!(t.count("dropped_on_reload"), 2);
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn the_reload_tick_drops_every_hold_when_the_policy_file_is_gone() {
    let mock = Mock::start().await;
    let t = Ht::new("tick", &mock.up).await;
    let a = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let b = t.spawn(t.post_other("/discord/hold/ok", r#"{"n":2}"#));
    t.held(2).await;
    // A valid policy that still lists both identities drops nothing.
    assert_eq!(t.app.reload_tick(), 0);
    assert_eq!(t.app.hold.pending_len(), 2);
    std::fs::remove_file(&t.policy).unwrap();
    assert_eq!(t.app.reload_tick(), 2);
    for h in [a, b] {
        let (p, body) = h.await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_u16(), decision(&p), code(&body)),
            (503, "unavailable".into(), "dropped_on_reload".into())
        );
    }
    assert_eq!(t.count("dropped_on_reload"), 2);
    assert_eq!(mock.hits(), 0);
}

// ---------------------------------------------------------------- reload re-evaluates holds

impl Ht {
    /// Rewrite the policy file with `f`, which must change it.
    fn rewrite(&self, f: impl FnOnce(String) -> String) {
        let old = std::fs::read_to_string(&self.policy).unwrap();
        let new = f(old.clone());
        assert_ne!(old, new, "the rewrite changed nothing");
        // The file stamp is the mtime and the length; keep two rewrites apart on coarse clocks.
        std::thread::sleep(Duration::from_millis(20));
        std::fs::write(&self.policy, new).unwrap();
    }

    /// Rewrite the policy file with `f`, which must keep its length, then put back the mtime it
    /// had. The file stamp (mtime and length) is then the same as before the rewrite.
    fn rewrite_same_stamp(&self, f: impl FnOnce(String) -> String) {
        let before = std::fs::metadata(&self.policy).unwrap();
        let mtime = before.modified().unwrap();
        let old = std::fs::read_to_string(&self.policy).unwrap();
        let new = f(old.clone());
        assert_ne!(old, new, "the rewrite changed nothing");
        assert_eq!(old.len(), new.len(), "the rewrite must keep the length");
        std::fs::write(&self.policy, new).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&self.policy)
            .unwrap()
            .set_times(std::fs::FileTimes::new().set_modified(mtime))
            .unwrap();
        let after = std::fs::metadata(&self.policy).unwrap();
        assert_eq!(
            (after.len(), after.modified().unwrap()),
            (before.len(), mtime),
            "the stamp must match the one before the rewrite"
        );
    }

    /// Approve the way the approval listener does: checked against the policy in force now.
    async fn approve_checked(&self, id: &str) -> ApproveResult {
        self.approve_with(id, self.app.policy_source()).await
    }

    /// Approve through the listener's own function, reading the policy from `source`.
    async fn approve_with(&self, id: &str, source: PolicySource) -> ApproveResult {
        crate::approval::approve_checked(&self.app.hold, &source, id, "alice").await
    }

    /// The policy source with `gate` placed before or after its read of the policy. The listener
    /// calls it inside the table's critical section, so the gate holds the table lock.
    fn gated_source(&self, gate: Arc<Gate>, after_read: bool) -> PolicySource {
        let inner = self.app.policy_source();
        Arc::new(move || {
            if !after_read {
                gate.pass_blocking();
            }
            let snap = inner();
            if after_read {
                gate.pass_blocking();
            }
            snap
        })
    }

    /// The mock upstream port the policy names for the route.
    fn port(&self) -> String {
        let text = std::fs::read_to_string(&self.policy).unwrap();
        let head = format!("host = \"{HOST}\"\nport = ");
        let at = text.find(&head).expect("route block") + head.len();
        text[at..].lines().next().unwrap().to_string()
    }

    /// A policy rewrite that names `host` and `port` for the route `discord` instead. The old
    /// port stays behind as a comment, so the file length always changes.
    fn retarget(&self, host: &str, port: &str) -> impl FnOnce(String) -> String {
        let (from_host, host, port) = (HOST.to_string(), host.to_string(), port.to_string());
        move |s: String| {
            let head = format!("host = \"{from_host}\"\nport = ");
            let at = s.find(&head).expect("route block") + head.len();
            let end = at + s[at..].find('\n').expect("port line");
            format!(
                "{}host = \"{host}\"\nport = {port}\n# was {}{}",
                &s[..at - head.len()],
                &s[at..end],
                &s[end..]
            )
        }
    }

    /// The caller of a dropped hold saw 503 `dropped_on_reload`, and nothing went upstream.
    async fn assert_dropped(
        &self,
        h: tokio::task::JoinHandle<Result<(http::response::Parts, Bytes), ()>>,
        mock: &Mock,
    ) {
        let (p, body) = h.await.unwrap().unwrap();
        assert_eq!(
            (p.status.as_u16(), decision(&p), code(&body)),
            (503, "unavailable".into(), "dropped_on_reload".into())
        );
        assert_eq!(self.app.hold.pending_len(), 0);
        assert_eq!(self.count("dropped_on_reload"), 1);
        assert_eq!(mock.hits(), 0);
    }
}

/// `text` with the pilot hold grant's `/hold/*` patterns renamed to `/deny/*`. The length is the
/// same, so the file stamp only changes if the store reads the mtime and length alone.
fn hold_to_deny(text: String) -> String {
    text.replacen(
        "path_patterns = [\"/hold/*\", \"/hold/*/messages\"",
        "path_patterns = [\"/deny/*\", \"/deny/*/messages\"",
        1,
    )
}

/// `text` without the grant block that starts with `head` (up to the next `[[grant]]` or the end).
fn without_grant(text: &str, head: &str) -> String {
    let start = text.find(head).expect("grant block");
    let end = text[start + 2..]
        .find("[[grant]]")
        .map_or(text.len(), |n| start + 2 + n);
    format!("{}{}", &text[..start], &text[end..])
}

/// A same-length policy swap that keeps the file's mtime is still a change: approval sees the
/// new policy, drops the hold and forwards nothing.
#[tokio::test]
async fn a_same_length_same_mtime_swap_that_removes_the_hold_grant_drops_it_at_approve() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-same-stamp", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    t.rewrite_same_stamp(hold_to_deny);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::PolicyChanged);
    t.assert_dropped(h, &mock).await;
    assert!(mock.recorded().is_empty(), "a request went upstream");
    assert_eq!(t.count("forward_started"), 0);
}

const PILOT_HOLD: &str =
    "[[grant]]\nidentity = \"muse-pilot\"\nroute = \"discord\"\nmethods = [\"POST\", \"PUT\"]";

#[tokio::test]
async fn removing_the_hold_grant_on_reload_drops_its_pending_hold() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-grant", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    assert_eq!(t.app.reload_tick(), 0);
    t.rewrite(|s| without_grant(&s, PILOT_HOLD));
    assert_eq!(t.app.reload_tick(), 1);
    t.assert_dropped(h, &mock).await;
    assert_eq!(t.app.hold.state(&id), Some(State::Dropped));
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Dropped
    );
}

#[tokio::test]
async fn removing_the_route_on_reload_drops_its_pending_hold() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-route", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    // A valid policy whose route has another name: the held route no longer exists.
    t.rewrite(|s| s.replace("\"discord\"", "\"discord9\""));
    assert_eq!(t.app.reload_tick(), 1);
    t.assert_dropped(h, &mock).await;
}

#[tokio::test]
async fn removing_the_identity_on_reload_drops_its_pending_hold() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-ident", &mock.up).await;
    let h = t.spawn(t.post_other("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    t.rewrite(|s| {
        let s = without_grant(&s, "[[grant]]\nidentity = \"muse-other\"");
        let a = s.find("[[identity]]\nname = \"muse-other\"").unwrap();
        let b = s.find("[[route]]").unwrap();
        format!("{}{}", &s[..a], &s[b..])
    });
    assert_eq!(t.app.reload_tick(), 1);
    t.assert_dropped(h, &mock).await;
}

#[tokio::test]
async fn narrowing_the_hold_pattern_on_reload_drops_the_hold_it_no_longer_covers() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-narrow", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    // `/hold/ok` matched `/hold/*`; the narrowed grant holds `/hold/*/messages` only, and no
    // allow grant covers `/hold/ok`, so it is denied now.
    t.rewrite(|s| s.replace("\"/hold/*\", \"/hold/*/messages\"", "\"/hold/*/messages\""));
    assert_eq!(t.app.reload_tick(), 1);
    t.assert_dropped(h, &mock).await;
}

#[tokio::test]
async fn a_method_removed_from_the_hold_grant_drops_the_hold() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-method", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    t.rewrite(|s| s.replace("methods = [\"POST\", \"PUT\"]", "methods = [\"PUT\"]"));
    assert_eq!(t.app.reload_tick(), 1);
    t.assert_dropped(h, &mock).await;
}

#[tokio::test]
async fn a_hold_that_the_new_policy_still_holds_survives_and_can_be_approved() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-keep", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    t.rewrite(|s| s.replace("\"/webhooks/*/*\"]", "\"/webhooks/*/*\", \"/extra/*\"]"));
    assert_eq!(t.app.reload_tick(), 0);
    assert_eq!(t.app.hold.pending_len(), 1);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::Success);
    let (p, _) = h.await.unwrap().unwrap();
    assert_eq!(p.status.as_u16(), 200);
    assert_eq!(mock.hits(), 1);
}

#[tokio::test]
async fn an_invalid_policy_replacing_the_file_fails_closed_for_holds_and_approvals() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-invalid", &mock.up).await;
    let a = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    t.rewrite(|_| "version = 1\nthis is = not a valid policy\n".into());
    // An approve that arrives before the tick is refused too: no valid policy, no approval.
    assert_eq!(t.approve_checked(&id).await, ApproveResult::PolicyChanged);
    t.assert_dropped(a, &mock).await;
    let b = t.spawn(t.post("/discord/hold/ok", r#"{"n":2}"#));
    let (p, _) = b.await.unwrap().unwrap();
    assert_eq!(p.status.as_u16(), 503);
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn an_approve_racing_a_reload_does_not_forward() {
    let mock = Mock::start().await;
    let t = Ht::new("rl-race", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    // The file changed, the reload tick has not run: the approve itself re-reads the policy.
    t.rewrite(|s| without_grant(&s, PILOT_HOLD));
    assert_eq!(t.app.hold.pending_len(), 1);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::PolicyChanged);
    t.assert_dropped(h, &mock).await;
    // A later tick has nothing left to drop and nothing is sent.
    assert_eq!(t.app.reload_tick(), 0);
    assert_eq!(mock.hits(), 0);
}

// ------------------------------------------- approve and reload interleavings (same family)

/// Where a reload lands relative to an approve.
#[derive(Clone, Copy, Debug)]
enum Point {
    /// Before the approve call starts.
    BeforeApprove,
    /// Inside the table's critical section, before the policy is read.
    InLockBeforeRead,
    /// Inside the table's critical section, after the policy was read and before the verdict.
    InLockAfterRead,
    /// After the approve took the entry out of the table, before the first upstream byte.
    ApprovedBeforeSend,
    /// Inside the start claim, before the `forward_started` write.
    InClaim,
}

const POINTS: [Point; 5] = [
    Point::BeforeApprove,
    Point::InLockBeforeRead,
    Point::InLockAfterRead,
    Point::ApprovedBeforeSend,
    Point::InClaim,
];

/// Run one approve with the policy change `change` injected at `point`, and a reload tick racing
/// it. Returns the fixture, the mock, the approve result, the caller's status and code, and the
/// number of holds the racing tick dropped.
async fn interleave(
    tag: &str,
    point: Point,
    change: impl FnOnce(&Ht),
) -> (Ht, Mock, ApproveResult, (u16, String), usize) {
    let mock = Mock::start().await;
    let t = Ht::new(tag, &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    let gate = Gate::new();
    let source = match point {
        Point::InLockBeforeRead => t.gated_source(Arc::clone(&gate), false),
        Point::InLockAfterRead => t.gated_source(Arc::clone(&gate), true),
        _ => t.app.policy_source(),
    };
    match point {
        Point::ApprovedBeforeSend => t.app.pause.set_after_approve(Arc::clone(&gate)),
        Point::InClaim => t.app.pause.set_in_claim(Arc::clone(&gate)),
        _ => {}
    }
    let mut change = Some(change);
    if matches!(point, Point::BeforeApprove) {
        (change.take().expect("once"))(&t);
    }
    let table = Arc::clone(&t.app.hold);
    let approve = tokio::spawn(async move {
        crate::approval::approve_checked(&table, &source, &id, "alice").await
    });
    let mut tick = 0;
    if !matches!(point, Point::BeforeApprove) {
        tokio::time::timeout(Duration::from_secs(5), gate.arrived())
            .await
            .expect("the handler reached the injection point");
        (change.take().expect("once"))(&t);
        // A reload tick racing the approve. Inside the table lock it cannot run at all.
        let app = Arc::clone(&t.app);
        let racing = tokio::task::spawn_blocking(move || app.reload_tick());
        // Blocking sleep: a worker may be parked inside a gate and own the timer driver.
        std::thread::sleep(Duration::from_millis(200));
        let inside_lock = matches!(
            point,
            Point::InLockBeforeRead | Point::InLockAfterRead | Point::InClaim
        );
        let ran_early = racing.is_finished();
        gate.release();
        // Asserted after the release, so a failure cannot leave a thread parked in the gate.
        assert!(
            !(inside_lock && ran_early),
            "{point:?}: a reload ran inside the approve's critical section"
        );
        tick = racing.await.unwrap();
    }
    let result = tokio::time::timeout(Duration::from_secs(10), approve)
        .await
        .expect("approve returned")
        .unwrap();
    let (p, body) = h.await.unwrap().unwrap();
    let body_code = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|v| v["code"].as_str().map(str::to_string))
        .unwrap_or_default();
    (t, mock, result, (p.status.as_u16(), body_code), tick)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_grant_never_forwards_whenever_the_reload_lands() {
    for point in POINTS {
        let tag = format!("il-revoke-{point:?}");
        let (t, mock, result, (status, body), tick) = interleave(&tag, point, |t| {
            t.rewrite(|s| without_grant(&s, PILOT_HOLD))
        })
        .await;
        assert_eq!(result, ApproveResult::PolicyChanged, "{point:?}");
        assert_eq!(
            (status, body.as_str()),
            (503, "dropped_on_reload"),
            "{point:?}"
        );
        assert!(
            mock.recorded().is_empty(),
            "{point:?}: a request went upstream"
        );
        assert_eq!(t.count("forward_started"), 0, "{point:?}");
        assert_eq!(t.count("dropped_on_reload"), 1, "{point:?}");
        assert_eq!(t.app.hold.pending_len(), 0, "{point:?}");
        // The tick has nothing left to drop in every case that raced it.
        assert_eq!(tick, 0, "{point:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_that_stays_held_is_approved_under_the_policy_current_at_send_time() {
    for point in POINTS {
        let tag = format!("il-keep-{point:?}");
        let (t, mock, result, (status, _), tick) = interleave(&tag, point, |t| {
            t.rewrite(|s| s.replace("\"/webhooks/*/*\"]", "\"/webhooks/*/*\", \"/extra/*\"]"));
        })
        .await;
        assert_eq!(result, ApproveResult::Success, "{point:?}");
        assert_eq!(status, 200, "{point:?}");
        assert_eq!(mock.recorded().len(), 1, "{point:?}");
        assert_eq!(t.count("forward_started"), 1, "{point:?}");
        assert_eq!(t.count("dropped_on_reload"), 0, "{point:?}");
        assert_eq!(tick, 0, "{point:?}");
    }
}

/// The reported schedule: the approve has read the policy, the grant is removed, and the approve
/// carries on with the snapshot it already holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_approve_that_read_the_policy_before_the_grant_was_removed_does_not_forward() {
    let (t, mock, result, (status, body), tick) =
        interleave("il-sol", Point::InLockAfterRead, |t| {
            t.rewrite(|s| without_grant(&s, PILOT_HOLD));
        })
        .await;
    assert_eq!(result, ApproveResult::PolicyChanged);
    assert_eq!((status, body.as_str()), (503, "dropped_on_reload"));
    assert!(mock.recorded().is_empty());
    assert_eq!(
        t.count("approved"),
        1,
        "the approve itself saw the old policy"
    );
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(tick, 0);
}

// ------------------------------------------------ the upstream authority of a held request

#[tokio::test]
async fn a_held_request_records_its_upstream_in_the_held_record_and_the_view() {
    let mock = Mock::start().await;
    let t = Ht::new("auth-record", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    let authority = format!("https://{HOST}:{}", mock.up.addr.port());
    let held: Vec<_> = t
        .lines()
        .into_iter()
        .filter(|v| v["transition"] == "held")
        .collect();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0]["upstream"], authority.as_str());
    assert_eq!(held[0]["policy_generation"], 1);
    let view = t.app.hold.view(&id).and_then(|v| v.content).unwrap();
    assert_eq!(view.upstream, authority);
    t.app.hold.drop_all();
    let _ = h.await;
}

/// Hold one request, apply `change`, and check what a reload tick and an approve do. `at_tick`
/// runs the tick first (the entry is dropped there); otherwise the approve meets the change.
async fn authority_case(tag: &str, at_tick: bool, change: impl FnOnce(&Ht)) {
    let mock = Mock::start().await;
    let t = Ht::new(tag, &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    assert_eq!(
        t.app.reload_tick(),
        0,
        "{tag}: unchanged policy keeps the hold"
    );
    change(&t);
    if at_tick {
        assert_eq!(t.app.reload_tick(), 1, "{tag}");
    } else {
        assert_eq!(
            t.approve_checked(&id).await,
            ApproveResult::PolicyChanged,
            "{tag}"
        );
    }
    t.assert_dropped(h, &mock).await;
}

#[tokio::test]
async fn a_route_host_change_drops_the_hold_at_reload_and_at_approve() {
    for at_tick in [true, false] {
        let tag = format!("auth-host-{at_tick}");
        authority_case(&tag, at_tick, |t| {
            let port = t.port();
            t.rewrite(t.retarget("other.example.test", &port));
        })
        .await;
    }
}

#[tokio::test]
async fn a_route_port_change_drops_the_hold_at_reload_and_at_approve() {
    for at_tick in [true, false] {
        let tag = format!("auth-port-{at_tick}");
        authority_case(&tag, at_tick, |t| t.rewrite(t.retarget(HOST, "9"))).await;
    }
}

#[tokio::test]
async fn a_route_rename_drops_the_hold_at_reload_and_at_approve() {
    for at_tick in [true, false] {
        let tag = format!("auth-rename-{at_tick}");
        authority_case(&tag, at_tick, |t| {
            t.rewrite(|s| s.replace("\"discord\"", "\"discord9\""));
        })
        .await;
    }
}

#[tokio::test]
async fn a_change_to_the_routes_kept_auth_headers_drops_the_hold() {
    for at_tick in [true, false] {
        let tag = format!("auth-keep-{at_tick}");
        authority_case(&tag, at_tick, |t| {
            t.rewrite(|s| {
                s.replace(
                    "mode = \"passthrough\"\n",
                    "mode = \"passthrough\"\nkeep_auth_headers = [\"x-api-key\"]\n",
                )
            });
        })
        .await;
    }
}

#[tokio::test]
async fn an_unchanged_authority_keeps_the_hold_and_it_goes_to_that_upstream() {
    let mock = Mock::start().await;
    let t = Ht::new("auth-same", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    // Everything else about the route and the grants changes; the authority does not.
    t.rewrite(|s| s.replace("\"/webhooks/*/*\"]", "\"/webhooks/*/*\", \"/extra/*\"]"));
    assert_eq!(t.app.reload_tick(), 0);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::Success);
    let (p, _) = h.await.unwrap().unwrap();
    assert_eq!(p.status.as_u16(), 200);
    assert_eq!(mock.hits(), 1);
}

#[tokio::test]
async fn a_policy_swap_that_changes_the_host_and_back_is_judged_when_it_is_seen() {
    // Seen while changed: dropped, and it stays dropped when the policy goes back.
    let mock = Mock::start().await;
    let t = Ht::new("auth-swap-seen", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    let port = t.port();
    t.rewrite(t.retarget("other.example.test", &port));
    assert_eq!(t.app.reload_tick(), 1);
    t.rewrite(|s| s.replace("other.example.test", HOST));
    assert_eq!(t.app.reload_tick(), 0);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::Dropped);
    t.assert_dropped(h, &mock).await;

    // Never seen while changed: the authority the owner reviewed is the one in force, so the
    // approve goes to it.
    let t = Ht::new("auth-swap-unseen", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    let id = t.held(1).await;
    let original = std::fs::read_to_string(&t.policy).unwrap();
    t.rewrite(t.retarget("other.example.test", &port));
    t.rewrite(|_| original);
    assert_eq!(t.approve_checked(&id).await, ApproveResult::Success);
    let (p, _) = h.await.unwrap().unwrap();
    assert_eq!(p.status.as_u16(), 200);
    assert_eq!(mock.hits(), 1);
}

#[tokio::test]
async fn an_identical_retry_supersedes_and_one_approval_makes_one_request() {
    let mock = Mock::start().await;
    let t = Ht::new("supersede", &mock.up).await;
    let first = t.spawn(t.post("/discord/hold/ok", r#"{"same":true}"#));
    let id1 = t.held(1).await;
    // Ten rapid identical retries leave one entry.
    let mut retries = Vec::new();
    for n in 2..=11 {
        retries.push(t.spawn(t.post("/discord/hold/ok", r#"{"same":true}"#)));
        t.held(n).await;
    }
    assert_eq!(t.app.hold.pending_len(), 1);
    let (p, b) = first.await.unwrap().unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "superseded".into())
    );
    let newest = t.held(11).await;
    assert!(matches!(
        t.app.hold.approve(&id1, "alice").await,
        ApproveResult::Superseded { newest: n } if n == newest
    ));
    // A changed Authorization is a different request with its own entry.
    let other = t.spawn(
        Request::builder()
            .method("POST")
            .uri("/discord/hold/ok")
            .header("host", AUTH)
            .header("x-ap-caller-key", t.key.as_str())
            .header("authorization", "Bot something-else")
            .header("content-type", "application/json")
            .header("content-length", 13)
            .body(Body::from(r#"{"same":true}"#))
            .unwrap(),
    );
    t.held(12).await;
    assert_eq!(t.app.hold.pending_len(), 2);
    assert_eq!(
        t.app.hold.approve(&newest, "alice").await,
        ApproveResult::Success
    );
    let last = retries.pop().unwrap();
    assert_eq!(last.await.unwrap().unwrap().0.status, 200);
    for r in retries {
        let (p, _) = r.await.unwrap().unwrap();
        assert_eq!(p.status, 503);
    }
    assert_eq!(mock.recorded().len(), 1);
    assert_eq!(t.count("superseded"), 10);
    t.app.hold.deny(&t.held(12).await, "alice");
    other.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_changed_ordinary_header_is_a_distinct_entry_with_its_own_notification() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        ..Opts::default()
    };
    let t = Ht::with("distinct-header", &mock.up, o).await;
    let mk = |note: &str| {
        t.builder(&t.key, "POST", "/discord/hold/ok")
            .header("content-type", "application/json")
            .header("content-length", 2)
            .header("x-note", note)
            .body(Body::from("{}"))
            .unwrap()
    };
    let a = t.spawn(mk("one"));
    let id_a = t.held(1).await;
    let b = t.spawn(mk("two"));
    let id_b = t.held(2).await;
    calls_reach(&n, 2).await;
    assert_ne!(id_a, id_b);
    assert_eq!(t.app.hold.pending_len(), 2, "no supersede");
    assert_eq!(t.count("superseded"), 0);
    // Independent decisions: deny one, approve the other.
    t.app.hold.deny(&id_a, "alice");
    let (pa, _) = a.await.unwrap().unwrap();
    assert_eq!(pa.status, 423);
    assert_eq!(t.app.hold.state(&id_b), Some(State::Pending));
    assert_eq!(
        t.app.hold.approve(&id_b, "alice").await,
        ApproveResult::Success
    );
    let (pb, _) = b.await.unwrap().unwrap();
    assert_eq!(pb.status, 200);
    assert_eq!(mock.recorded().len(), 1);
    assert_eq!(n.calls().len(), 2);
}

// ---------------------------------------------------------------- 8

#[tokio::test]
async fn disconnect_before_approve_frees_the_slot_and_approve_says_gone() {
    let mock = Mock::start().await;
    let t = Ht::new("gone", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    h.abort();
    until("abandoned", || {
        t.app.hold.state(&id) == Some(State::Abandoned)
    })
    .await;
    assert_eq!(t.app.hold.pending_len(), 0);
    assert_eq!(t.app.hold.approve(&id, "alice").await, ApproveResult::Gone);
    assert_eq!(t.count("abandoned"), 1);
    assert_eq!(t.count("abandoned_after_approve"), 0);
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn disconnect_after_approve_before_the_send_sends_nothing() {
    let mock = Mock::start().await;
    let t = Ht::new("abandoned-after", &mock.up).await;
    let gate = Gate::new();
    t.app.pause.set_after_approve(Arc::clone(&gate));
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    let table = Arc::clone(&t.app.hold);
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    gate.arrived().await;
    h.abort();
    assert_eq!(approve.await.unwrap(), ApproveResult::ApprovedButAbandoned);
    until("abandoned_after_approve", || {
        t.count("abandoned_after_approve") == 1
    })
    .await;
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(t.count("abandoned"), 0);
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn shutdown_between_approve_and_the_send_sends_nothing() {
    let mock = Mock::start().await;
    let t = Ht::new("shutdown-after-approve", &mock.up).await;
    let gate = Gate::new();
    t.app.pause.set_after_approve(Arc::clone(&gate));
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    let table = Arc::clone(&t.app.hold);
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    gate.arrived().await;
    // Approved, not yet past forward_started: the drain finds no Pending entry, and the start
    // claim then refuses.
    assert_eq!(t.app.hold.drain_pending(), 0);
    gate.release();
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "shutdown".into())
    );
    assert_eq!(approve.await.unwrap(), ApproveResult::ApprovedButAbandoned);
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(t.count("abandoned_after_approve"), 1);
    // The connection opens before the start claim; no request reaches the upstream.
    assert!(mock.recorded().is_empty());
    t.assert_clean();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_racing_the_start_claim_cannot_split_claim_and_forward_started() {
    let mock = Mock::start().await;
    let t = Ht::new("shutdown-in-claim", &mock.up).await;
    let gate = Gate::new();
    t.app.pause.set_in_claim(Arc::clone(&gate));
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    let table = Arc::clone(&t.app.hold);
    let approve = tokio::spawn(async move { table.approve(&id, "alice").await });
    tokio::time::timeout(Duration::from_secs(5), gate.arrived())
        .await
        .expect("handler is inside the claim, after the closure check");
    // The drain starts while the claim is open; it must wait for the claim and its
    // `forward_started` write rather than run between them.
    let table = Arc::clone(&t.app.hold);
    let drain = std::thread::spawn(move || table.drain_pending());
    // A plain thread sleep: the claim holds the table lock and may pin runtime workers.
    std::thread::sleep(Duration::from_millis(300));
    assert!(!drain.is_finished(), "the drain ran inside the claim");
    gate.release();
    let (p, _) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(approve.await.unwrap(), ApproveResult::Success);
    assert_eq!(drain.join().unwrap(), 0);
    // The claim won as a whole: forward_started is written before the table closed, and the
    // request completed.
    assert_eq!(t.count("forward_started"), 1);
    assert_eq!(mock.recorded().len(), 1);
    // After the drain the table is closed: a later claim sends nothing.
    assert!(!t.app.hold.claim_start(|| Ok::<(), ()>(())).unwrap_or(true));
    t.assert_clean();
}

// ---------------------------------------------------------------- 15

#[tokio::test]
async fn body_rules_refuse_before_anything_is_held_or_sent() {
    let mock = Mock::start().await;
    let t = Ht::new("rules", &mock.up).await;
    let big = "x".repeat(3000);
    let mk = |f: &dyn Fn(http::request::Builder) -> http::request::Builder, body: String| {
        f(Request::builder()
            .method("POST")
            .uri("/discord/hold/ok")
            .header("host", AUTH)
            .header("x-ap-caller-key", t.key.as_str())
            .header("content-length", body.len()))
        .body(Body::from(body))
        .unwrap()
    };
    let json = |b: http::request::Builder| {
        b.header("content-type", "application/json")
            .header("authorization", "Bot t")
    };
    let cases: Vec<(&str, Request<Body>, u16, &str)> = vec![
        ("over cap", mk(&json, big.clone()), 413, "body_too_large"),
        (
            "compressed",
            mk(&|b| json(b).header("content-encoding", "gzip"), "{}".into()),
            400,
            "content_encoding",
        ),
        (
            "empty encoding element",
            mk(&|b| json(b).header("content-encoding", ","), "{}".into()),
            400,
            "content_encoding",
        ),
        (
            "repeated identity",
            mk(
                &|b| json(b).header("content-encoding", "identity,,identity"),
                "{}".into(),
            ),
            400,
            "content_encoding",
        ),
        (
            "duplicate encoding header",
            mk(
                &|b| {
                    json(b)
                        .header("content-encoding", "identity")
                        .header("content-encoding", "identity")
                },
                "{}".into(),
            ),
            400,
            "content_encoding",
        ),
        (
            "no authorization",
            mk(
                &|b| b.header("content-type", "application/json"),
                "{}".into(),
            ),
            400,
            "credential_missing",
        ),
        (
            "multipart in cap",
            mk(
                &|b| {
                    b.header("content-type", "multipart/form-data; boundary=x")
                        .header("authorization", "Bot t")
                },
                "--x--".into(),
            ),
            400,
            "content_type",
        ),
        (
            "multipart over cap",
            mk(
                &|b| {
                    b.header("content-type", "multipart/form-data; boundary=x")
                        .header("authorization", "Bot t")
                },
                big.clone(),
            ),
            400,
            "content_type",
        ),
        (
            "no content type",
            mk(&|b| b.header("authorization", "Bot t"), "{}".into()),
            400,
            "content_type",
        ),
        (
            "text/plain",
            mk(
                &|b| {
                    b.header("content-type", "text/plain")
                        .header("authorization", "Bot t")
                },
                "{}".into(),
            ),
            400,
            "content_type",
        ),
    ];
    for (name, req, status, c) in cases {
        let (p, b) = t.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), status, "{name}");
        assert_eq!(decision(&p), "denied", "{name}");
        assert_eq!(code(&b), c, "{name}");
    }
    // An undeclared (chunked) body over the cap.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(4);
    tx.send(Ok(Bytes::from(vec![b'x'; 3000]))).await.unwrap();
    drop(tx);
    let chunked = Body::from_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    let req = t
        .builder(&t.key, "POST", "/discord/hold/ok")
        .header("content-type", "application/json")
        .header("transfer-encoding", "chunked")
        .body(chunked)
        .unwrap();
    let (p, b) = t.send(req).await.unwrap();
    assert_eq!(
        (p.status.as_u16(), code(&b)),
        (413, "body_too_large".into())
    );
    assert_eq!(mock.hits(), 0);
    assert_eq!(t.app.hold.pending_len(), 0);
    assert!(t.held_ids().is_empty());
}

#[tokio::test]
async fn a_stalled_held_body_is_503_and_not_held() {
    let mock = Mock::start().await;
    let t = Ht::new("stall-body", &mock.up).await;
    let (_tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, io::Error>>(4);
    let stalled = Body::from_stream(futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx)));
    let req = t
        .builder(&t.key, "POST", "/discord/hold/ok")
        .header("content-type", "application/json")
        .header("transfer-encoding", "chunked")
        .body(stalled)
        .unwrap();
    let (p, b) = t.send(req).await.unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "body_read_timeout".into())
    );
    assert!(t.held_ids().is_empty());
}

// ---------------------------------------------------------------- 17

async fn failed_connect(t: &Ht, mock_hits: &dyn Fn() -> usize) {
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::ConnectFailed
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "connect_failed".into())
    );
    assert_eq!(t.transitions(), ["held", "approved", "connect_failed"]);
    assert_eq!(mock_hits(), 0);
}

#[tokio::test]
async fn a_refused_connection_is_connect_failed_with_no_forward_started() {
    let mock = Mock::start().await;
    let dead = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let o = Opts {
        port: Some(dead),
        ..Opts::default()
    };
    let t = Ht::with("refused", &mock.up, o).await;
    failed_connect(&t, &|| mock.hits()).await;
}

#[tokio::test]
async fn a_failed_tls_handshake_is_connect_failed_with_no_forward_started() {
    // Accepts the TCP connection and closes it, so the handshake fails.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let a = Arc::clone(&accepted);
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            a.fetch_add(1, Ordering::SeqCst);
            drop(s);
        }
    });
    let mock = Mock::start().await;
    let o = Opts {
        port: Some(port),
        ..Opts::default()
    };
    let t = Ht::with("tls-fail", &mock.up, o).await;
    failed_connect(&t, &|| 0).await;
    assert!(accepted.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn a_reset_after_forward_started_closes_the_caller_with_no_completed() {
    let mock = Mock::start().await;
    let t = Ht::new("reset", &mock.up).await;
    for (n, path) in [
        "/discord/hold/reset-after-read",
        "/discord/hold/reset-before-read",
    ]
    .into_iter()
    .enumerate()
    {
        let h = t.spawn(t.post(path, "{}"));
        let id = t.held(n + 1).await;
        assert_eq!(
            t.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );
        assert!(
            h.await.unwrap().is_err(),
            "{path}: connection must close without an answer"
        );
    }
    assert_eq!(t.count("forward_started"), 2);
    assert_eq!(t.count("completed"), 0);
}

// ---------------------------------------------------------------- 25

#[tokio::test]
async fn approved_requests_are_closed_at_the_idle_and_total_deadlines() {
    let mock = Mock::start().await;
    let o = Opts {
        extra: "request_deadline_secs = 2\nupstream_idle_secs = 1".into(),
        ..Opts::default()
    };
    let t = Ht::with("deadlines", &mock.up, o).await;

    // No byte for upstream_idle_secs after the head: the body ends in an error.
    let start = Instant::now();
    let n = t.held_ids().len() + 1;
    let h = t.spawn(t.post("/discord/hold/stall-body", "{}"));
    let id = t.held(n).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(&b[..], b"", "body is cut when it errors");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_millis(1900),
        "{took:?}"
    );

    // A trickle never idles, so the total deadline closes it.
    let start = Instant::now();
    let n = t.held_ids().len() + 1;
    let h = t.spawn(t.post("/discord/hold/trickle", "{}"));
    let id = t.held(n).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    h.await.unwrap().unwrap();
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(1800) && took < Duration::from_millis(3200),
        "{took:?}"
    );

    // No answer at all: the total deadline, counted from forward_started, closes the caller.
    let start = Instant::now();
    let n = t.held_ids().len() + 1;
    let h = t.spawn(t.post("/discord/hold/stall", "{}"));
    let id = t.held(n).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    assert!(h.await.unwrap().is_err());
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(1800) && took < Duration::from_millis(3200),
        "{took:?}"
    );
    // Reset and timeouts after forward_started write no `completed`.
    assert_eq!(t.count("forward_started"), 3);
    assert_eq!(t.count("completed"), 0);
}

#[tokio::test]
async fn allowed_requests_are_closed_at_the_idle_and_total_deadlines() {
    let mock = Mock::start().await;
    let o = Opts {
        extra: "request_deadline_secs = 2\nupstream_idle_secs = 1".into(),
        ..Opts::default()
    };
    let t = Ht::with("allow-deadlines", &mock.up, o).await;
    let get = |path: &str| t.builder(&t.key, "GET", path).body(Body::empty()).unwrap();

    // No byte for upstream_idle_secs after the head: the body ends in an error.
    let start = Instant::now();
    let (p, b) = t.send(get("/discord/api/stall-body")).await.unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(&b[..], b"", "body is cut when it errors");
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_millis(1900),
        "{took:?}"
    );

    // A trickle never idles, so the total deadline closes it.
    let start = Instant::now();
    t.send(get("/discord/api/trickle")).await.unwrap();
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(1800) && took < Duration::from_millis(3200),
        "{took:?}"
    );

    // No response head at all: the total deadline closes the caller.
    let start = Instant::now();
    assert!(t.send(get("/discord/api/stall")).await.is_err());
    let took = start.elapsed();
    assert!(
        took >= Duration::from_millis(1800) && took < Duration::from_millis(3200),
        "{took:?}"
    );

    // Each of the three ends is one `allow` line with `upstream_reset`.
    let resets = t
        .lines()
        .iter()
        .filter(|v| v["decision"] == "allow" && v["code"] == "upstream_reset")
        .count();
    assert_eq!(resets, 3, "{}", t.text());
    t.assert_clean();
}

// ---------------------------------------------------------------- 29

#[tokio::test]
async fn a_failing_sink_before_the_hold_refuses_the_write_and_lets_reads_pass() {
    let mock = Mock::start().await;
    let sw = Switch::default();
    let o = Opts {
        sink: Some(sw.clone()),
        ..Opts::default()
    };
    let t = Ht::with("sink-before", &mock.up, o).await;
    sw.fail_all.store(true, Ordering::SeqCst);
    let (p, b) = t.send(t.post("/discord/hold/ok", "{}")).await.unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "audit_unavailable".into())
    );
    assert_eq!(t.app.hold.pending_len(), 0);
    assert_eq!(mock.hits(), 0);
    // An allowed read still passes with the sink down.
    let (p, _) = t
        .send(
            t.builder(&t.key, "GET", "/discord/api/x")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(p.status, 200);
    // And a refusal for the failure did not start a cooldown.
    sw.fail_all.store(false, Ordering::SeqCst);
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    t.held(1).await;
    t.app.hold.drain_pending();
    h.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_failing_sink_between_approve_and_send_sends_nothing() {
    let raw = Raw::start().await;
    let sw = Switch::default();
    let mut o = Opts {
        sink: Some(sw.clone()),
        ..Opts::default()
    };
    o.limits.cooldown = Duration::from_secs(30);
    let t = Ht::with("sink-between", &raw.up, o).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    *sw.fail_on.lock().unwrap() = Some("\"forward_started\"".into());
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::AuditUnavailable
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "audit_unavailable".into())
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        raw.bytes.load(Ordering::SeqCst),
        0,
        "request bytes reached the upstream"
    );
    assert_eq!(t.count("forward_started"), 0);
    // A sink failure is not the identity's doing: no cooldown.
    *sw.fail_on.lock().unwrap() = None;
    let h2 = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id2 = t.held(2).await;
    assert_eq!(t.app.hold.state(&id2), Some(State::Pending));
    t.app.hold.deny(&id2, "alice");
    h2.await.unwrap().unwrap();
}

// ---------------------------------------------------------------- 18, 19 (direct), 24

async fn raw_exchange(addr: SocketAddr, head: String, body_len: usize) -> String {
    let c = TcpStream::connect(addr).await.unwrap();
    let (mut r, mut w) = c.into_split();
    let writer = tokio::spawn(async move {
        w.write_all(head.as_bytes()).await.unwrap();
        let chunk = vec![b'a'; 16 * 1024];
        let mut left = body_len;
        while left > 0 {
            let n = left.min(chunk.len());
            if w.write_all(&chunk[..n]).await.is_err() {
                break;
            }
            left -= n;
        }
        w
    });
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(5), r.read(&mut buf)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.windows(4).any(|w| w == b"\r\n\r\n")
                    && String::from_utf8_lossy(&out).contains("\"code\"")
                {
                    break;
                }
            }
            Ok(Err(_)) => break,
        }
    }
    let _ = writer.await;
    String::from_utf8_lossy(&out).into_owned()
}

#[tokio::test]
async fn a_denied_one_mebibyte_post_gets_a_readable_423() {
    let mock = Mock::start().await;
    let o = Opts {
        held_body_max: 1024 * 1024,
        ..Opts::default()
    };
    let t = Ht::with("big-denied", &mock.up, o).await;
    let addr = t.serve().await;
    let len = 1024 * 1024;
    // No grant for this path, and a hold route refused on content type.
    for (path, ctype, want_status, want_code) in [
        ("/discord/nogrant/x", "application/json", "423", "no_grant"),
        ("/discord/hold/ok", "text/plain", "400", "content_type"),
    ] {
        let head = format!(
            "POST {path} HTTP/1.1\r\nHost: {AUTH}\r\nx-ap-caller-key: {}\r\nauthorization: Bot t\r\ncontent-type: {ctype}\r\ncontent-length: {len}\r\n\r\n",
            t.key
        );
        let out = raw_exchange(addr, head, len).await;
        assert!(
            out.starts_with(&format!("HTTP/1.1 {want_status}")),
            "{path}: {out:?}"
        );
        assert!(out.contains(want_code), "{path}: {out:?}");
    }
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn expect_continue_refusals_skip_the_drain() {
    let mock = Mock::start().await;
    // The drain would wait `body_read_secs` (1 s in this fixture) for a body that never comes.
    let t = Ht::new("expect", &mock.up).await;
    let addr = t.serve().await;
    let head = format!(
        "POST /discord/nogrant/x HTTP/1.1\r\nHost: {AUTH}\r\nx-ap-caller-key: {}\r\nauthorization: Bot t\r\ncontent-type: application/json\r\ncontent-length: 1048576\r\nexpect: 100-continue\r\n\r\n",
        t.key
    );
    let start = Instant::now();
    // No body follows the head: the client waits for `100 Continue`, which never comes.
    let out = raw_exchange(addr, head, 0).await;
    assert!(out.starts_with("HTTP/1.1 423"), "{out:?}");
    assert!(
        start.elapsed() < Duration::from_millis(800),
        "{:?}",
        start.elapsed()
    );
}

#[cfg(not(feature = "stage1-probe"))]
#[tokio::test]
async fn the_probe_route_does_not_exist_without_the_feature() {
    let mock = Mock::start().await;
    let o = Opts {
        tail: "\n[probe]\nenabled = true\n".into(),
        ..Opts::default()
    };
    let t = Ht::with("no-probe", &mock.up, o).await;
    let (p, b) = t
        .send(
            t.builder(&t.key, "GET", "/__ap_probe/sleep/1")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (423, "denied".into(), "route_unknown".into())
    );
    assert_eq!(mock.hits(), 0);
}

#[tokio::test]
async fn webhook_path_tokens_are_redacted_in_every_hold_record() {
    let mock = Mock::start().await;
    let t = Ht::new("tokens", &mock.up).await;
    let path = format!("/discord/webhooks/1/{PATH_TOKEN}");
    let (p, _) = t.approved(t.post(&path, "{}")).await;
    assert_eq!(p.status, 200);
    assert!(
        mock.recorded()[0].uri.contains(PATH_TOKEN),
        "the upstream still gets the token"
    );
    assert!(t.text().contains("<redacted>"));
    t.assert_clean();
}

// ---------------------------------------------------------------- notification

/// Wait until the notifier has been called `n` times.
async fn calls_reach(n: &MockNotifier, count: usize) {
    for _ in 0..250 {
        if n.calls().len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("notifier saw {} calls, wanted {count}", n.calls().len());
}

#[tokio::test]
async fn notify_once_per_distinct_entry_with_only_id_text_and_link() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        ..Opts::default()
    };
    let t = Ht::with("notify-one", &mock.up, o).await;
    let path = format!("/discord/hold/ok?channel=SENTINEL-CHANNEL-0003&{PATH_TOKEN}=1");
    let body = r#"{"content":"SENTINEL-BODY-0004"}"#;
    let first = t.spawn(t.post(&path, body));
    let id1 = t.held(1).await;
    calls_reach(&n, 1).await;
    // Identical retries supersede the first entry and announce nothing.
    let mut retries = Vec::new();
    for k in 2..=4 {
        retries.push(t.spawn(t.post(&path, body)));
        t.held(k).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(n.calls().len(), 1, "a supersede does not notify again");
    // A different request is a new distinct entry and notifies once.
    let other = t.spawn(t.post("/discord/hold/other", r#"{"x":1}"#));
    let id_other = t.held(5).await;
    calls_reach(&n, 2).await;
    let calls = n.calls();
    assert_eq!(
        calls[0],
        (
            id1.clone(),
            TEXT.to_string(),
            format!("https://approve.example.test/pending/{id1}")
        )
    );
    assert_eq!(calls[1].0, id_other);
    assert_eq!(calls[1].1, TEXT);
    assert_eq!(
        calls[1].2,
        format!("https://approve.example.test/pending/{id_other}")
    );
    let summaries = n.summaries();
    assert_eq!(
        summaries,
        vec![
            (
                "POST".to_string(),
                "runtime.kiro.test.example".to_string(),
                "/hold/ok".to_string(),
            ),
            (
                "POST".to_string(),
                "runtime.kiro.test.example".to_string(),
                "/hold/other".to_string(),
            ),
        ]
    );
    for ((id, text, url), (method, host, req_path)) in calls.iter().zip(summaries.iter()) {
        let all = format!("{id}{text}{url}{method}{host}{req_path}");
        for needle in [
            "SENTINEL",
            PATH_TOKEN,
            "Bot",
            "channel",
            "content",
            "muse-pilot",
            &t.key,
        ] {
            assert!(!all.contains(needle), "payload leaks {needle}");
        }
    }
    assert_eq!(t.count("notify_failed"), 0);
    t.app.hold.deny(&id_other, "alice");
    other.await.unwrap().unwrap();
    let newest = t.held(4).await;
    t.app.hold.deny(&newest, "alice");
    first.await.unwrap().unwrap();
    for r in retries {
        r.await.unwrap().unwrap();
    }
    assert_eq!(mock.hits(), 0);
    t.assert_clean();
}

#[tokio::test]
async fn notify_failure_leaves_the_entry_to_expire_and_sends_nothing() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(true);
    let mut o = Opts {
        notifier: Some(Arc::clone(&n)),
        ..Opts::default()
    };
    o.limits.hold = Duration::from_millis(900);
    let t = Ht::with("notify-fail", &mock.up, o).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    calls_reach(&n, 1).await;
    for _ in 0..100 {
        if t.count("notify_failed") == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(t.count("notify_failed"), 1);
    assert_eq!(
        t.app.hold.pending_len(),
        1,
        "the failure does not change the entry"
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!((p.status.as_u16(), code(&b)), (410, "expired".into()));
    assert_eq!(mock.hits(), 0);
    assert_eq!(t.transitions(), ["held", "notify_failed", "expired"]);
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Expired
    );
    let line = t
        .lines()
        .into_iter()
        .find(|v| v["transition"] == "notify_failed")
        .unwrap();
    assert_eq!(line["code"], "notify_failed");
    t.assert_clean();
}

#[tokio::test]
async fn notify_absent_means_the_hold_just_waits() {
    let mock = Mock::start().await;
    let t = Ht::new("notify-none", &mock.up).await;
    let h = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(t.count("notify_failed"), 0);
    t.app.hold.deny(&id, "alice");
    h.await.unwrap().unwrap();
}

/// Every canonicalization attack form the fuzz work refuses on the plain path is refused on a
/// hold grant too, before the request can be held: nothing is admitted to the table, nothing is
/// written as `held`, no notification goes out and the upstream sees nothing.
#[tokio::test]
async fn canonicalization_attack_forms_are_refused_before_a_hold_exists() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        ..Opts::default()
    };
    let t = Ht::with("canon-hold", &mock.up, o).await;
    // (label, request path). Every path would match a hold pattern if the canonical-form check
    // let it through, so a bypass is held (the request waits) and not merely `no_grant`.
    let paths: &[(&str, &str)] = &[
        ("layered %252f", "/discord/hold/%252f"),
        ("layered %255c", "/discord/hold/%255c"),
        ("layered %25252e", "/discord/hold/%252525252e/messages"),
        (
            "layered dot-dot",
            "/discord/hold/%25%32%45%25%32%45/messages",
        ),
        ("layered %2500", "/discord/hold/%2500"),
        ("..%3b", "/discord/hold/..%3b/messages"),
        (".%3B mixed case", "/discord/hold/.%3B/messages"),
        ("..%253b layered", "/discord/hold/..%253b/messages"),
        ("mixed-case %2E%2e", "/discord/hold/%2E%2e/messages"),
        ("mixed-case %2F", "/discord/hold/1%2Fmessages"),
        ("mixed-case %5C", "/discord/hold/%5Cx"),
        ("semicolon dot-dot", "/discord/hold/..;/messages"),
        ("overlong utf8", "/discord/hold/%c0%ae/messages"),
        ("%u escape", "/discord/hold/%u002e"),
        (
            "escaped unreserved, lower hex",
            "/discord/hold/1/%6dessages",
        ),
        (
            "escaped unreserved, upper hex",
            "/discord/hold/1/%4Dessages",
        ),
        (
            "escaped unreserved in a wildcard segment",
            "/discord/hold/%4D",
        ),
        ("escaped hyphen", "/discord/hold/a%2Db/messages"),
        ("escaped tilde", "/discord/hold/%7E/messages"),
        ("layered escaped unreserved", "/discord/hold/1/%256Dessages"),
    ];
    // (label, request path, Host override, expected code)
    let mut forms: Vec<(String, String, Option<&str>, &str)> = Vec::new();
    for (label, p) in paths {
        forms.push((
            format!("header form: {label}"),
            (*p).to_string(),
            None,
            "path_ambiguous",
        ));
        forms.push((
            format!("path form: {label}"),
            format!("/ap/{}{}", t.key, p),
            None,
            "path_ambiguous",
        ));
    }
    for host in [
        "0x7f.0.0.1",
        "127.0.0.0x1",
        "gate.example.0xff",
        "2130706433",
    ] {
        forms.push((
            format!("hex-tail IP host {host}"),
            "/discord/hold/ok".to_string(),
            Some(host),
            "host_rejected",
        ));
    }
    for (label, path, host, want) in &forms {
        // Path-form requests carry no key header, so the refusal can only come from the path.
        let mut b = Request::builder()
            .method("POST")
            .uri(path.as_str())
            .header("host", AUTH)
            .header("authorization", format!("Bot {SENTINEL}"))
            .header("content-type", "application/json")
            .header("content-length", 2);
        if !path.starts_with("/ap/") {
            b = b.header("x-ap-caller-key", t.key.as_str());
        }
        let mut req = b.body(Body::from("{}")).unwrap();
        if let Some(h) = host {
            // The attack Host must be the only one.
            let hv = req.headers_mut();
            hv.remove("host");
            hv.insert("host", http::HeaderValue::from_str(h).unwrap());
        }
        let res = tokio::time::timeout(Duration::from_secs(3), t.send(req)).await;
        let (parts, body) = match res {
            Ok(Ok(r)) => r,
            // A refusal that closes the connection without a response is also not a hold.
            Ok(Err(())) => continue,
            Err(_) => panic!("{label}: the request waited, it was held or hung"),
        };
        assert_eq!(parts.status, 400, "{label}: status {}", parts.status);
        assert_eq!(code(&body), *want, "{label}");
        assert_ne!(decision(&parts), "held", "{label}");
        assert_eq!(t.app.hold.pending_len(), 0, "{label}: hold table not empty");
    }
    assert_eq!(t.app.hold.pending_len(), 0);
    assert_eq!(t.count("held"), 0, "a hold was recorded: {}", t.text());
    assert_eq!(t.count("forward_started"), 0);
    assert!(n.calls().is_empty(), "a notification was sent");
    assert_eq!(mock.recorded().len(), 0, "the upstream saw a request");
    // The same route still holds a clean request, so the refusals above came from the
    // canonical-form check and not from a broken fixture.
    let ok = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    calls_reach(&n, 1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    let (parts, _) = ok.await.unwrap().unwrap();
    assert_eq!(parts.status, 200);
    let up = mock.recorded();
    assert_eq!(up.len(), 1);
    assert_eq!(
        up[0].uri, "/hold/ok",
        "forwarded path equals the matched path"
    );
}

/// The authenticated caller key repeated inside the route path or the query is refused before the
/// Trail has a path, before a hold exists and before the upstream is called, on the hold route and
/// on the allow route, in the header form and the path form, in every spelling. The key reaches
/// no audit line, no notification, no response body and no upstream request.
#[tokio::test]
async fn caller_key_repeated_in_the_path_or_query_is_refused_before_anything_is_built() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        ..Opts::default()
    };
    let t = Ht::with("key-echo", &mock.up, o).await;
    let k = t.key.clone();
    let digits = k.strip_prefix("apk_").unwrap().to_string();
    let enc = |s: &str| -> String { s.bytes().map(|b| format!("%{b:02x}")).collect() };
    // (label, method, route-relative path with query)
    let rels: Vec<(String, &str, String)> = vec![
        ("hold, exact".into(), "POST", format!("/discord/hold/{k}")),
        (
            "hold, upper case".into(),
            "POST",
            format!("/discord/hold/{}", k.to_uppercase()),
        ),
        (
            "hold, digits only".into(),
            "POST",
            format!("/discord/hold/{digits}"),
        ),
        (
            "hold, last segment of a deeper pattern".into(),
            "POST",
            format!("/discord/hold/1/{k}"),
        ),
        (
            "hold, percent-encoded".into(),
            "POST",
            format!("/discord/hold/{}", enc(&k)),
        ),
        (
            "hold, encoded prefix only".into(),
            "POST",
            format!("/discord/hold/%61pk_{digits}"),
        ),
        (
            "hold, doubly encoded".into(),
            "POST",
            format!("/discord/hold/{}", enc(&enc(&k))),
        ),
        (
            "hold, in the query".into(),
            "POST",
            format!("/discord/hold/ok?a={k}"),
        ),
        (
            "hold, encoded in the query".into(),
            "POST",
            format!("/discord/hold/ok?a={}", enc(&k)),
        ),
        (
            "hold, mixed case encoded in the query".into(),
            "POST",
            format!("/discord/hold/ok?a=%61PK%5f{}", digits.to_uppercase()),
        ),
        (
            "hold, doubly encoded in the query".into(),
            "POST",
            format!("/discord/hold/ok?a={}", enc(&enc(&k))),
        ),
        ("allow, exact".into(), "GET", format!("/discord/api/{k}")),
        (
            "allow, encoded".into(),
            "GET",
            format!("/discord/api/{}", enc(&k)),
        ),
        (
            "allow, in the query".into(),
            "GET",
            format!("/discord/api/x?token={k}"),
        ),
        (
            "allow, encoded in the query".into(),
            "GET",
            format!("/discord/api/x?token={}", enc(&digits)),
        ),
    ];
    for (label, method, rel) in &rels {
        for path_form in [false, true] {
            let (uri, header_key) = if path_form {
                (format!("/ap/{k}{rel}"), false)
            } else {
                (rel.clone(), true)
            };
            let mut b = Request::builder()
                .method(*method)
                .uri(uri.as_str())
                .header("host", AUTH)
                .header("authorization", format!("Bot {SENTINEL}"));
            if header_key {
                b = b.header("x-ap-caller-key", k.as_str());
            }
            let req = if *method == "POST" {
                b.header("content-type", "application/json")
                    .header("content-length", 2)
                    .body(Body::from("{}"))
                    .unwrap()
            } else {
                b.body(Body::empty()).unwrap()
            };
            let form = if path_form {
                "path form"
            } else {
                "header form"
            };
            let res = tokio::time::timeout(Duration::from_secs(3), t.send(req)).await;
            let (parts, body) = match res {
                Ok(Ok(r)) => r,
                Ok(Err(())) => continue,
                Err(_) => panic!("{form}: {label}: the request waited, it was held or hung"),
            };
            assert_eq!(parts.status, 400, "{form}: {label}");
            let c = code(&body);
            // An encoded copy inside the path is refused earlier, as an ambiguous path.
            assert!(
                c == "caller_key_ambiguous" || c == "path_ambiguous",
                "{form}: {label}: code {c}"
            );
            let text = String::from_utf8_lossy(&body).to_lowercase();
            assert!(!text.contains(&digits), "{form}: {label}: key in the body");
            assert_eq!(t.app.hold.pending_len(), 0, "{form}: {label}");
        }
    }
    // The plain forms (not encoded) must be named by the key-echo code specifically.
    for rel in [format!("/discord/hold/{k}"), format!("/discord/api/{k}")] {
        let method = if rel.contains("hold") { "POST" } else { "GET" };
        let req = t
            .builder(&t.key, method, &rel)
            .header("content-length", 0)
            .body(Body::empty())
            .unwrap();
        let (parts, body) = t.send(req).await.unwrap();
        assert_eq!(parts.status, 400);
        assert_eq!(code(&body), "caller_key_ambiguous", "{rel}");
    }
    assert_eq!(t.count("held"), 0, "a hold was recorded: {}", t.text());
    assert_eq!(t.count("forward_started"), 0);
    assert!(n.calls().is_empty(), "a notification was sent");
    assert_eq!(mock.recorded().len(), 0, "the upstream saw a request");
    t.assert_clean();
    let lower = t.text().to_lowercase();
    assert!(!lower.contains(&digits), "key digits in the audit: {lower}");
    assert!(!lower.contains(&enc(&digits)), "encoded key in the audit");
    // The same caller still holds and forwards a clean request.
    let ok = t.spawn(t.post("/discord/hold/ok", "{}"));
    let id = t.held(1).await;
    calls_reach(&n, 1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    let (parts, _) = ok.await.unwrap().unwrap();
    assert_eq!(parts.status, 200);
    assert_eq!(mock.recorded()[0].uri, "/hold/ok");
}

// ---------------------------------------------------------------- option B (design 4.5)

const PILOT_NAME: &str = "muse-pilot-b";
const PILOT_TOKEN: &str = "SENTINEL-PILOT-TOKEN-0003";
const PILOT_AUTH: &str = "Bot SENTINEL-PILOT-TOKEN-0003";
const PILOT_ROTATED_AUTH: &str = "Bot SENTINEL-PILOT-TOKEN-0004";
const PILOT_KEYED_CALLER: &str = "SENTINEL-PILOT-KEYED-CALLER-0005";
const PILOT_WRITE: &str = "/discord/hold/ok/messages";
/// 2026-12-20T00:00:00Z, the first second of the last valid day.
const PILOT_LAST_DAY: u64 = 1_797_724_800;
/// 2026-12-21T00:00:00Z, the first refused second.
const PILOT_REFUSED: u64 = 1_797_811_200;

/// The pilot token, bound to `discord`, and its hold grant, appended to the fixture policy.
fn pilot_tail(expires: &str) -> String {
    format!(
        "\n[[token_identity]]\nname = \"{PILOT_NAME}\"\nroute = \"discord\"\n\
         token_sha256 = \"{}\"\nexpires = \"{expires}\"\n\n\
         [[grant]]\nidentity = \"{PILOT_NAME}\"\nroute = \"discord\"\nmethods = [\"POST\"]\n\
         decision = \"hold\"\npath_patterns = [\"/hold/*/messages\"]\n",
        sha256_hex(PILOT_AUTH)
    )
}

/// The fixture with the pilot token. The clock reads `now` and the returned handle moves it.
async fn pilot_ht(tag: &str, up: &Upstream, expires: &str, now: u64) -> (Ht, ManualClock) {
    let o = Opts {
        tail: pilot_tail(expires),
        ..Opts::default()
    };
    let mut t = Ht::with(tag, up, o).await;
    let clock = ManualClock::new(now);
    PtApp::set_clock(&mut t.app, Arc::new(clock.clone()));
    (t, clock)
}

/// A request with no caller key header and no `/ap/` prefix. `auth` is the Authorization value.
fn keyless(method: &str, path: &str, auth: Option<&str>) -> Request<Body> {
    let mut b = Request::builder()
        .method(method)
        .uri(path)
        .header("host", AUTH);
    if let Some(a) = auth {
        b = b.header("authorization", a);
    }
    let body = if method == "POST" {
        r#"{"content":"hi"}"#
    } else {
        ""
    };
    b.header("content-type", "application/json")
        .header("content-length", body.len())
        .body(Body::from(body))
        .unwrap()
}

fn assert_caller_rejected(p: &http::response::Parts, b: &Bytes) {
    assert_eq!(p.status, 401, "{}", String::from_utf8_lossy(b));
    assert_eq!(decision(p), "rejected");
    assert_eq!(code(b), "caller_rejected");
}

#[tokio::test]
async fn pilot_write_without_caller_key_is_held_and_sent_only_after_approval() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-held", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(mock.hits(), 0, "nothing is sent before the approval");
    assert_eq!(t.app.hold.state(&id), Some(State::Pending));
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 200);
    assert_eq!(&b[..], b"ok");
    let recs = mock.recorded();
    assert_eq!(recs.len(), 1);
    assert!(header_values(&recs[0], "x-ap-caller-key").is_empty());
    assert_eq!(
        header_values(&recs[0], "authorization"),
        [PILOT_AUTH.as_bytes()]
    );
    let held = t
        .lines()
        .into_iter()
        .find(|v| v["transition"] == "held")
        .unwrap();
    assert_eq!(held["identity"], PILOT_NAME);
    assert_eq!(
        t.transitions(),
        ["held", "approved", "forward_started", "completed"]
    );
    t.assert_clean();
}

#[tokio::test]
async fn pilot_wrong_or_missing_token_is_refused_before_any_hold() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-wrong", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    // Another token, the bare token without its `Bot ` prefix, and no Authorization at all.
    for auth in [
        Some("Bot SENTINEL-PILOT-TOKEN-9999"),
        Some(PILOT_TOKEN),
        None,
    ] {
        let (p, b) = t.send(keyless("POST", PILOT_WRITE, auth)).await.unwrap();
        assert_caller_rejected(&p, &b);
    }
    assert_eq!(t.count("held"), 0);
    assert_eq!(mock.hits(), 0, "the upstream saw a request");
    t.assert_clean();
}

#[tokio::test]
async fn pilot_refuses_from_the_day_after_expiry_and_sends_nothing() {
    let mock = Mock::start().await;
    let (t, clock) = pilot_ht("pilot-expiry", &mock.up, "2026-12-20", PILOT_REFUSED - 1).await;
    // The last second of the last valid day: the write is held and approved as usual.
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    assert_eq!(h.await.unwrap().unwrap().0.status, 200);
    assert_eq!(mock.hits(), 1);
    // One second later the same request is refused: no hold, nothing forwarded.
    clock.set(PILOT_REFUSED);
    let (p, b) = t
        .send(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)))
        .await
        .unwrap();
    assert_caller_rejected(&p, &b);
    assert_eq!(t.count("held"), 1, "a hold was recorded after expiry");
    assert_eq!(mock.hits(), 1, "the upstream saw a request after expiry");
}

#[tokio::test]
async fn pilot_expiry_is_read_from_the_policy_file() {
    let mock = Mock::start().await;
    // The same day that the 2026-12-20 policy refuses is still inside this policy's window.
    let (t, _clock) = pilot_ht("pilot-config-expiry", &mock.up, "2027-01-31", PILOT_REFUSED).await;
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    assert_eq!(h.await.unwrap().unwrap().0.status, 200);
}

#[tokio::test]
async fn non_pilot_requests_still_need_the_caller_key() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-keyed", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    // Positive control: a keyed read on the same route is still forwarded.
    let keyed = t
        .builder(&t.key, "GET", "/discord/api/x")
        .body(Body::empty())
        .unwrap();
    let (p, _) = t.send(keyed).await.unwrap();
    assert_eq!(p.status, 200);
    // Keyless requests that the pilot does not cover: a read, a write to another path, a PUT to
    // the held path, and a held write with no token. Each is refused as a missing caller key.
    let refused = [
        ("GET", "/discord/api/x", Some(PILOT_AUTH)),
        ("POST", "/discord/hold/ok", Some(PILOT_AUTH)),
        ("PUT", PILOT_WRITE, Some(PILOT_AUTH)),
        ("POST", PILOT_WRITE, None),
    ];
    for (method, path, auth) in refused {
        let (p, b) = t.send(keyless(method, path, auth)).await.unwrap();
        assert_caller_rejected(&p, &b);
    }
    assert_eq!(mock.hits(), 1, "only the keyed read may reach the upstream");
    assert_eq!(t.count("held"), 0);
}

#[tokio::test]
async fn the_pilot_token_and_its_hash_reach_no_audit_record_or_error_body() {
    let mock = Mock::start().await;
    let (t, clock) = pilot_ht("pilot-leak", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    let hash = sha256_hex(PILOT_AUTH);
    let mut bodies = Vec::new();
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::Success
    );
    h.await.unwrap().unwrap();
    for auth in [
        Some("Bot SENTINEL-PILOT-TOKEN-9999"),
        Some(PILOT_TOKEN),
        None,
    ] {
        let (_, b) = t.send(keyless("POST", PILOT_WRITE, auth)).await.unwrap();
        bodies.push(b);
    }
    clock.set(PILOT_REFUSED);
    let (_, b) = t
        .send(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)))
        .await
        .unwrap();
    bodies.push(b);
    let audit = t.text();
    for needle in [PILOT_AUTH, PILOT_TOKEN, hash.as_str(), &hash[..16]] {
        assert!(!audit.contains(needle), "{needle} reached the audit stream");
        for b in &bodies {
            let body = String::from_utf8_lossy(b);
            assert!(!body.contains(needle), "{needle} reached an error body");
        }
    }
}

#[tokio::test]
async fn pilot_admitted_before_the_cutoff_is_not_forwarded_after_it() {
    let mock = Mock::start().await;
    let (t, clock) = pilot_ht("pilot-cross", &mock.up, "2026-12-20", PILOT_REFUSED - 1).await;
    // Admitted one second before the cutoff, so it is held as usual.
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    // The cutoff passes while the request waits, and the approval lands after it.
    clock.set(PILOT_REFUSED);
    assert_eq!(
        t.app.hold.approve(&id, "alice").await,
        ApproveResult::PolicyChanged
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 503, "{}", String::from_utf8_lossy(&b));
    assert_eq!(code(&b), "dropped_on_reload");
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(t.count("dropped_on_reload"), 1);
    // The connection may have opened before the claim refused; no request reached the upstream.
    assert!(
        mock.recorded().is_empty(),
        "the upstream saw a request after the cutoff"
    );
}

#[tokio::test]
async fn pilot_hold_admitted_before_a_token_rotation_is_not_forwarded_after_it() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-rotate", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    // Admitted with the old token, which the policy binds by `token_sha256`.
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    // The operator rotates the hash only: the name, the route and the grant stay as they were.
    t.rewrite(|s| s.replacen(&sha256_hex(PILOT_AUTH), &sha256_hex(PILOT_ROTATED_AUTH), 1));
    assert_eq!(
        t.approve_checked(&id).await,
        ApproveResult::PolicyChanged,
        "the held Authorization no longer matches the token in force"
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 503, "{}", String::from_utf8_lossy(&b));
    assert_eq!(code(&b), "dropped_on_reload");
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(t.count("dropped_on_reload"), 1);
    // `hits` counts accepted connections, which can open before the claim refuses. A request
    // is what reaches the upstream, so the recorded requests are the check.
    assert!(
        mock.recorded().is_empty(),
        "the upstream received a request after the rotation"
    );
}

#[tokio::test]
async fn pilot_callback_approve_is_not_forwarded_when_the_token_rotates_before_the_claim() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-cb-rotate", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    let (nonce, _) = t.app.hold.test_secrets(&id).expect("pending");
    let gate = Gate::new();
    t.app.pause.set_after_approve(Arc::clone(&gate));
    // The callback approve transition runs under the token identity in force, so it starts.
    let started = t.app.hold.transition_by_callback(
        &id,
        &nonce,
        crate::hold::CallbackAction::Approve,
        "telegram-owner",
        |identity: &str, req: &crate::hold::HeldRequest| t.app.still_holds(identity, req),
    );
    let crate::hold::CallbackTransition::ApproveStarted(rx) = started else {
        panic!("the callback approve did not start");
    };
    let confirm = tokio::spawn(crate::hold::Table::await_confirm(rx));
    tokio::time::timeout(Duration::from_secs(5), gate.arrived())
        .await
        .expect("the handler reached the point before the start claim");
    // The operator rotates the token hash before the claim reads the policy.
    t.rewrite(|s| s.replacen(&sha256_hex(PILOT_AUTH), &sha256_hex(PILOT_ROTATED_AUTH), 1));
    t.app.reload_tick();
    gate.release();
    assert_eq!(confirm.await.unwrap(), ApproveResult::PolicyChanged);
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 503, "{}", String::from_utf8_lossy(&b));
    assert_eq!(code(&b), "dropped_on_reload");
    assert_eq!(t.count("forward_started"), 0);
    assert!(
        mock.recorded().is_empty(),
        "the upstream received a request after the rotation"
    );
}

#[tokio::test]
async fn pilot_hold_admitted_with_a_token_is_not_forwarded_once_a_keyed_identity_takes_its_name() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-mode", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    // Admitted with the token, so the held entry is a token-admitted hold.
    let h = t.spawn(keyless("POST", PILOT_WRITE, Some(PILOT_AUTH)));
    let id = t.held(1).await;
    // The token identity is replaced by a keyed identity of the same name. The route and the
    // hold grant stay as they were.
    t.rewrite(|s| {
        s.replacen(
            &format!(
                "[[token_identity]]\nname = \"{PILOT_NAME}\"\nroute = \"discord\"\n\
                 token_sha256 = \"{}\"\nexpires = \"2026-12-20\"",
                sha256_hex(PILOT_AUTH)
            ),
            &format!(
                "[[identity]]\nname = \"{PILOT_NAME}\"\ncaller_key_sha256 = \"{}\"",
                sha256_hex(PILOT_KEYED_CALLER)
            ),
            1,
        )
    });
    assert_eq!(
        t.approve_checked(&id).await,
        ApproveResult::PolicyChanged,
        "a token-admitted hold must not survive its token identity being replaced"
    );
    let (p, b) = h.await.unwrap().unwrap();
    assert_eq!(p.status, 503, "{}", String::from_utf8_lossy(&b));
    assert_eq!(code(&b), "dropped_on_reload");
    assert_eq!(t.count("forward_started"), 0);
    assert_eq!(t.count("dropped_on_reload"), 1);
    assert!(
        mock.recorded().is_empty(),
        "the upstream received a request after the token identity was replaced"
    );
}

/// `s` with every byte percent-encoded.
fn pct_all(s: &str) -> String {
    s.bytes().map(|b| format!("%{b:02X}")).collect()
}

#[tokio::test]
async fn pilot_token_echoed_in_the_path_or_query_is_refused_before_any_hold() {
    let mock = Mock::start().await;
    let (t, _clock) = pilot_ht("pilot-echo", &mock.up, "2026-12-20", PILOT_LAST_DAY).await;
    let encoded = pct_all(PILOT_TOKEN);
    // Each spelling with the code it is refused with. An unreserved percent-escape in the path is
    // refused as ambiguous before the pilot is considered; the query is not subject to that rule.
    let cases = [
        (
            format!("/discord/hold/{PILOT_TOKEN}/messages"),
            "caller_key_ambiguous",
        ),
        (
            format!("/discord/hold/{encoded}/messages"),
            "path_ambiguous",
        ),
        (
            format!("/discord/hold/ok/messages?t={PILOT_TOKEN}"),
            "caller_key_ambiguous",
        ),
        (
            format!("/discord/hold/ok/messages?t={encoded}"),
            "caller_key_ambiguous",
        ),
        (
            format!("/discord/hold/ok/messages?t={}", pct_all(&encoded)),
            "caller_key_ambiguous",
        ),
    ];
    for (path, expected) in &cases {
        let (p, b) = t
            .send(keyless("POST", path, Some(PILOT_AUTH)))
            .await
            .unwrap();
        assert_eq!(p.status, 400, "{path}: {}", String::from_utf8_lossy(&b));
        assert_eq!(code(&b), *expected, "{path}");
    }
    assert_eq!(t.count("held"), 0, "a hold was built from a token echo");
    assert!(t.held_ids().is_empty(), "the approval page would list one");
    assert!(mock.recorded().is_empty(), "the upstream saw a token echo");
    let audit = t.text();
    for needle in [PILOT_TOKEN, encoded.as_str()] {
        assert!(!audit.contains(needle), "{needle} reached the audit stream");
    }
}

#[tokio::test]
async fn buttons_mode_renotifies_the_newest_entry_on_supersede() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        buttons: true,
        ..Opts::default()
    };
    let t = Ht::with("notify-buttons-supersede", &mock.up, o).await;
    let path = format!("/discord/hold/ok?channel=SENTINEL-CHANNEL-0003&{PATH_TOKEN}=1");
    let body = r#"{"content":"SENTINEL-BODY-0004"}"#;
    let _first = t.spawn(t.post(&path, body));
    let _id1 = t.held(1).await;
    calls_reach(&n, 1).await;
    // The first message's buttons are dead once superseded, so the newest entry is announced.
    let _second = t.spawn(t.post(&path, body));
    let id2 = t.held(2).await;
    calls_reach(&n, 2).await;
    let calls = n.calls();
    assert_eq!(calls[1].0, id2, "the newest entry is announced");
    assert_eq!(*n.with_buttons.lock().unwrap(), vec![true, true]);
}

#[tokio::test]
async fn buttons_mode_link_is_the_view_token_not_the_request_id() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let o = Opts {
        notifier: Some(Arc::clone(&n)),
        buttons: true,
        ..Opts::default()
    };
    let t = Ht::with("notify-buttons-link", &mock.up, o).await;
    let _first = t.spawn(t.post("/discord/hold/ok", r#"{"x":1}"#));
    let id = t.held(1).await;
    calls_reach(&n, 1).await;
    let link = n.calls()[0].2.clone();
    let token = link
        .strip_prefix(&format!("{VIEW_BASE}/view/"))
        .expect("view link");
    assert_eq!(token.len(), 32);
    assert_ne!(token, id);
    assert!(!link.contains(&id), "the link must not name the request id");
}

mod phase1_tests {
    use super::*;

    const PHASE1_TAIL: &str = r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["DELETE"]
path_patterns = ["/repos/*/*/git/refs/**"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "allow"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*"]
decision = "hold"
body_predicates = [{ pointer = "/state", op = "eq", value = "closed" }]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "allow"
graphql_mutations = ["addProjectV2ItemById", "updateProjectV2ItemFieldValue"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues/*/comments"]
decision = "allow"
"#;

    async fn setup_phase1() -> (Mock, Ht) {
        let mock = Mock::start().await;
        let opts = Opts {
            tail: PHASE1_TAIL.to_string(),
            ..Opts::default()
        };
        let f = Ht::with("phase1", &mock.up, opts).await;
        (mock, f)
    }

    fn json_req(f: &Ht, method: &str, path: &str, body: &'static [u8]) -> Request<Body> {
        f.builder(&f.key, method, path)
            .header("content-type", "application/json")
            .header("content-length", body.len().to_string())
            .body(Body::from(Bytes::from_static(body)))
            .unwrap()
    }

    #[tokio::test]
    async fn trailing_double_star_hold_and_approve_releases_upstream() {
        let (mock, f) = setup_phase1().await;
        let req = json_req(
            &f,
            "DELETE",
            "/discord/repos/o/r/git/refs/heads/main",
            b"{}",
        );
        let (p, _) = f.approved(req).await;
        assert_eq!(p.status.as_u16(), 200);
        let reqs = mock.reqs.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].uri, "/repos/o/r/git/refs/heads/main");
    }

    #[tokio::test]
    async fn body_predicate_allows_non_closing_patch_and_holds_closing_and_malformed() {
        let (mock, f) = setup_phase1().await;

        // 1. Non-closing PATCH passes immediately without hold
        let req_allow = json_req(
            &f,
            "PATCH",
            "/discord/repos/o/r/issues/1",
            br#"{"title":"rename"}"#,
        );
        let (p, _) = f.send(req_allow).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(f.held_ids().len(), 0);
        assert_eq!(mock.reqs.lock().unwrap().len(), 1);

        // 2. Closing PATCH is held and released on approve
        let req_close = json_req(
            &f,
            "PATCH",
            "/discord/repos/o/r/issues/1",
            br#"{"state":"closed"}"#,
        );
        let (p, _) = f.approved(req_close).await;
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(mock.reqs.lock().unwrap().len(), 2);

        // 3. Malformed JSON fails closed to Hold
        let req_bad = json_req(&f, "PATCH", "/discord/repos/o/r/issues/1", b"{not-json");
        let (p, _) = f.approved(req_bad).await;
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(mock.reqs.lock().unwrap().len(), 3);
    }

    #[tokio::test]
    async fn still_held_preserves_body_predicate_evaluation() {
        let (_mock, f) = setup_phase1().await;
        let snap = f.app.policy.current().unwrap().snap;
        let route = snap.route("discord").unwrap();
        let make_held = |body: &'static [u8]| crate::hold::HeldRequest {
            method: "PATCH".to_string(),
            route: "discord".to_string(),
            upstream: crate::hold::Upstream::from_route(route),
            generation: 1,
            path: "/repos/o/r/issues/1".to_string(),
            query: None,
            headers: vec![],
            body: Bytes::from_static(body),
            token_admitted: false,
            risk: sentinel_gate_core::RiskLevel::Orange,
        };
        assert!(still_held(
            &snap,
            "muse-pilot",
            &make_held(br#"{"state":"closed"}"#)
        ));
        assert!(!still_held(
            &snap,
            "muse-pilot",
            &make_held(br#"{"title":"rename"}"#)
        ));
    }

    #[tokio::test]
    async fn graphql_ast_classification_end_to_end() {
        let (_mock, f) = setup_phase1().await;

        // 1. Query passes immediately without hold
        let req_q = json_req(
            &f,
            "POST",
            "/discord/graphql",
            br#"{"query":"query { viewer { login } }"}"#,
        );
        let (p, _) = f.send(req_q).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(f.held_ids().len(), 0);

        // 2. mergePullRequest with misleading operationName is held and released on approve
        let req_merge = json_req(
            &f,
            "POST",
            "/discord/graphql",
            br#"{"operationName":"GetViewer","query":"mutation GetViewer { mergePullRequest(input: {}) { clientMutationId } }"}"#,
        );
        let (p, _) = f.approved(req_merge).await;
        assert_eq!(p.status.as_u16(), 200);

        // 3. Unparseable GraphQL fails closed to Hold
        let req_bad = json_req(
            &f,
            "POST",
            "/discord/graphql",
            br#"{"query":"mutation { broken((("}"#,
        );
        let (p, _) = f.approved(req_bad).await;
        assert_eq!(p.status.as_u16(), 200);
    }

    #[tokio::test]
    async fn non_predicate_allow_route_streams_without_body_inspection() {
        let (mock, f) = setup_phase1().await;
        let snap = f.app.policy.current().unwrap().snap;
        assert!(!snap.needs_body_inspection(
            "muse-pilot",
            "discord",
            "POST",
            "/repos/o/r/issues/1/comments",
        ));

        // Streamed body without content-length arrives intact at upstream
        let chunks = vec![
            Ok::<_, io::Error>(Bytes::from_static(br#"{"content":"#)),
            Ok::<_, io::Error>(Bytes::from_static(br#""streamed"}"#)),
        ];
        let stream_body = Body::from_stream(futures_util::stream::iter(chunks));
        let req = f
            .builder(&f.key, "POST", "/discord/repos/o/r/issues/1/comments")
            .header("content-type", "application/json")
            .header("transfer-encoding", "chunked")
            .body(stream_body)
            .unwrap();
        let (p, _) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(f.held_ids().len(), 0);
        let reqs = mock.reqs.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        assert_eq!(
            reqs[0].body,
            Bytes::from_static(br#"{"content":"streamed"}"#)
        );
    }
}

mod phase2_dry_run_tests {
    use super::*;

    const DRY_RUN_TAIL: &str = r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/"]
decision = "allow"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "allow"
graphql_mutations = ["addProjectV2ItemById"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
"#;

    async fn setup_dry_run(dry_run: bool) -> (Mock, Ht) {
        let mock = Mock::start().await;
        let opts = Opts {
            tail: DRY_RUN_TAIL.to_string(),
            route_extra: if dry_run {
                "dry_run = true\n".to_string()
            } else {
                String::new()
            },
            ..Opts::default()
        };
        let f = Ht::with("phase2_dry_run", &mock.up, opts).await;
        (mock, f)
    }

    async fn wait_for_would_hold_lines(f: &Ht, expected: usize) -> Vec<serde_json::Value> {
        for _ in 0..50 {
            let text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
            let found: Vec<serde_json::Value> = text
                .lines()
                .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
                .filter(|v| v.get("event").and_then(|e| e.as_str()) == Some("would_hold"))
                .collect();
            if found.len() >= expected {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for {expected} would_hold audit lines");
    }

    #[tokio::test]
    async fn dry_run_rest_merge_forwards_and_emits_would_hold_never_uses_caller_auth() {
        let (mock, f) = setup_dry_run(true).await;

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/discord/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            "Bearer ghp_super_secret_token_12345".parse().unwrap(),
        );
        let (p, _) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(f.held_ids().len(), 0);

        // Upstream received ONLY the forwarded PUT merge request; caller Authorization header
        // was NEVER used for any background enrichment GET lookup.
        let recorded = mock.recorded();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].method, "PUT");
        assert_eq!(
            recorded[0].uri,
            "/repos/enrich-org/enrich-repo/pulls/7/merge"
        );

        let events = wait_for_would_hold_lines(&f, 1).await;
        assert_eq!(events.len(), 1);
        let ev = &events[0];
        assert_eq!(ev["event"], "would_hold");
        assert_eq!(ev["dry_run"], true);
        assert_eq!(ev["would_be_decision"], "hold");
        assert_eq!(ev["action_class"], "github.pull_request.merge");
        assert_eq!(ev["org_repo"], "enrich-org/enrich-repo");
        assert_eq!(ev["pr_number"], 7);
        assert!(ev["pr_title"].is_null());
        assert!(ev["pr_author"].is_null());
        assert!(ev["ci_state"].is_null());
        assert_eq!(ev["enrichment_status"], "no_credential");

        // Credentials / auth headers never reach any audit record
        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains("ghp_super_secret_token_12345"));
    }

    #[tokio::test]
    async fn dry_run_graphql_merge_and_errors_emit_would_hold_while_non_merge_allows() {
        let (mock, f) = setup_dry_run(true).await;

        // 1. Non-merge GraphQL query -> forwarded, allow audit, NO would_hold
        let req_q = f
            .builder(&f.key, "POST", "/discord/graphql")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"query":"query { viewer { login } }"}"#))
            .unwrap();
        let (p, _) = f.send(req_q).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        // 2. GraphQL mergePullRequest with pullRequestId and caller Authorization ->
        //    forwarded, emits would_hold with no_credential, NEVER uses caller auth for node(id:)
        let mut req_m_with_id = f
            .builder(&f.key, "POST", "/discord/graphql")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operationName":"GetViewer","query":"mutation GetViewer { mergePullRequest(input: {pullRequestId: \"PR_enrich_123\"}) { clientMutationId } }"}"#,
            ))
            .unwrap();
        req_m_with_id.headers_mut().insert(
            "authorization",
            "Bearer ghp_graphql_caller_secret".parse().unwrap(),
        );
        let (p, _) = f.send(req_m_with_id).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        // 3. GraphQL mergePullRequest without pullRequestId -> forwarded + explicit no_id
        let req_m_unresolved = f
            .builder(&f.key, "POST", "/discord/graphql")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operationName":"GetViewer","query":"mutation GetViewer { mergePullRequest(input: {}) { clientMutationId } }"}"#,
            ))
            .unwrap();
        let (p, _) = f.send(req_m_unresolved).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        // 4. Malformed GraphQL -> forwarded under dry_run, would_hold with classification_error
        let req_err = f
            .builder(&f.key, "POST", "/discord/graphql")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"query":"mutation { broken((("}"#))
            .unwrap();
        let (p, _) = f.send(req_err).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        // Only the 4 forwarded POST /graphql requests reached upstream (no enrichment node(id:) call).
        let recorded = mock.recorded();
        assert_eq!(recorded.len(), 4);
        assert!(recorded
            .iter()
            .all(|r| r.method == "POST" && r.uri == "/graphql"));

        let events = wait_for_would_hold_lines(&f, 3).await;
        assert_eq!(events.len(), 3);
        let no_cred = events
            .iter()
            .find(|e| e["enrichment_status"] == "no_credential")
            .expect("no_credential GraphQL would_hold");
        assert_eq!(no_cred["action_class"], "github.pull_request.merge");
        assert!(no_cred["pr_title"].is_null());
        assert!(no_cred["pr_author"].is_null());
        assert!(no_cred["ci_state"].is_null());

        let no_id = events
            .iter()
            .find(|e| e["enrichment_status"] == "no_id")
            .expect("no_id GraphQL would_hold");
        assert_eq!(no_id["action_class"], "github.pull_request.merge");

        let err_ev = events
            .iter()
            .find(|e| e["action_class"] == "github.classification_error")
            .expect("classification_error would_hold");
        assert_eq!(err_ev["enrichment_status"], "not_applicable");

        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains("ghp_graphql_caller_secret"));
    }

    #[tokio::test]
    async fn dry_run_off_matches_phase1_hold_behavior() {
        let (_mock, f) = setup_dry_run(false).await;
        let req = f
            .builder(&f.key, "PUT", "/discord/repos/o/r/pulls/7/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        let (p, _) = f.approved(req).await;
        assert_eq!(p.status.as_u16(), 200);
        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains("\"would_hold\""));
    }

    async fn setup_dry_run_with_token(token: &str) -> (Mock, Ht, Scratch) {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("enrichment_tok");
        let tok_path = dir.path().join("github-readonly-token");
        std::fs::write(&tok_path, format!("{token}\n")).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let opts = Opts {
            tail: DRY_RUN_TAIL.to_string(),
            route_extra: format!(
                "dry_run = true\nenrichment_token_file = \"{}\"\n",
                tok_path.display()
            ),
            ..Opts::default()
        };
        let f = Ht::with("phase2_dry_run_cred", &mock.up, opts).await;
        (mock, f, dir)
    }

    fn auth_header(rec: &Recorded) -> Option<&str> {
        rec.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, v)| std::str::from_utf8(v).ok())
    }

    #[tokio::test]
    async fn dry_run_rest_enrichment_uses_proxy_credential_and_never_caller_auth() {
        let proxy_tok = "ghp_proxy_readonly_94";
        let caller_tok = "ghp_caller_secret_never_used";
        let (mock, f, _dir) = setup_dry_run_with_token(proxy_tok).await;

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/discord/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );
        let (p, _) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);
        assert_eq!(f.held_ids().len(), 0);

        let events = wait_for_would_hold_lines(&f, 1).await;
        let ev = &events[0];
        assert_eq!(ev["enrichment_status"], "resolved");
        assert_eq!(ev["org_repo"], "enrich-org/enrich-repo");
        assert_eq!(ev["pr_number"], 7);
        assert_eq!(ev["pr_title"], "Ship Phase 2");
        assert_eq!(ev["pr_author"], "pahud");
        assert_eq!(ev["ci_state"], "success");

        // Verify background GETs used ONLY the proxy-owned credential, never the caller token.
        let recorded = mock.recorded();
        let gets: Vec<&Recorded> = recorded.iter().filter(|r| r.method == "GET").collect();
        assert_eq!(gets.len(), 3);
        for g in gets {
            assert_eq!(auth_header(g), Some("Bearer ghp_proxy_readonly_94"));
        }

        // Neither caller nor proxy token ever reaches the audit log.
        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains(caller_tok));
        assert!(!audit_text.contains(proxy_tok));
    }

    #[tokio::test]
    async fn dry_run_graphql_enrichment_uses_proxy_credential_and_never_caller_auth() {
        let proxy_tok = "ghp_proxy_gql_readonly_94";
        let caller_tok = "ghp_caller_gql_secret";
        let (mock, f, _dir) = setup_dry_run_with_token(proxy_tok).await;

        let mut req = f
            .builder(&f.key, "POST", "/discord/graphql")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operationName":"Merge","query":"mutation Merge { mergePullRequest(input: {pullRequestId: \"PR_enrich_123\"}) { clientMutationId } }"}"#,
            ))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );
        let (p, _) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        let events = wait_for_would_hold_lines(&f, 1).await;
        let ev = &events[0];
        assert_eq!(ev["enrichment_status"], "resolved");
        assert_eq!(ev["org_repo"], "enrich-org/enrich-repo");
        assert_eq!(ev["pr_number"], 42);
        assert_eq!(ev["pr_title"], "GraphQL Merge PR");
        assert_eq!(ev["pr_author"], "pahud");
        assert_eq!(ev["ci_state"], "success");

        let recorded = mock.recorded();
        let node_req = recorded
            .iter()
            .find(|r| {
                r.method == "POST" && r.uri == "/graphql" && r.body.windows(4).any(|w| w == b"node")
            })
            .expect("GraphQL node(id:) enrichment request");
        assert_eq!(
            auth_header(node_req),
            Some("Bearer ghp_proxy_gql_readonly_94")
        );

        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains(caller_tok));
        assert!(!audit_text.contains(proxy_tok));
    }

    #[tokio::test]
    async fn dry_run_rest_enrichment_pagination_and_truncation() {
        let (_mock, f, _dir) = setup_dry_run_with_token("ghp_proxy_pag_94").await;

        for (idx, (org, expected_ci)) in [
            ("pag-fail", "failure"),
            ("pag-pend", "pending"),
            ("pag-trunc", "pending"),
        ]
        .into_iter()
        .enumerate()
        {
            let req = f
                .builder(
                    &f.key,
                    "PUT",
                    &format!("/discord/repos/{org}/enrich-repo/pulls/7/merge"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap();
            let (p, _) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 200);

            let events = wait_for_would_hold_lines(&f, idx + 1).await;
            let ev = events
                .iter()
                .find(|e| e["org_repo"].as_str() == Some(&format!("{org}/enrich-repo")))
                .expect("paginated would_hold event");
            assert_eq!(ev["enrichment_status"], "resolved");
            assert_eq!(ev["ci_state"], expected_ci);
        }
    }

    #[tokio::test]
    async fn dry_run_enrichment_lookup_failed_and_partial() {
        let (_mock, f, _dir) = setup_dry_run_with_token("ghp_proxy_edge_94").await;

        // 1. Upstream 403 -> lookup_failed
        let req_fail = f
            .builder(
                &f.key,
                "PUT",
                "/discord/repos/enrich-fail/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        let (p, _) = f.send(req_fail).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        // 2. PR metadata present, no CI -> partial
        let req_partial = f
            .builder(
                &f.key,
                "PUT",
                "/discord/repos/enrich-partial/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        let (p, _) = f.send(req_partial).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        let events = wait_for_would_hold_lines(&f, 2).await;
        let fail_ev = events
            .iter()
            .find(|e| e["org_repo"] == "enrich-fail/enrich-repo")
            .expect("lookup_failed event");
        assert_eq!(fail_ev["enrichment_status"], "lookup_failed");
        assert!(fail_ev["pr_title"].is_null());

        let partial_ev = events
            .iter()
            .find(|e| e["org_repo"] == "enrich-partial/enrich-repo")
            .expect("partial event");
        assert_eq!(partial_ev["enrichment_status"], "partial");
        assert_eq!(partial_ev["pr_title"], "Partial PR");
        assert_eq!(partial_ev["pr_author"], "pahud");
        assert_eq!(partial_ev["ci_state"], "none");
    }

    #[tokio::test]
    async fn dry_run_enrichment_coalesces_duplicates_and_bounds_concurrency() {
        let (mock, f, _dir) = setup_dry_run_with_token("ghp_proxy_bound_r2").await;

        // Phase A: 8 rapid duplicate requests for the same PR coalesce to 1 upstream lookup.
        for _ in 0..8 {
            let req = f
                .builder(
                    &f.key,
                    "PUT",
                    "/discord/repos/enrich-slow/enrich-repo/pulls/1/merge",
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap();
            let (p, _) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 200);
        }
        let phase_a_events = wait_for_would_hold_lines(&f, 8).await;
        let dup_pr_hits = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri == "/repos/enrich-slow/enrich-repo/pulls/1")
            .count();
        assert_eq!(dup_pr_hits, 1, "duplicate PR lookups must coalesce to 1");
        let phase_a_failed = phase_a_events
            .iter()
            .filter(|e| e["enrichment_status"] == "lookup_failed")
            .count();
        assert_eq!(phase_a_failed, 7, "coalesced duplicates emit lookup_failed");

        // Phase B: 10 rapid distinct PR requests must be capped at MAX_CONCURRENT_ENRICHMENTS.
        for pr_num in 10..20 {
            let req = f
                .builder(
                    &f.key,
                    "PUT",
                    &format!("/discord/repos/enrich-slow/enrich-repo/pulls/{pr_num}/merge"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{}"#))
                .unwrap();
            let (p, _) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 200);
        }
        let all_events = wait_for_would_hold_lines(&f, 18).await;
        let distinct_hits = mock
            .recorded()
            .into_iter()
            .filter(|r| {
                r.method == "GET"
                    && r.uri.starts_with("/repos/enrich-slow/enrich-repo/pulls/1")
                    && r.uri != "/repos/enrich-slow/enrich-repo/pulls/1"
            })
            .count();
        assert!(
            distinct_hits <= super::MAX_CONCURRENT_ENRICHMENTS,
            "expected <= {} concurrent enrichment lookups, got {distinct_hits}",
            super::MAX_CONCURRENT_ENRICHMENTS
        );
        let phase_b_failed = all_events
            .iter()
            .filter(|e| {
                e["pr_number"]
                    .as_u64()
                    .is_some_and(|n| (10..20).contains(&n))
                    && e["enrichment_status"] == "lookup_failed"
            })
            .count();
        assert_eq!(
            phase_b_failed,
            10 - distinct_hits,
            "excess requests beyond semaphore cap must degrade to lookup_failed"
        );
    }

    #[tokio::test]
    async fn dry_run_enrichment_rejects_oversized_response_body() {
        let (_mock, f, _dir) = setup_dry_run_with_token("ghp_proxy_oversize_r2").await;

        let req = f
            .builder(
                &f.key,
                "PUT",
                "/discord/repos/enrich-oversize/enrich-repo/pulls/99/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        let (p, _) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 200);

        let events = wait_for_would_hold_lines(&f, 1).await;
        let ev = &events[0];
        assert_eq!(ev["enrichment_status"], "lookup_failed");
        assert!(ev["pr_title"].is_null());
    }

    #[test]
    fn load_enrichment_tokens_rejects_permissive_mode() {
        use std::os::unix::fs::PermissionsExt;
        let dir = Scratch::new("enrichment_bad_perms");
        let tok_path = dir.path().join("bad-perms-token");
        std::fs::write(&tok_path, "ghp_secret\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let text = format!(
            r#"
version = 1
[listen]
proxy = "127.0.0.1:8443"
[limits]
max_body_bytes = 1024
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "a"
caller_key_sha256 = "{}"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
dry_run = true
enrichment_token_file = "{}"
"#,
            "0".repeat(64),
            tok_path.display()
        );
        let cfg = ap_core::config::load(&text).unwrap();
        let err = super::load_enrichment_tokens(&cfg.routes).unwrap_err();
        assert!(err.contains("enrichment_token_file"), "got: {err}");
    }
}

mod phase3_github_approval_cards {
    use super::*;
    use crate::hold::DenyResult;

    async fn setup_github_async(
        token: Option<&str>,
        async_hold_secs: u64,
    ) -> (Mock, Ht, Arc<MockNotifier>, Option<Scratch>) {
        use std::os::unix::fs::PermissionsExt;
        let mock = Mock::start().await;
        let notifier = MockNotifier::new(false);

        let (tok_line, scratch) = if let Some(tok) = token {
            let dir = Scratch::new("gh_card_tok");
            let tok_path = dir.path().join("github-readonly-token");
            std::fs::write(&tok_path, format!("{tok}\n")).unwrap();
            std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
            (
                format!("enrichment_token_file = \"{}\"\n", tok_path.display()),
                Some(dir),
            )
        } else {
            (String::new(), None)
        };

        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = {async_hold_secs}
{tok_line}
[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/issues/*", "/repos/*/*/pulls/*"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["DELETE"]
path_patterns = ["/repos/*/*/git/refs/**"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest", "closePullRequest"]
"#
        );

        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: Some(Arc::clone(&notifier)),
            buttons: true,
            ..Opts::default()
        };
        let f = Ht::with("phase3_gh_cards", &mock.up, opts).await;
        (mock, f, notifier, scratch)
    }

    async fn wait_for_notifications(
        notifier: &MockNotifier,
        expected: usize,
    ) -> Vec<(String, String, String)> {
        for _ in 0..100 {
            let calls = notifier.calls();
            if calls.len() >= expected {
                return calls;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        panic!("timed out waiting for {expected} notifications");
    }

    fn audit_records(f: &Ht) -> Vec<serde_json::Value> {
        let text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .collect()
    }

    #[tokio::test]
    async fn async_hold_github_merge_card_resolved_and_approve_forwards_after_audit() {
        let proxy_tok = "ghp_proxy_readonly_95";
        let caller_tok = "ghp_caller_secret_never_used_95";
        let (mock, f, notifier, _dir) = setup_github_async(Some(proxy_tok), 30).await;

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );

        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();
        let poll_token = accepted["poll_token"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        assert_eq!(calls[0].0, id);
        let card_text = &calls[0].1;
        assert!(
            card_text.contains("enrich-org/enrich-repo"),
            "card: {card_text}"
        );
        assert!(card_text.contains("#7 — Ship Phase 2"), "card: {card_text}");
        assert!(card_text.contains("Author: pahud"), "card: {card_text}");
        assert!(
            !card_text.contains("@pahud"),
            "card must neutralize mentions: {card_text}"
        );
        assert!(card_text.contains("CI: success"), "card: {card_text}");
        assert!(card_text.contains("3 files (+42/-10)"), "card: {card_text}");
        assert!(
            card_text.contains("Implement informed approval cards for held GitHub actions."),
            "card: {card_text}"
        );
        assert!(
            card_text.contains("Head: "),
            "merge card must display pinned head SHA: {card_text}"
        );
        assert!(
            card_text.contains("Enrichment: resolved"),
            "card: {card_text}"
        );

        let view = f.app.hold.view(&id).expect("pending view");
        let vc = view.content.expect("view content");
        assert_eq!(
            vc.github_card
                .as_ref()
                .map(|c| c.enrichment_status.as_str()),
            Some("resolved")
        );

        let recorded_before_approve = mock.recorded();
        let gets: Vec<&Recorded> = recorded_before_approve
            .iter()
            .filter(|r| r.method == "GET")
            .collect();
        assert_eq!(gets.len(), 3);
        for g in gets {
            let auth = g
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, v)| std::str::from_utf8(v).ok());
            assert_eq!(auth, Some("Bearer ghp_proxy_readonly_95"));
        }
        assert!(!recorded_before_approve.iter().any(|r| r.method == "PUT"));

        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        let recorded_after = mock.recorded();
        let merge_put = recorded_after
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/enrich-org/enrich-repo/pulls/7/merge")
            .expect("expected forwarded merge PUT");
        let merge_body: serde_json::Value =
            serde_json::from_slice(&merge_put.body).expect("valid json merge body");
        assert!(
            merge_body.get("sha").and_then(|v| v.as_str()).is_some(),
            "forwarded REST merge must pin head sha: {merge_body}"
        );

        let transitions: Vec<String> = audit_records(&f)
            .into_iter()
            .filter(|r| r["request_id"] == id)
            .filter_map(|r| r["transition"].as_str().map(str::to_string))
            .collect();
        let idx_held = transitions.iter().position(|t| t == "held").unwrap();
        let idx_approved = transitions.iter().position(|t| t == "approved").unwrap();
        let idx_started = transitions
            .iter()
            .position(|t| t == "forward_started")
            .unwrap();
        let idx_completed = transitions.iter().position(|t| t == "completed").unwrap();
        assert!(
            idx_held < idx_approved && idx_approved < idx_started && idx_started < idx_completed
        );

        let poll_req = f
            .builder(&f.key, "GET", &format!("/poll/{poll_token}"))
            .body(Body::empty())
            .unwrap();
        let (pp, pb) = f.send(poll_req).await.unwrap();
        assert_eq!(pp.status.as_u16(), 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&pb).unwrap();
        assert_eq!(poll_json["status"], "approved_and_sent");

        let audit_text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        assert!(!audit_text.contains(caller_tok));
        assert!(!audit_text.contains(proxy_tok));
    }

    #[tokio::test]
    async fn github_merge_card_no_credential_and_deny_rejects_without_forwarding() {
        let caller_tok = "ghp_caller_secret_no_cred";
        let (mock, f, notifier, _dir) = setup_github_async(None, 30).await;

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );

        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();
        let poll_token = accepted["poll_token"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        let card_text = &calls[0].1;
        assert!(card_text.contains("enrich-org/enrich-repo"));
        assert!(
            card_text.contains("passthrough - SHA not locked"),
            "{card_text}"
        );

        // #496: unauthenticated public REST GET is allowed, but MUST NOT send caller Authorization
        // and MUST NOT forward the held PUT before approval.
        for rec in mock.recorded() {
            assert_eq!(
                rec.method, "GET",
                "denied merge must not forward write: {rec:?}"
            );
            assert!(
                !rec.headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
                "unauthenticated fallback must never send caller Authorization"
            );
        }

        assert_eq!(f.app.hold.deny(&id, "alice"), DenyResult::Denied);
        until("denied audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "denied")
        })
        .await;
        assert!(
            !mock.recorded().iter().any(|r| r.method == "PUT"),
            "denied merge must never forward PUT"
        );

        let poll_req = f
            .builder(&f.key, "GET", &format!("/poll/{poll_token}"))
            .body(Body::empty())
            .unwrap();
        let (pp, pb) = f.send(poll_req).await.unwrap();
        assert_eq!(pp.status.as_u16(), 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&pb).unwrap();
        assert_eq!(poll_json["status"], "denied");
    }

    #[tokio::test]
    async fn github_merge_card_lookup_failed_partial_and_unanswered_hold_expires() {
        let proxy_tok = "ghp_proxy_readonly_95_exp";
        let caller_tok = "ghp_caller_secret_exp";
        let (mock, f, notifier, _dir) = setup_github_async(Some(proxy_tok), 5).await;

        let mut req_partial = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-partial/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        req_partial.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );
        let (p1, b1) = f.send(req_partial).await.unwrap();
        assert_eq!(p1.status.as_u16(), 202);
        let a1: serde_json::Value = serde_json::from_slice(&b1).unwrap();
        let poll_partial = a1["poll_token"].as_str().unwrap().to_string();

        let mut req_fail = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/missing-org/missing-repo/pulls/999/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{}"#))
            .unwrap();
        req_fail.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );
        let (p2, _) = f.send(req_fail).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);

        let calls = wait_for_notifications(&notifier, 2).await;
        let partial_text = calls
            .iter()
            .map(|c| c.1.as_str())
            .find(|t| t.contains("enrich-partial/enrich-repo"))
            .expect("partial notification");
        assert!(
            partial_text.contains("Partial PR"),
            "partial: {partial_text}"
        );
        assert!(
            partial_text.contains("CI: none\n"),
            "partial: {partial_text}"
        );
        assert!(
            !partial_text.contains("CI: none (partial)"),
            "partial must not hardcode (partial) suffix: {partial_text}"
        );
        assert!(
            partial_text.contains("Enrichment: partial"),
            "partial: {partial_text}"
        );

        let failed_text = calls
            .iter()
            .map(|c| c.1.as_str())
            .find(|t| t.contains("missing-org/missing-repo"))
            .expect("lookup_failed notification");
        assert!(
            failed_text.contains("unresolved (lookup_failed)"),
            "failed: {failed_text}"
        );
        assert!(
            failed_text.contains("Enrichment: lookup_failed"),
            "failed: {failed_text}"
        );

        for g in mock.recorded().iter().filter(|r| r.method == "GET") {
            let auth = g
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, v)| std::str::from_utf8(v).ok());
            assert_eq!(auth, Some("Bearer ghp_proxy_readonly_95_exp"));
        }

        let mut expired_ok = false;
        for _ in 0..400 {
            if audit_records(&f)
                .iter()
                .filter(|r| r["transition"] == "expired")
                .count()
                >= 2
            {
                expired_ok = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(expired_ok, "timed out waiting for expired audit records");

        assert!(!mock.recorded().iter().any(|r| r.method == "PUT"));

        let poll_req = f
            .builder(&f.key, "GET", &format!("/poll/{poll_partial}"))
            .body(Body::empty())
            .unwrap();
        let (pp, pb) = f.send(poll_req).await.unwrap();
        assert_eq!(pp.status.as_u16(), 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&pb).unwrap();
        assert_eq!(poll_json["status"], "expired");
    }

    #[tokio::test]
    async fn non_merge_github_actions_render_identifying_fields_and_discord_route_unchanged() {
        let (_mock, f, notifier, _dir) = setup_github_async(None, 30).await;

        let r_ref = f
            .builder(
                &f.key,
                "DELETE",
                "/github/repos/enrich-org/enrich-repo/git/refs/heads/release-1",
            )
            .header("content-type", "application/json")
            .body(Body::empty())
            .unwrap();
        assert_eq!(f.send(r_ref).await.unwrap().0.status.as_u16(), 202);

        let r_issue = f
            .builder(
                &f.key,
                "PATCH",
                "/github/repos/enrich-org/enrich-repo/issues/99",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"state":"closed"}"#))
            .unwrap();
        assert_eq!(f.send(r_issue).await.unwrap().0.status.as_u16(), 202);

        let r_gql = f
            .builder(&f.key, "POST", "/github/graphql")
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"operationName":"CloseIt","query":"mutation CloseIt { closePullRequest(input:{pullRequestId:\"PR_9\"}) { clientMutationId } }"}"#,
            ))
            .unwrap();
        assert_eq!(f.send(r_gql).await.unwrap().0.status.as_u16(), 202);

        let r_discord = f
            .builder(&f.key, "POST", "/discord/hold/1")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"content":"hello discord"}"#))
            .unwrap();
        let h_discord = f.spawn(r_discord);

        let calls = wait_for_notifications(&notifier, 4).await;
        assert_eq!(calls.len(), 4);
        assert!(
            calls
                .iter()
                .any(|c| c.1.contains("delete git ref") && c.1.contains("heads/release-1")),
            "missing delete git ref notification in: {calls:?}"
        );
        assert!(
            calls.iter().any(|c| {
                c.1.contains("update issue") && c.1.contains("#99") && c.1.contains("state=closed")
            }),
            "missing update issue notification in: {calls:?}"
        );
        assert!(
            calls
                .iter()
                .any(|c| c.1.contains("closePullRequest") && c.1.contains("CloseIt")),
            "missing closePullRequest notification in: {calls:?}"
        );
        assert!(
            calls.iter().any(|c| c.1 == crate::notify::TEXT),
            "missing unchanged discord notification in: {calls:?}"
        );

        h_discord.abort();
    }

    #[tokio::test]
    async fn github_merge_head_sha_toctou_fails_closed_never_forwards_sha2() {
        let proxy_tok = "ghp_proxy_toctou_r2";
        let (mock, f, notifier, _dir) = setup_github_async(Some(proxy_tok), 30).await;

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-toctou/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut()
            .insert("authorization", "Bearer ghp_caller_toctou".parse().unwrap());
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        // Card was enriched with sha1 (1111...1111).
        let calls = wait_for_notifications(&notifier, 1).await;
        let card_text = &calls[0].1;
        assert!(
            card_text.contains("1111111111111111111111111111111111111111"),
            "card must display pinned sha1: {card_text}"
        );

        // Before/at approval time, upstream PR head has moved to sha2 (2222...2222).
        let _ = f.app.hold.approve(&id, "alice").await;

        until("head_sha_mismatch audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "head_sha_mismatch")
        })
        .await;

        // Upstream MUST NEVER receive a PUT merge request for sha2!
        let recorded = mock.recorded();
        assert!(
            !recorded.iter().any(|r| r.method == "PUT"),
            "TOCTOU merge must fail closed and never send PUT: {recorded:?}"
        );
    }

    #[tokio::test]
    async fn github_merge_approve_under_no_credential_passes_through_cleanly() {
        let (mock, f, notifier, _dir) = setup_github_async(None, 30).await;

        let req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge unpinned"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();
        let poll_token = accepted["poll_token"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        assert!(
            calls[0].1.contains("passthrough - SHA not locked"),
            "unauthenticated merge card must remain unpinned: {}",
            calls[0].1
        );

        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        assert!(
            !audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "head_sha_mismatch"),
            "no_credential merge must not fail closed with head_sha_mismatch"
        );

        let recorded = mock.recorded();
        let merge_put = recorded
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/enrich-org/enrich-repo/pulls/7/merge")
            .expect("expected forwarded merge PUT under no_credential");
        let merge_body: serde_json::Value =
            serde_json::from_slice(&merge_put.body).expect("valid json merge body");
        assert_eq!(merge_body["commit_title"], "Merge unpinned");
        assert!(
            merge_body.get("sha").is_none(),
            "passthrough must not inject sha when unpinned: {merge_body}"
        );

        let poll_req = f
            .builder(&f.key, "GET", &format!("/poll/{poll_token}"))
            .body(Body::empty())
            .unwrap();
        let (pp, pb) = f.send(poll_req).await.unwrap();
        assert_eq!(pp.status.as_u16(), 200);
        let poll_json: serde_json::Value = serde_json::from_slice(&pb).unwrap();
        assert_eq!(poll_json["status"], "approved_and_sent");
        assert_eq!(poll_json["discord_status"], 200);
    }

    #[tokio::test]
    async fn github_merge_approve_under_lookup_failed_passes_through_cleanly() {
        let (mock, f, notifier, _dir) = setup_github_async(Some("ghp_proxy_fail_r3"), 30).await;

        let req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/missing-org/missing-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"commit_title":"Merge after lookup_failed"}"#,
            ))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        assert!(calls[0].1.contains("lookup_failed"), "card: {}", calls[0].1);

        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        assert!(
            !audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "head_sha_mismatch"),
            "lookup_failed merge must not fail closed with head_sha_mismatch"
        );

        let recorded = mock.recorded();
        let merge_put = recorded
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/missing-org/missing-repo/pulls/7/merge")
            .expect("expected forwarded merge PUT under lookup_failed");
        let merge_body: serde_json::Value =
            serde_json::from_slice(&merge_put.body).expect("valid json merge body");
        assert_eq!(merge_body["commit_title"], "Merge after lookup_failed");
        assert!(
            merge_body.get("sha").is_none(),
            "passthrough must not inject sha when lookup failed: {merge_body}"
        );
    }

    #[tokio::test]
    async fn github_merge_passthrough_preserves_caller_sha_without_enrichment_token() {
        let mock = Mock::start().await;
        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let f = Ht::with("gh_merge_passthrough_caller_sha", &mock.up, opts).await;

        let caller_sha = "deadbeef1234567890deadbeef1234567890abcd";
        let payload = serde_json::json!({
            "commit_title": "Merge PR #7",
            "merge_method": "squash",
            "sha": caller_sha
        });
        let req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(payload.to_string()))
            .unwrap();
        let handle = f.spawn(req);

        until("held merge entry visible", || f.app.hold.pending_len() == 1).await;
        let id = f
            .app
            .hold
            .list()
            .into_iter()
            .next()
            .expect("expected pending hold entry")
            .id;
        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        let (parts, _body) = handle.await.unwrap().unwrap();
        assert_eq!(parts.status.as_u16(), 200);

        let recorded = mock.recorded();
        let merge_put = recorded
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/enrich-org/enrich-repo/pulls/7/merge")
            .expect("expected forwarded merge PUT");
        let merge_body: serde_json::Value =
            serde_json::from_slice(&merge_put.body).expect("valid json merge body");
        assert_eq!(merge_body["sha"], caller_sha);
        assert_eq!(merge_body["merge_method"], "squash");
        assert_eq!(merge_body["commit_title"], "Merge PR #7");
    }

    #[tokio::test]
    async fn github_merge_pinned_head_sha_revalidation_failure_fails_closed_409() {
        use std::os::unix::fs::PermissionsExt;

        let proxy_tok = "ghp_proxy_pinned_unverified";
        let mock = Mock::start().await;
        let dir = Scratch::new("gh_merge_pinned_unverified");
        let tok_path = dir.path().join("github-readonly-token");
        std::fs::write(&tok_path, format!("{proxy_tok}\n")).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let f = Ht::with("gh_merge_pinned_unverified", &mock.up, opts).await;

        let req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-unverified/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge pinned PR #7"}"#))
            .unwrap();
        let handle = f.spawn(req);

        until("held merge entry visible", || f.app.hold.pending_len() == 1).await;
        let id = f
            .app
            .hold
            .list()
            .into_iter()
            .next()
            .expect("expected pending hold entry")
            .id;

        until("github_card pinned with head_sha", || {
            f.app
                .hold
                .view(&id)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|card| {
                    card.enrichment_status == "resolved"
                        && card.head_sha.as_deref()
                            == Some("3333333333333333333333333333333333333333")
                })
        })
        .await;

        // Revalidation GET now returns 503 -> fetch_current_head_sha returns None -> must fail closed 409!
        let _ = f.app.hold.approve(&id, "alice").await;

        let (parts, body) = handle.await.unwrap().unwrap();
        assert_eq!(parts.status.as_u16(), 409);
        let resp_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(resp_json["error"], "head_sha_mismatch");

        until("head_sha_unverified audit record", || {
            audit_records(&f).iter().any(|r| {
                r["request_id"] == id
                    && r["transition"] == "head_sha_mismatch"
                    && r["code"] == "head_sha_unverified"
                    && r["status"] == 409
            })
        })
        .await;

        let recorded = mock.recorded();
        assert!(
            !recorded.iter().any(|r| r.method == "PUT"),
            "pinned merge whose live head SHA cannot be revalidated must never send PUT: {recorded:?}"
        );
    }

    #[tokio::test]
    async fn graphql_merge_binds_expected_head_oid_with_variable_form() {
        let (mock, f, notifier, _dir) = setup_github_async(Some("ghp_proxy_gql_bind_r3"), 30).await;
        let sha1 = "1111111111111111111111111111111111111111";

        let gql_body = serde_json::json!({
            "operationName": "MergeWithOid",
            "query": "mutation MergeWithOid($oid: GitObjectID) { mergePullRequest(input: { pullRequestId: \"PR_gql_bind_1\", expectedHeadOid: $oid }) { clientMutationId } }",
            "variables": {}
        });
        let req = f
            .builder(&f.key, "POST", "/github/graphql")
            .header("content-type", "application/json")
            .body(Body::from(gql_body.to_string()))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        assert!(
            calls[0].1.contains(sha1),
            "GraphQL merge card must display pinned headRefOid: {}",
            calls[0].1
        );

        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        let forwarded = mock
            .recorded()
            .into_iter()
            .find(|r| {
                r.method == "POST"
                    && r.uri == "/graphql"
                    && r.body.windows(16).any(|w| w == b"mergePullRequest")
            })
            .expect("expected forwarded GraphQL mergePullRequest");
        let fwd_json: serde_json::Value = serde_json::from_slice(&forwarded.body).unwrap();
        assert_eq!(fwd_json["variables"]["oid"], sha1, "fwd: {fwd_json}");
        assert!(
            !fwd_json["query"].as_str().unwrap().contains(sha1),
            "query must not concatenate sha1: {fwd_json}"
        );
    }

    #[tokio::test]
    async fn graphql_merge_head_ref_oid_toctou_fails_closed_never_forwards_sha2() {
        let (mock, f, notifier, _dir) =
            setup_github_async(Some("ghp_proxy_gql_toctou_r3"), 30).await;
        let sha1 = "1111111111111111111111111111111111111111";

        let gql_body = serde_json::json!({
            "query": "mutation MergeIt { mergePullRequest(input: { pullRequestId: \"PR_gql_toctou_1\" }) { clientMutationId } }"
        });
        let req = f
            .builder(&f.key, "POST", "/github/graphql")
            .header("content-type", "application/json")
            .body(Body::from(gql_body.to_string()))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        let calls = wait_for_notifications(&notifier, 1).await;
        assert!(
            calls[0].1.contains(sha1),
            "card must display pinned sha1: {}",
            calls[0].1
        );

        let _ = f.app.hold.approve(&id, "alice").await;

        until("head_sha_mismatch audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "head_sha_mismatch")
        })
        .await;

        let forwarded_merges: Vec<_> = mock
            .recorded()
            .into_iter()
            .filter(|r| {
                r.method == "POST"
                    && r.uri == "/graphql"
                    && r.body.windows(16).any(|w| w == b"mergePullRequest")
            })
            .collect();
        assert!(
            forwarded_merges.is_empty(),
            "GraphQL TOCTOU merge must never forward mergePullRequest: {forwarded_merges:?}"
        );
    }

    #[tokio::test]
    async fn github_merge_card_enriches_and_pins_sha_without_notifier() {
        use std::os::unix::fs::PermissionsExt;

        let proxy_tok = "ghp_proxy_readonly_no_notify";
        let caller_tok = "ghp_caller_secret_no_notify";
        let mock = Mock::start().await;

        let dir = Scratch::new("gh_card_no_notify");
        let tok_path = dir.path().join("github-readonly-token");
        std::fs::write(&tok_path, format!("{proxy_tok}\n")).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );

        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let f = Ht::with("phase3_gh_cards_no_notify", &mock.up, opts).await;
        assert!(f.app.notifier.is_none());
        assert!(f.app.approval_base.is_none());

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"commit_title":"Merge PR #7"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );

        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        until("github_card resolved without notifier", || {
            f.app
                .hold
                .view(&id)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|card| card.enrichment_status == "resolved")
        })
        .await;

        let card = f
            .app
            .hold
            .view(&id)
            .and_then(|v| v.content)
            .and_then(|c| c.github_card)
            .expect("resolved github_card");
        assert_eq!(card.enrichment_status, "resolved");
        assert_eq!(card.head_sha.as_deref(), Some("abc123"));
        assert_eq!(card.pr_title.as_deref(), Some("Ship Phase 2"));

        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );

        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        let recorded_after = mock.recorded();
        let merge_put = recorded_after
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/enrich-org/enrich-repo/pulls/7/merge")
            .expect("expected forwarded merge PUT");
        let merge_body: serde_json::Value =
            serde_json::from_slice(&merge_put.body).expect("valid json merge body");
        assert_eq!(
            merge_body.get("sha").and_then(|v| v.as_str()),
            Some("abc123"),
            "forwarded REST merge must pin head sha even without notifier: {merge_body}"
        );
    }

    #[tokio::test]
    async fn hold_path_populates_github_login_visibility_and_strips_reason_header() {
        use std::os::unix::fs::PermissionsExt;

        let proxy_tok = "ghp_proxy_readonly_s4";
        let caller_tok = "ghp_caller_outbound_s4";
        let mock = Mock::start().await;

        let dir = Scratch::new("gh_s4_hold_path");
        let tok_path = dir.path().join("github-readonly-token");
        std::fs::write(&tok_path, format!("{proxy_tok}\n")).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );

        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("phase3_s4_hold_path", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let mut req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/s4-org/s4-private/pulls/42/merge",
            )
            .header("content-type", "application/json")
            .header("x-sentinel-reason", "Fix retry backoff")
            .body(Body::from(r#"{"commit_title":"Merge PR #42"}"#))
            .unwrap();
        req.headers_mut().insert(
            "authorization",
            format!("Bearer {caller_tok}").parse().unwrap(),
        );

        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        let now = time::OffsetDateTime::now_utc();
        until(
            "GateEvent enriched with github_login and visibility",
            || {
                store
                    .get_event(&id, now)
                    .is_ok_and(|ev| ev.github_login.is_some() && ev.visibility.is_some())
            },
        )
        .await;

        let ev = store.get_event(&id, now).unwrap();
        assert_eq!(ev.risk, sentinel_gate_core::RiskLevel::Orange);
        assert_eq!(ev.action, "合併 PR #42");
        assert_eq!(ev.target, "s4-org/s4-private");
        assert_eq!(ev.title, "S4 Private PR");
        assert!(
            !ev.title
                .contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "pinned merge card must not display unpinned SHA badge: {}",
            ev.title
        );
        assert_eq!(ev.reason, "Fix retry backoff");
        assert_eq!(ev.visibility.as_deref(), Some("private"));
        assert_eq!(ev.github_login.as_deref(), Some("demo-actor-login"));
        assert_eq!(
            ev.raw_action.as_deref(),
            Some("PUT /repos/s4-org/s4-private/pulls/42/merge")
        );

        // S3 check on live requests recorded by mock upstream
        let recorded_pre = mock.recorded();
        let user_req = recorded_pre
            .iter()
            .find(|r| r.method == "GET" && r.uri == "/user")
            .expect("GET /user lookup");
        let user_auth = user_req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        assert_eq!(user_auth.as_deref(), Some("Bearer ghp_caller_outbound_s4"));

        let pr_req = recorded_pre
            .iter()
            .find(|r| r.method == "GET" && r.uri == "/repos/s4-org/s4-private/pulls/42")
            .expect("PR enrichment GET");
        let pr_auth = pr_req
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        assert_eq!(pr_auth.as_deref(), Some("Bearer ghp_proxy_readonly_s4"));

        // S1 upstream-echo check: approve and confirm x-sentinel-reason is NOT forwarded upstream
        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );
        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        let recorded_after = mock.recorded();
        let merge_put = recorded_after
            .iter()
            .find(|r| r.method == "PUT" && r.uri == "/repos/s4-org/s4-private/pulls/42/merge")
            .expect("forwarded merge PUT");
        assert!(
            merge_put
                .headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("x-sentinel-reason")),
            "x-sentinel-reason must be stripped before forwarding upstream"
        );
    }

    #[tokio::test]
    async fn percent_encoded_zh_tw_sentinel_reason_round_trip() {
        let mock = Mock::start().await;
        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues"]
decision = "hold"
"#
        );

        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("zh_tw_reason_round_trip", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        // Exact output of deploy/agy/gh-gate encode_sentinel_reason() for:
        // "修復 CI 逾時：支援 UTF-8 繁體中文（100% 通過）"
        let encoded_reason = "%E4%BF%AE%E5%BE%A9 CI %E9%80%BE%E6%99%82%EF%BC%9A%E6%94%AF%E6%8F%B4 UTF-8 %E7%B9%81%E9%AB%94%E4%B8%AD%E6%96%87%EF%BC%88100%25 %E9%80%9A%E9%81%8E%EF%BC%89";
        let expected_reason = "修復 CI 逾時：支援 UTF-8 繁體中文（100% 通過）";

        let req = f
            .builder(&f.key, "POST", "/github/repos/zh-org/zh-repo/issues")
            .header("content-type", "application/json")
            .header("x-sentinel-reason", encoded_reason)
            .body(Body::from(r#"{"title":"UTF-8 reason e2e"}"#))
            .unwrap();

        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
        let id = accepted["request_id"].as_str().unwrap().to_string();

        let now = time::OffsetDateTime::now_utc();
        let ev = store.get_event(&id, now).expect("held GateEvent stored");
        assert_eq!(ev.reason, expected_reason);

        // Approve and verify x-sentinel-reason is stripped before forwarding upstream.
        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            ApproveResult::Success
        );
        until("completed audit record", || {
            audit_records(&f)
                .iter()
                .any(|r| r["request_id"] == id && r["transition"] == "completed")
        })
        .await;

        let recorded = mock.recorded();
        let issue_post = recorded
            .iter()
            .find(|r| r.method == "POST" && r.uri == "/repos/zh-org/zh-repo/issues")
            .expect("forwarded issue POST");
        assert!(
            issue_post
                .headers
                .iter()
                .all(|(k, _)| !k.eq_ignore_ascii_case("x-sentinel-reason")),
            "x-sentinel-reason must be stripped before forwarding upstream"
        );
    }

    #[tokio::test]
    async fn patch_and_post_hold_cards_both_populate_github_login() {
        use std::os::unix::fs::PermissionsExt;

        let proxy_tok = "ghp_proxy_readonly_patch_241";
        let patch_tok = "ghp_caller_patch_cold_241";
        let post_tok = "ghp_caller_post_cold_241";
        let mock = Mock::start().await;

        let dir = Scratch::new("gh_241_patch_identity");
        let tok_path = dir.path().join("github-readonly-token");
        std::fs::write(&tok_path, format!("{proxy_tok}\n")).unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PATCH"]
path_patterns = ["/repos/*/*/pulls/*", "/repos/*/*/issues/*"]
decision = "hold"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues/*/comments"]
decision = "hold"
"#,
            tok_path.display()
        );

        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("phase3_241_patch_identity", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        // 1. Cold-cache PATCH PR
        let mut patch_pr_req = f
            .builder(&f.key, "PATCH", "/github/repos/s4-org/s4-private/pulls/42")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"title":"Updated PR title"}"#))
            .unwrap();
        patch_pr_req.headers_mut().insert(
            "authorization",
            format!("Bearer {patch_tok}").parse().unwrap(),
        );
        let (p, b) = f.send(patch_pr_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let patch_pr_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        // 2. Cold-cache POST issue comment
        let mut post_req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/s4-org/s4-private/issues/7/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello"}"#))
            .unwrap();
        post_req.headers_mut().insert(
            "authorization",
            format!("Bearer {post_tok}").parse().unwrap(),
        );
        let (p, b) = f.send(post_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let post_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let now = time::OffsetDateTime::now_utc();
        until(
            "PATCH PR and POST comment enriched with github_login",
            || {
                let patch_ok = store
                    .get_event(&patch_pr_id, now)
                    .is_ok_and(|ev| ev.github_login.is_some() && ev.visibility.is_some());
                let post_ok = store
                    .get_event(&post_id, now)
                    .is_ok_and(|ev| ev.github_login.is_some());
                patch_ok && post_ok
            },
        )
        .await;

        let patch_ev = store.get_event(&patch_pr_id, now).unwrap();
        assert_eq!(patch_ev.action, "改 PR #42");
        assert_eq!(patch_ev.visibility.as_deref(), Some("private"));
        assert_eq!(patch_ev.github_login.as_deref(), Some("demo-actor-login"));
        assert_eq!(
            patch_ev.raw_action.as_deref(),
            Some("PATCH /repos/s4-org/s4-private/pulls/42")
        );

        let post_ev = store.get_event(&post_id, now).unwrap();
        assert_eq!(post_ev.action, "開 issue #7 評論");
        assert_eq!(post_ev.github_login.as_deref(), Some("demo-actor-login"));
        assert_eq!(
            post_ev.raw_action.as_deref(),
            Some("POST /repos/s4-org/s4-private/issues/7/comments")
        );

        // 3. Warm-cache PATCH issue: github_login must be present immediately upon publish
        let mut patch_issue_req = f
            .builder(&f.key, "PATCH", "/github/repos/s4-org/s4-private/issues/7")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"state":"closed"}"#))
            .unwrap();
        patch_issue_req.headers_mut().insert(
            "authorization",
            format!("Bearer {patch_tok}").parse().unwrap(),
        );
        let (p, b) = f.send(patch_issue_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let patch_issue_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let immediate = store.get_event(&patch_issue_id, now).unwrap();
        assert_eq!(
            immediate.github_login.as_deref(),
            Some("demo-actor-login"),
            "warm-cache PATCH must carry github_login on initial publish"
        );
        assert_eq!(immediate.action, "關閉 issue #7");
    }

    #[tokio::test]
    async fn merge_and_non_merge_events_set_expected_risk_level() {
        let mock = Mock::start().await;
        let port = mock.up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST", "DELETE"]
path_patterns = ["/repos/*/*/pulls/*/merge", "/repos/*/*/merges", "/graphql", "/repos/*/*/issues", "/repos/*/*/issues/*", "/repos/*/*/issues/*/comments"]
decision = "hold"
"#
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("merge_risk_levels", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let cases: Vec<(&str, &str, &'static [u8], sentinel_gate_core::RiskLevel)> = vec![
            (
                "PUT",
                "/github/repos/org/repo/pulls/42/merge",
                br#"{"commit_title":"Merge PR #42"}"#,
                sentinel_gate_core::RiskLevel::Orange,
            ),
            (
                "PUT",
                "/github/repos/org/repo/pulls/1/merge;x=1",
                br#"{"commit_title":"Merge PR #1"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "PUT",
                "/github/repos/org/repo/pulls/1/merge;x=1/",
                br#"{"commit_title":"Merge PR #1"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/repos/org/repo/merges",
                br#"{"base":"main","head":"feat"}"#,
                sentinel_gate_core::RiskLevel::Orange,
            ),
            (
                "POST",
                "/github/repos/org/repo/merges;x=1/",
                br#"{"base":"main","head":"feat"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/graphql",
                br#"{"query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#,
                sentinel_gate_core::RiskLevel::Orange,
            ),
            (
                "POST",
                "/github/graphql;v=1",
                br#"{"query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/graphql",
                br#"{"query":"query { viewer { login } }","query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/graphql",
                br#"{"query":"mutation M { mergePullRequest(input: {pullRequestId: \"PR_1\"}) { clientMutationId } }","query":"query { viewer { login } }"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "DELETE",
                "/github/repos/org/repo/issues/7",
                b"",
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/repos/org/repo/issues",
                br#"{"title":"New issue"}"#,
                sentinel_gate_core::RiskLevel::None,
            ),
            (
                "POST",
                "/github/repos/org/repo/issues;x=1",
                br#"{"title":"New issue"}"#,
                sentinel_gate_core::RiskLevel::Red,
            ),
            (
                "POST",
                "/github/repos/org/repo/issues/1/comments",
                br#"{"body":"hi"}"#,
                sentinel_gate_core::RiskLevel::None,
            ),
        ];

        let now = time::OffsetDateTime::now_utc();
        for (method, path, body, expected_risk) in cases {
            let req = f
                .builder(&f.key, method, path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202, "{method} {path}");
            let accepted: serde_json::Value = serde_json::from_slice(&b).unwrap();
            let id = accepted["request_id"].as_str().unwrap().to_string();
            let ev = store.get_event(&id, now).expect("gate event stored");
            assert_eq!(ev.risk, expected_risk, "{method} {path}");
            // CardDisplay carries no risk/tier field; clients render directly from the
            // wire-serialized GateEvent.risk value. Pin the serialized field here too.
            let wire_ev = serde_json::to_value(&ev).expect("serialize GateEvent");
            let expected_wire_risk =
                serde_json::to_value(expected_risk).expect("serialize RiskLevel");
            assert_eq!(
                wire_ev["risk"], expected_wire_risk,
                "wire GateEvent.risk for {method} {path}"
            );
            let _ = f.app.hold.deny(&id, "test-cleanup");
        }
    }
}

#[tokio::test]
async fn identity_cap_refusal_emits_audit_and_notifies_owner() {
    let mock = Mock::start().await;
    let n = MockNotifier::new(false);
    let mut o = Opts::default();
    o.limits.max_per_identity = 1;
    o.limits.max_total = 4;
    o.notifier = Some(Arc::clone(&n));
    let t = Ht::with("cap-notify", &mock.up, o).await;
    let _a1 = t.spawn(t.post("/discord/hold/ok", r#"{"n":1}"#));
    t.held(1).await;
    let calls_before = n.calls.lock().unwrap().len();
    let secret = "SUPER_SECRET_CAP_PAYLOAD_XYZ";
    let body = format!(r#"{{"secret":"{secret}"}}"#);

    let (p, b) = t.send(t.post("/discord/hold/ok", &body)).await.unwrap();
    assert_eq!(
        (p.status.as_u16(), decision(&p), code(&b)),
        (503, "unavailable".into(), "identity_cap".into())
    );

    // Wait briefly for the spawned owner notification task to run.
    let mut notified = false;
    for _ in 0..50 {
        let calls = n.calls.lock().unwrap();
        if calls.len() > calls_before {
            let (req_id, text, url) = calls.last().unwrap();
            assert!(text.contains("identity_cap"), "unexpected text: {text}");
            assert!(!text.contains(secret), "secret leaked in notifier text");
            assert!(!req_id.contains(secret), "secret leaked in notifier id");
            assert!(!url.contains(secret), "secret leaked in notifier url");
            let summaries = n.summaries.lock().unwrap();
            let (method, host, path) = summaries.last().unwrap();
            assert!(!method.contains(secret) && !host.contains(secret) && !path.contains(secret));
            let with_buttons = n.with_buttons.lock().unwrap();
            assert_eq!(with_buttons.last(), Some(&false));
            notified = true;
            break;
        }
        drop(calls);
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        notified,
        "expected owner-visible notification on identity_cap refusal"
    );

    // Verify stderr log helper contains no payload/secret.
    let log_line =
        crate::passthrough::format_identity_cap_log("muse-pilot", "discord", "POST", "/hold/ok");
    assert!(log_line.contains("identity_cap_denied"));
    assert!(!log_line.contains(secret));
    assert!(!log_line.contains(SENTINEL));

    // A second rapid cap denial from the same identity must still audit, but coalesce the notification.
    let (p2, b2) = t.send(t.post("/discord/hold/ok", &body)).await.unwrap();
    assert_eq!(
        (p2.status.as_u16(), decision(&p2), code(&b2)),
        (503, "unavailable".into(), "identity_cap".into())
    );
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        n.calls.lock().unwrap().len(),
        calls_before + 1,
        "rapid duplicate identity_cap notifications must be coalesced"
    );

    // Audit log must contain a deny/identity_cap/503 record for BOTH rejected requests.
    let lines = t.lines();
    let cap_denies = lines
        .iter()
        .filter(|v| v["decision"] == "deny" && v["code"] == "identity_cap" && v["status"] == 503)
        .count();
    assert_eq!(
        cap_denies, 2,
        "expected 2 deny/identity_cap audit records in: {lines:?}"
    );
}

#[tokio::test]
async fn preemption_emits_410_preempted_audit_for_evicted_victim() {
    let mock = Mock::start().await;
    let mut o = Opts::default();
    o.limits.max_per_identity = 1;
    o.limits.max_total = 4;
    o.tail = r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PUT"]
decision = "hold"
path_patterns = ["/repos/*/*/pulls/*/merge"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["DELETE"]
decision = "hold"
path_patterns = ["/repos/*/*/issues/*"]
"#
    .into();
    let t = Ht::with("preempt-audit", &mock.up, o).await;
    // Lower-tier (Orange under #461 seeded defaults) pending merge hold occupies the single slot for muse-pilot.
    let merge_body = r#"{"commit_title":"merge"}"#;
    let victim_req = t
        .builder(&t.key, "PUT", "/discord/repos/org/repo/pulls/42/merge")
        .header("content-type", "application/json")
        .header("content-length", merge_body.len())
        .body(Body::from(merge_body))
        .unwrap();
    let victim_task = t.spawn(victim_req);
    t.held(1).await;

    // Higher-tier (Red under #461 seeded defaults) delete request preempts the older Orange hold.
    let delete_req = t
        .builder(&t.key, "DELETE", "/discord/repos/org/repo/issues/7")
        .header("content-type", "application/json")
        .body(Body::empty())
        .unwrap();
    let red_task = t.spawn(delete_req);

    // Victim must complete with 410 expired and emit transition=expired, code=preempted, status=410.
    let (vp, vb) = victim_task.await.unwrap().unwrap();
    assert_eq!((vp.status.as_u16(), code(&vb)), (410, "expired".into()));
    let lines = t.lines();
    assert!(
        lines.iter().any(|v| {
            v["transition"] == "expired" && v["code"] == "preempted" && v["status"] == 410
        }),
        "expected expired/preempted/410 audit record in: {lines:?}"
    );
    let _ = t.app.hold.drop_all();
    let _ = red_task.await;
}

mod autopilot_production_path_tests {
    use super::*;
    use crate::test_support::start_upstream;

    fn autopilot_opts(max_tier: &str, async_mode: bool) -> Opts {
        let mut o = Opts::default();
        if async_mode {
            o.route_extra = "hold_mode = \"async\"".to_string();
        }
        o.extra = format!("[autopilot]\nmax_tier = \"{max_tier}\"\npending_window_secs = 10\n");
        o.tail = r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues/*/comments"]
autopilot_tiers = ["green"]
"#
        .to_string();
        o
    }

    #[tokio::test]
    async fn production_path_blocking_and_async_green_auto_approve() {
        for async_mode in [false, true] {
            let up = start_upstream().await;
            let ht = Ht::with(
                if async_mode {
                    "ap-prod-async"
                } else {
                    "ap-prod-block"
                },
                &up,
                autopilot_opts("green", async_mode),
            )
            .await;

            let req = ht
                .builder(&ht.key, "POST", "/discord/repos/org/repo/issues/1/comments")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"hello routine comment"}"#))
                .unwrap();

            crate::autopilot::set_test_pending_window(Some(Duration::from_millis(25)));
            let resp = crate::passthrough::handle_inner(Arc::clone(&ht.app), req, None)
                .await
                .unwrap();
            crate::autopilot::set_test_pending_window(None);

            if async_mode {
                assert_eq!(resp.status(), StatusCode::ACCEPTED);
                let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
                while up.hits.load(std::sync::atomic::Ordering::SeqCst) == 0
                    && tokio::time::Instant::now() < deadline
                {
                    tokio::time::sleep(Duration::from_millis(15)).await;
                }
                assert_eq!(
                    up.hits.load(std::sync::atomic::Ordering::SeqCst),
                    1,
                    "async autopilot must forward once"
                );
            } else {
                assert_eq!(resp.status(), StatusCode::OK);
                assert_eq!(
                    up.hits.load(std::sync::atomic::Ordering::SeqCst),
                    1,
                    "blocking autopilot must forward once"
                );
            }

            let raw = String::from_utf8(ht.audit.lock().unwrap().clone()).unwrap();
            assert!(
                raw.contains(r#""approver":"autopilot""#),
                "async_mode={async_mode}: expected autopilot approver in audit: {raw}"
            );
            assert!(
                raw.contains(r#""owner_presence_verified":false"#),
                "async_mode={async_mode}: expected owner_presence_verified=false in audit: {raw}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_path_blocking_and_async_claim_start_rejects_stale_generation() {
        for async_mode in [false, true] {
            let up = start_upstream().await;
            let ht = Ht::with(
                if async_mode {
                    "ap-stale-async"
                } else {
                    "ap-stale-block"
                },
                &up,
                autopilot_opts("green", async_mode),
            )
            .await;

            let gate = crate::passthrough::pause::Gate::new();
            ht.app.pause.set_in_claim(Arc::clone(&gate));

            let req = ht
                .builder(&ht.key, "POST", "/discord/repos/org/repo/issues/1/comments")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"hello routine comment"}"#))
                .unwrap();

            let handler = tokio::spawn({
                let app = Arc::clone(&ht.app);
                async move {
                    crate::autopilot::set_test_pending_window(Some(Duration::from_millis(20)));
                    let resp = crate::passthrough::handle_inner(app, req, None).await;
                    crate::autopilot::set_test_pending_window(None);
                    resp
                }
            });

            // Wait until autopilot won approval and entered HeldBody::claim_start.
            tokio::time::timeout(Duration::from_secs(3), gate.arrived())
                .await
                .expect("handler must reach claim_start");

            // Flip kill switch (max_tier = "off", generation bump 1 -> 2) inside claim_start.
            let old_text = std::fs::read_to_string(&ht.policy).unwrap();
            let new_text = old_text.replace("max_tier = \"green\"", "max_tier = \"off\"");
            std::fs::write(&ht.policy, new_text).unwrap();
            gate.release();

            let resp = handler.await.unwrap().unwrap();
            if async_mode {
                assert_eq!(resp.status(), StatusCode::ACCEPTED);
                ht.app.async_tasks.idle().await;
            } else {
                assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
            }
            let raw = String::from_utf8(ht.audit.lock().unwrap().clone()).unwrap();
            assert!(
                raw.contains(r#""transition":"dropped_on_reload""#),
                "async_mode={async_mode}: stale generation in claim_start must record dropped_on_reload: {raw}"
            );
            assert!(
                !raw.contains(r#""transition":"forward_started""#),
                "async_mode={async_mode}: stale generation in claim_start must never record forward_started: {raw}"
            );
            assert!(
                raw.contains(r#""decision_source":"autopilot_cancelled""#),
                "async_mode={async_mode}: stale generation in claim_start must emit autopilot_cancelled audit: {raw}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_path_audit_write_failure_keeps_hold_and_zero_upstream_hits() {
        let up = start_upstream().await;
        let sw = Switch::default();
        let mut o = autopilot_opts("green", false);
        o.sink = Some(sw.clone());
        let ht = Ht::with("ap-audit-fail", &up, o).await;

        let req = ht
            .builder(&ht.key, "POST", "/discord/repos/org/repo/issues/1/comments")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello routine comment"}"#))
            .unwrap();

        let handler = tokio::spawn({
            let app = Arc::clone(&ht.app);
            async move {
                crate::autopilot::set_test_pending_window(Some(Duration::from_millis(80)));
                let resp = crate::passthrough::handle_inner(app, req, None).await;
                crate::autopilot::set_test_pending_window(None);
                resp
            }
        });

        // Wait until the request is admitted into manual hold (held audit succeeded).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let held_id = loop {
            if let Some(p) = ht.app.hold.list().into_iter().next() {
                break p.id;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "request was not admitted into hold"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        // Fail the audit sink before autopilot's pending window expires.
        sw.fail_all.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(160)).await;

        // Zero upstream hits and entry MUST remain pending in manual hold!
        assert_eq!(
            up.hits.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "audit write failure must result in zero upstream hits"
        );
        assert!(
            ht.app.hold.list().iter().any(|e| e.id == held_id),
            "entry must remain pending in manual hold on gating audit write failure"
        );

        // Owner can still manually deny it after sink recovers.
        sw.fail_all.store(false, Ordering::SeqCst);
        assert_eq!(
            ht.app.hold.deny(&held_id, "owner"),
            crate::hold::DenyResult::Denied
        );
        let resp = handler.await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::LOCKED);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_path_apns_card_sync_approved_preserves_title_and_audit_fail_stays_pending()
    {
        fn make_store() -> sentinel_gate_core::GateStore {
            sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
                rp_id: "gate.example.test".to_string(),
                rp_name: "Sentinel".to_string(),
                expected_origin: "https://gate.example.test".to_string(),
                apple_app_id: "TEAM.com.example.sentinel".to_string(),
                server_public_key_b64: None,
                protocol_version: "1".to_string(),
                production_mode: true,
                require_passkey_session: false,
                owner_identities: Vec::new(),
            })
        }

        // Case 1: Autopilot approve transitions GateEvent Pending -> Approved,
        // includes "已由 autopilot 放行", and preserves original title.
        let up = start_upstream().await;
        let mut ht = Ht::with("ap-card-sync-ok", &up, autopilot_opts("green", false)).await;
        let store = make_store();
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut ht.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let req = ht
            .builder(&ht.key, "POST", "/discord/repos/org/repo/issues/1/comments")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello routine comment"}"#))
            .unwrap();

        let handler = tokio::spawn({
            let app = Arc::clone(&ht.app);
            async move {
                crate::autopilot::set_test_pending_window(Some(Duration::from_millis(60)));
                let resp = crate::passthrough::handle_inner(app, req, None).await;
                crate::autopilot::set_test_pending_window(None);
                resp
            }
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let held_id = loop {
            if let Some(p) = ht.app.hold.list().into_iter().next() {
                break p.id;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "request was not admitted into hold"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };
        let now = time::OffsetDateTime::now_utc();
        let initial_ev = store
            .get_event(&held_id, now)
            .expect("GateEvent must be published");
        assert_eq!(initial_ev.status, sentinel_gate_core::EventStatus::Pending);
        let ap_deadline = initial_ev.autopilot_deadline_at.as_deref().expect(
            "Green hold entering Autopilot pending window must carry autopilot_deadline_at",
        );
        sentinel_gate_core::parse_rfc3339(ap_deadline)
            .expect("autopilot_deadline_at must be valid RFC 3339");
        let original_title = if initial_ev.title.trim().is_empty() {
            let t = "Issue #1 comment".to_string();
            assert!(store.update_event_display_metadata(&held_id, Some(t.clone()), None, None));
            t
        } else {
            initial_ev.title.clone()
        };

        let resp = handler.await.unwrap().unwrap();
        assert_eq!(resp.status(), StatusCode::OK);

        let updated_ev = store
            .get_event(&held_id, time::OffsetDateTime::now_utc())
            .expect("GateEvent must still exist");
        assert_eq!(updated_ev.status, sentinel_gate_core::EventStatus::Approved);
        assert!(
            updated_ev.autopilot_deadline_at.is_none(),
            "autopilot_deadline_at must be cleared once resolved"
        );
        assert!(
            updated_ev.title.contains("已由 autopilot 放行"),
            "title must carry autopilot marker: {:?}",
            updated_ev.title
        );
        assert!(
            updated_ev.title.contains(&original_title),
            "original title {:?} must be preserved in {:?}",
            original_title,
            updated_ev.title
        );

        // Case 2: Audit write failure keeps GateEvent Pending and forwards zero bytes.
        let up2 = start_upstream().await;
        let sw = Switch::default();
        let mut o2 = autopilot_opts("green", false);
        o2.sink = Some(sw.clone());
        let mut ht2 = Ht::with("ap-card-sync-fail", &up2, o2).await;
        let store2 = make_store();
        let apns2 =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut ht2.app, store2.clone())
                .expect("attach GateStore");
        apns2.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let req2 = ht2
            .builder(
                &ht2.key,
                "POST",
                "/discord/repos/org/repo/issues/1/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello routine comment"}"#))
            .unwrap();

        let handler2 = tokio::spawn({
            let app = Arc::clone(&ht2.app);
            async move {
                crate::autopilot::set_test_pending_window(Some(Duration::from_millis(80)));
                let resp = crate::passthrough::handle_inner(app, req2, None).await;
                crate::autopilot::set_test_pending_window(None);
                resp
            }
        });

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        let held_id2 = loop {
            if let Some(p) = ht2.app.hold.list().into_iter().next() {
                break p.id;
            }
            assert!(
                tokio::time::Instant::now() < deadline2,
                "request was not admitted into hold"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        sw.fail_all.store(true, Ordering::SeqCst);
        tokio::time::sleep(Duration::from_millis(160)).await;

        assert_eq!(up2.hits.load(Ordering::SeqCst), 0);
        let ev2 = store2
            .get_event(&held_id2, time::OffsetDateTime::now_utc())
            .expect("GateEvent must still exist");
        assert_eq!(
            ev2.status,
            sentinel_gate_core::EventStatus::Pending,
            "card must stay Pending when autopilot gating audit write fails"
        );
        assert!(!ev2.title.contains("已由 autopilot 放行"));

        sw.fail_all.store(false, Ordering::SeqCst);
        assert_eq!(
            ht2.app.hold.deny(&held_id2, "owner"),
            crate::hold::DenyResult::Denied
        );
        let resp2 = handler2.await.unwrap().unwrap();
        assert_eq!(resp2.status(), StatusCode::LOCKED);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn per_caller_identity_spoof_rejected_agy_green_other_orange() {
        let up = start_upstream().await;
        let agy_key = caller_key();
        let agy_sha = sha256_hex(&agy_key);

        let mut o = Opts::default();
        o.extra = "[autopilot]\nmax_tier = \"green\"\npending_window_secs = 10\n".to_string();
        o.tail = format!(
            r#"
[[identity]]
name = "agy"
caller_key_sha256 = "{agy_sha}"

[[grant]]
identity = "agy"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
autopilot_tiers = ["green"]

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
"#
        );
        let ht = Ht::with("ap-per-caller-id-e2e", &up, o).await;

        // 1. Spoof attempt: literal "agy" in headers, query, body, and fake caller key
        //    WITHOUT a bound credential must be rejected with zero Autopilot approval.
        let spoof_req = Request::builder()
            .method("POST")
            .uri("/discord/repos/org/repo/issues?caller=agy&identity=agy")
            .header("host", AUTH)
            .header("content-type", "application/json")
            .header("x-caller-key", "agy")
            .header("x-caller", "agy")
            .header("x-identity", "agy")
            .body(Body::from(
                r#"{"title":"spoof agy","caller":"agy","identity":"agy"}"#,
            ))
            .unwrap();
        let spoof_resp = crate::passthrough::handle_inner(Arc::clone(&ht.app), spoof_req, None)
            .await
            .unwrap();
        assert!(
            matches!(
                spoof_resp.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "spoofed agy without bound credential must be rejected, got {}",
            spoof_resp.status()
        );
        assert_eq!(up.hits.load(Ordering::SeqCst), 0);
        let audit_after_spoof = String::from_utf8(ht.audit.lock().unwrap().clone()).unwrap();
        assert!(
            !audit_after_spoof.contains(r#""approver":"autopilot""#),
            "spoofed request must not receive autopilot approval: {audit_after_spoof}"
        );

        // 2. Bound `agy` credential performing the daily issue create: Green -> auto-approved.
        let agy_req = ht
            .builder(&agy_key, "POST", "/discord/repos/org/repo/issues")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"title":"legit agy issue"}"#))
            .unwrap();
        crate::autopilot::set_test_pending_window(Some(Duration::from_millis(25)));
        let agy_resp = crate::passthrough::handle_inner(Arc::clone(&ht.app), agy_req, None)
            .await
            .unwrap();
        crate::autopilot::set_test_pending_window(None);
        assert_eq!(agy_resp.status(), StatusCode::OK);
        assert_eq!(up.hits.load(Ordering::SeqCst), 1);
        let audit_after_agy = String::from_utf8(ht.audit.lock().unwrap().clone()).unwrap();
        assert!(
            audit_after_agy.contains(r#""identity":"agy""#),
            "bound agy credential must yield exact identity agy: {audit_after_agy}"
        );
        assert!(
            audit_after_agy.contains(r#""approver":"autopilot""#),
            "bound agy daily action must be auto-approved under green: {audit_after_agy}"
        );
        assert!(
            audit_after_agy.contains(r#""classifier_version":"override_pref_v1""#),
            "audit must record bumped classifier_version: {audit_after_agy}"
        );

        // 3. Different valid bound identity (`muse-pilot`, whose grant has no autopilot_tiers)
        //    performing the exact same daily action (even carrying spoofed "agy" in headers/body)
        //    must stay held and must NOT borrow `agy`'s autopilot grant.
        let other_req = ht
            .builder(&ht.key, "POST", "/discord/repos/org/repo/issues")
            .header("content-type", "application/json")
            .header("x-caller", "agy")
            .header("x-identity", "agy")
            .body(Body::from(
                r#"{"title":"other caller issue","caller":"agy","identity":"agy"}"#,
            ))
            .unwrap();
        crate::autopilot::set_test_pending_window(Some(Duration::from_millis(25)));
        let other_task = tokio::spawn({
            let app = Arc::clone(&ht.app);
            async move { crate::passthrough::handle_inner(app, other_req, None).await }
        });
        let held_id = {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            loop {
                if let Some(item) = ht.app.hold.list().into_iter().next() {
                    break item.id;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "muse-pilot request was not admitted into hold"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        // Wait well past the 25ms pending window: must NOT auto-approve or forward.
        tokio::time::sleep(Duration::from_millis(100)).await;
        crate::autopilot::set_test_pending_window(None);
        assert_eq!(
            up.hits.load(Ordering::SeqCst),
            1,
            "non-agy daily action must stay held (Orange) and never auto-forward under green"
        );
        assert_eq!(
            ht.app.hold.deny(&held_id, "owner"),
            crate::hold::DenyResult::Denied
        );
        let other_resp = other_task.await.unwrap().unwrap();
        assert_eq!(other_resp.status(), StatusCode::LOCKED);
        let audit_after_other = String::from_utf8(ht.audit.lock().unwrap().clone()).unwrap();
        assert!(
            audit_after_other.contains(r#""identity":"muse-pilot""#),
            "audit must record bound identity muse-pilot: {audit_after_other}"
        );
        assert_eq!(
            audit_after_other
                .matches(r#""decision_source":"autopilot""#)
                .count(),
            1,
            "only the bound agy request may emit decision_source=autopilot: {audit_after_other}"
        );
        assert_eq!(
            audit_after_other
                .matches(r#""transition":"approved","approver":"autopilot""#)
                .count(),
            1,
            "only the bound agy request may transition to approved by autopilot: {audit_after_other}"
        );
        assert!(
            !audit_after_other
                .lines()
                .filter(|l| l.contains(&held_id))
                .any(|l| l.contains("autopilot")),
            "muse-pilot held_id must never appear on an autopilot audit line: {audit_after_other}"
        );
    }

    #[tokio::test]
    async fn merge_card_gate_event_shows_unpinned_sha_badge_only_for_unpinned_merges() {
        let mock = Mock::start().await;
        let port = mock.up.addr.port();
        // No enrichment_token_file configured -> merge cards are unpinned passthrough.
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = ["/repos/*/*/pulls/*/merge", "/repos/*/*/issues/*/comments"]
decision = "hold"
"#
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("unpinned_merge_badge", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));

        // 1. Unpinned merge card (no_credential) -> GateEvent.title carries explicit badge
        let merge_req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(merge_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let merge_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Wait for background unauthenticated enrichment to finish so assertion is race-free (B11 F2).
        until("unpinned merge card enriched", || {
            f.app
                .hold
                .view(&merge_id)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.enrichment_status != "no_credential")
        })
        .await;
        let now = time::OffsetDateTime::now_utc();
        let merge_ev = store.get_event(&merge_id, now).unwrap();
        assert_eq!(merge_ev.action, "合併 PR #7");
        assert!(
            merge_ev
                .title
                .ends_with(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "unpinned merge card must carry unpinned SHA badge: {}",
            merge_ev.title
        );

        // 2. Non-merge card on the same route (no enrichment credential) -> NO unpinned badge
        let comment_req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/enrich-org/enrich-repo/issues/7/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello"}"#))
            .unwrap();
        let (p2, b2) = f.send(comment_req).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);
        let comment_id = serde_json::from_slice::<serde_json::Value>(&b2).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        until("non-merge card enriched", || {
            f.app
                .hold
                .view(&comment_id)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.enrichment_status != "no_credential")
        })
        .await;
        let comment_ev = store.get_event(&comment_id, now).unwrap();
        assert!(
            !comment_ev
                .title
                .contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "non-merge card must not display unpinned SHA badge: {}",
            comment_ev.title
        );
    }

    #[tokio::test]
    async fn reload_removing_enrichment_token_file_clears_stale_token_and_agrees_with_enforcement()
    {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("reload_rm_enrichment_tok");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_reload_test_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("reload_rm_enrichment", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));

        // Reload policy removing `enrichment_token_file` from the route.
        let orig_policy = std::fs::read_to_string(&f.policy).unwrap();
        let reloaded_policy: String = orig_policy
            .lines()
            .filter(|line| !line.trim_start().starts_with("enrichment_token_file"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        std::fs::write(&f.policy, &reloaded_policy).unwrap();
        f.app.reload_tick();

        // Verify stale token is cleared and route has no enrichment credential.
        let reloaded_route = f
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();
        assert!(reloaded_route.enrichment_token_file.is_none());
        assert!(f.app.enrichment_token_for_route(&reloaded_route).is_none());

        // Send a merge request after reload -> card must stay unpinned and display the badge.
        let merge_req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(merge_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let merge_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        // Wait for background unauthenticated enrichment (B11 F2): it must NOT use any stale token,
        // resolves the public PR title via unauthenticated GET, and preserves the unpinned SHA badge.
        until("post-reload unauth enrichment finished", || {
            f.app
                .hold
                .view(&merge_id)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.enrichment_status != "no_credential")
        })
        .await;
        for rec in mock
            .recorded()
            .into_iter()
            .filter(|r| r.uri.starts_with("/repos/"))
        {
            assert!(
                !rec.headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
                "post-reload enrichment GET {} must NOT carry stale token",
                rec.uri
            );
        }
        let now = time::OffsetDateTime::now_utc();
        let ev = store.get_event(&merge_id, now).unwrap();
        assert!(
            ev.title
                .ends_with(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "post-reload unpinned merge card must carry unpinned SHA badge: {}",
            ev.title
        );
        assert!(
            ev.title.contains(" · "),
            "post-reload unauth enrichment should include public PR title + badge: {}",
            ev.title
        );

        let view = f.app.hold.view(&merge_id).expect("pending hold view");
        let card = view
            .content
            .expect("pending content")
            .github_card
            .expect("github card attached");
        assert!(card.head_sha.is_none());
        assert!(ap_core::github::merge_is_unpinned_passthrough(
            &reloaded_route,
            &card
        ));

        // Enforcement must agree: passthrough without injecting `sha`.
        let mut headers = http::HeaderMap::new();
        let body = bytes::Bytes::from_static(br#"{"merge_method":"squash"}"#);
        let out = super::hold_path::enforce_merge_head_sha(
            &f.app,
            &reloaded_route,
            Some(&card),
            &mut headers,
            body.clone(),
        )
        .await
        .expect("unpinned passthrough must succeed");
        assert_eq!(out, body);
    }

    #[tokio::test]
    async fn whitespace_head_sha_treated_as_unpinned_by_both_badge_and_enforcement() {
        let mock = Mock::start().await;
        let f = Ht::new("ws_head_sha_shared_pred", &mock.up).await;

        let route = ap_core::config::Route {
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
            enrichment_token_file: Some("/etc/ap/github-token".to_string()),
            upstream_auth: ap_core::config::UpstreamAuth::Passthrough,
        };
        let mut card =
            ap_core::github::classify_card_base("PUT", "/repos/org/demo/pulls/42/merge", None);
        card.head_sha = Some("   \t ".to_string());
        card.pr_title = Some("Whitespace SHA PR".to_string());

        assert!(ap_core::github::merge_is_unpinned_passthrough(
            &route, &card
        ));
        let title = crate::card_display::enriched_card_title(&route, &card).expect("title");
        assert!(
            title.contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "whitespace head_sha must display unpinned badge: {title}"
        );

        let mut headers = http::HeaderMap::new();
        let body = bytes::Bytes::from_static(br#"{"merge_method":"squash"}"#);
        let out = super::hold_path::enforce_merge_head_sha(
            &f.app,
            &route,
            Some(&card),
            &mut headers,
            body.clone(),
        )
        .await
        .expect("whitespace head_sha must pass through unpinned rather than failing closed");
        assert_eq!(out, body);
    }

    #[tokio::test]
    async fn pinned_display_metadata_update_never_leads_enforcement_card_storage() {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("b11_f3_order");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_order_test_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();
        let pinned_sha = "abc123";

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("b11_f3_order_hold", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));

        // Subscribe BEFORE sending the request so we observe the display update on the exact
        // broadcast tick it is published.
        let mut rx = store.subscribe();

        let merge_req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/enrich-org/enrich-repo/pulls/7/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(merge_req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let merge_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let observed_pinned = loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("timed out waiting for pinned display broadcast")
                .expect("broadcast channel closed");
            if ev.id == merge_id
                && !ev
                    .title
                    .contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE)
            {
                break ev;
            }
        };
        assert_eq!(observed_pinned.title, "Ship Phase 2");

        // IMMEDIATELY (no sleep/yield): the enforcement card in `app.hold` MUST already have
        // `head_sha == Some(pinned_sha)` so an instant approval cannot bypass `#435` pinning.
        let view = f.app.hold.view(&merge_id).expect("pending hold view");
        let card = view
            .content
            .expect("pending content")
            .github_card
            .expect("enriched github card must be stored");
        assert_eq!(card.head_sha.as_deref(), Some(pinned_sha));

        // Prove enforcement immediately pins `sha` in the forwarded body using that card.
        let route = f
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();
        let mut headers = http::HeaderMap::new();
        let body = bytes::Bytes::from_static(br#"{"merge_method":"squash"}"#);
        let pinned_bytes = super::hold_path::enforce_merge_head_sha(
            &f.app,
            &route,
            Some(&card),
            &mut headers,
            body,
        )
        .await
        .expect("pinned merge enforcement must succeed");
        let parsed: serde_json::Value = serde_json::from_slice(&pinned_bytes).unwrap();
        assert_eq!(parsed["sha"].as_str(), Some(pinned_sha));
    }

    #[tokio::test]
    async fn title_enrichment_populates_gate_event_for_merge_comment_review_and_label_481() {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("title481_ok");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_title481_proxy_readonly\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = [
    "/repos/*/*/pulls/*/merge",
    "/repos/*/*/issues/*/comments",
    "/repos/*/*/pulls/*/reviews",
    "/repos/*/*/issues/*/labels",
]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("title481_ok_hold", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) -> sentinel_gate_core::GateEvent {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return ev;
                }
            }
        }

        // 1. Merge PR -> displays PR title (no unpinned badge since head_sha resolved)
        let req = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/475/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let merge_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let merge_ev = wait_title(&mut rx, &merge_id, "Ship card title enrichment #481").await;
        assert_eq!(merge_ev.action, "合併 PR #475");
        assert_eq!(merge_ev.visibility.as_deref(), Some("private"));
        let _ = f.app.hold.deny(&merge_id, "test");

        // 2. Issue comment -> displays issue title
        let req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/475/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hello"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let comment_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let comment_ev = wait_title(&mut rx, &comment_id, "Issue 475: title enrichment").await;
        assert_eq!(comment_ev.action, "開 issue #475 評論");
        let _ = f.app.hold.deny(&comment_id, "test");

        // 3. PR review -> preserves APPROVE prefix + PR title
        let req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/pulls/475/reviews",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"event":"APPROVE","body":"LGTM"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let review_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let review_ev = wait_title(
            &mut rx,
            &review_id,
            "APPROVE · Ship card title enrichment #481",
        )
        .await;
        assert_eq!(review_ev.action, "開 PR #475 review");
        let _ = f.app.hold.deny(&review_id, "test");

        // 4. Issue labels -> displays issue title
        let req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/475/labels",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"labels":["p2"]}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let label_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let label_ev = wait_title(&mut rx, &label_id, "Issue 475: title enrichment").await;
        assert_eq!(label_ev.action, "貼 label p2 到 issue #475");
        let _ = f.app.hold.deny(&label_id, "test");

        // 5. Untrusted control/bidi/emoji title is sanitized cleanly
        let req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/476/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hi"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let untrusted_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let untrusted_ev = wait_title(&mut rx, &untrusted_id, "Untrusted title with ctrl 🚀").await;
        assert!(!untrusted_ev.title.contains('\n'));
        assert!(!untrusted_ev.title.contains('\u{202E}'));

        // Verify enrichment GETs used ONLY proxy-owned enrichment_token_file, never caller auth.
        let enrich_gets: Vec<_> = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri.starts_with("/repos/title481/"))
            .collect();
        assert!(!enrich_gets.is_empty());
        for rec in &enrich_gets {
            let auth = rec
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                .and_then(|(_, v)| std::str::from_utf8(v).ok());
            assert_eq!(
                auth,
                Some("Bearer ghp_title481_proxy_readonly"),
                "enrichment GET {} must use only proxy enrichment_token_file",
                rec.uri
            );
        }
    }

    #[tokio::test]
    async fn title_enrichment_graceful_fallback_on_404_500_malformed_json_and_timeout_481() {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("title481_fail");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_title481_fail_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = [
    "/repos/*/*/pulls/*/merge",
    "/repos/*/*/issues/*/comments",
]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("title481_fail_hold", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return;
                }
            }
        }

        // 1. 404 on merge PR -> hold succeeds (202), card honestly shows unavailable title + unpinned SHA badge
        let req = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/404/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_404_merge = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let expected_merge_fallback = format!(
            "{} · {}",
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
            crate::card_display::MERGE_UNPINNED_SHA_BADGE
        );
        wait_title(&mut rx, &id_404_merge, &expected_merge_fallback).await;
        let _ = f.app.hold.deny(&id_404_merge, "test");

        // 2. 404, 500, malformed JSON on issue comment -> hold succeeds (202), graceful fallback to 未取得標題
        for num in [404, 500, 502] {
            let req = f
                .builder(
                    &f.key,
                    "POST",
                    &format!("/github/repos/title481/demo/issues/{num}/comments"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"test"}"#))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                .as_str()
                .unwrap()
                .to_string();
            wait_title(&mut rx, &id, crate::card_display::UNAVAILABLE_TITLE_LABEL).await;
            let _ = f.app.hold.deny(&id, "test");
        }

        // 3. Slow upstream (> 1500ms ENRICH_TIMEOUT) -> hold returns 202 immediately without blocking,
        //    and after timeout elapses GateEvent degrades gracefully to 未取得標題.
        let started = std::time::Instant::now();
        let req = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/504/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"slow"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "hold path must not block on slow enrichment (took {:?})",
            started.elapsed()
        );
        let id_timeout = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx,
            &id_timeout,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
    }

    #[tokio::test]
    async fn title_enrichment_r2_patch_unusable_unmapped_nocred_and_budget_481() {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("title481_r2");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_title481_r2_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST", "PATCH", "DELETE"]
path_patterns = [
    "/repos/*/*/issues/*",
    "/repos/*/*/pulls/*",
    "/repos/*/*/issues/*/comments",
    "/repos/*/*/issues/*/labels",
    "/repos/*/*/issues/*/lock",
]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("title481_r2_hold", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return;
                }
            }
        }

        // 1. PATCH with body-supplied title MUST NOT be overwritten by successful enrichment.
        for (path, new_title) in [
            ("/github/repos/title481/demo/issues/483", "New issue title"),
            ("/github/repos/title481/demo/pulls/483", "New PR title"),
        ] {
            let req = f
                .builder(&f.key, "PATCH", path)
                .header("content-type", "application/json")
                .body(Body::from(format!(r#"{{"title":"{new_title}"}}"#)))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                .as_str()
                .unwrap()
                .to_string();
            // Wait for background enrichment to finish populating the enforcement card.
            until("PATCH enrichment completed", || {
                f.app
                    .hold
                    .view(&id)
                    .and_then(|v| v.content)
                    .and_then(|c| c.github_card)
                    .is_some_and(|c| c.enrichment_status == "resolved")
            })
            .await;
            let ev = store
                .get_event(&id, time::OffsetDateTime::now_utc())
                .expect("gate event exists");
            assert_eq!(
                ev.title, new_title,
                "PATCH body title must win over enriched old title for {path}"
            );
            let _ = f.app.hold.deny(&id, "test");
        }

        // 2. Unusable titles: {"user":{"login":"alice"}} (missing title) and title sanitizing to
        //    empty both render UNAVAILABLE_TITLE_LABEL instead of blank.
        for num in [480, 481] {
            let req = f
                .builder(
                    &f.key,
                    "POST",
                    &format!("/github/repos/title481/demo/issues/{num}/comments"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"hi"}"#))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                .as_str()
                .unwrap()
                .to_string();
            wait_title(&mut rx, &id, crate::card_display::UNAVAILABLE_TITLE_LABEL).await;
            let _ = f.app.hold.deny(&id, "test");
        }

        // 3. Unmapped numbered route (PUT /issues/{n}/lock) receives enriched title.
        let req = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/issues/483/lock")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"lock_reason":"resolved"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let lock_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &lock_id, "Stale upstream title #483").await;
        let _ = f.app.hold.deny(&lock_id, "test");

        // 4a. Hold-path same-target budget: 6 concurrent + 2 follow-up holds on issue #482
        //     all get the enriched title while making ONLY 1 upstream GET.
        let mut same_target_ids = Vec::new();
        for idx in 0..6 {
            let path = if idx % 2 == 0 {
                "/github/repos/title481/demo/issues/482/comments"
            } else {
                "/github/repos/title481/demo/issues/482/labels"
            };
            let body = if idx % 2 == 0 {
                r#"{"body":"burst"}"#
            } else {
                r#"{"labels":["triage"]}"#
            };
            let req = f
                .builder(&f.key, "POST", path)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            same_target_ids.push(
                serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        for id in &same_target_ids {
            until("coalesced hold title resolved", || {
                store
                    .get_event(id, time::OffsetDateTime::now_utc())
                    .is_ok_and(|e| e.title == "Coalesced issue #482")
            })
            .await;
            let _ = f.app.hold.deny(id, "test");
        }
        // Two follow-up holds within the short-TTL cache window also hit cache (0 extra GETs).
        for _ in 0..2 {
            let req = f
                .builder(
                    &f.key,
                    "POST",
                    "/github/repos/title481/demo/issues/482/comments",
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"cached"}"#))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                .as_str()
                .unwrap()
                .to_string();
            until("cached hold title resolved", || {
                store
                    .get_event(&id, time::OffsetDateTime::now_utc())
                    .is_ok_and(|e| e.title == "Coalesced issue #482")
            })
            .await;
            let _ = f.app.hold.deny(&id, "test");
        }
        let issue_482_gets = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri == "/repos/title481/demo/issues/482")
            .count();
        assert_eq!(
            issue_482_gets, 1,
            "8 repeated/concurrent same-target holds must coalesce/cache to 1 upstream GET"
        );

        // 4b. Distinct slow targets are capped by MAX_CONCURRENT_ENRICHMENTS; excess degrade gracefully.
        let mut distinct_ids = Vec::new();
        for num in 600..610 {
            let req = f
                .builder(
                    &f.key,
                    "POST",
                    &format!("/github/repos/title481/demo/issues/{num}/comments"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"body":"cap"}"#))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            distinct_ids.push(
                serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        for id in &distinct_ids {
            until("distinct hold enrichment finished", || {
                f.app
                    .hold
                    .view(id)
                    .and_then(|v| v.content)
                    .and_then(|c| c.github_card)
                    .is_some()
                    && store
                        .get_event(id, time::OffsetDateTime::now_utc())
                        .is_ok_and(|e| !e.title.is_empty())
            })
            .await;
            let _ = f.app.hold.deny(id, "test");
        }
        let distinct_gets = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri.starts_with("/repos/title481/demo/issues/60"))
            .count();
        assert!(
            distinct_gets <= super::MAX_CONCURRENT_ENRICHMENTS,
            "expected <= {} concurrent hold enrichment GETs, got {distinct_gets}",
            super::MAX_CONCURRENT_ENRICHMENTS
        );

        // 5. Unauthenticated route on 404 (private repo) falls back to UNAVAILABLE_TITLE_LABEL (#496).
        let tail_nocred = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues/*/comments"]
decision = "hold"
"#
        );
        let opts_nc = Opts {
            tail: tail_nocred,
            port: Some(if port >= u16::MAX - 1 {
                port - 2
            } else {
                port + 2
            }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f_nc = Ht::with("title481_r2_nocred", &mock.up, opts_nc).await;
        let store_nc = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns_nc =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f_nc.app, store_nc.clone())
                .expect("attach GateStore");
        apns_nc.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx_nc = store_nc.subscribe();

        let req = f_nc
            .builder(
                &f_nc.key,
                "POST",
                "/github/repos/title481/demo/issues/404/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"nocred"}"#))
            .unwrap();
        let (p, b) = f_nc.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let nc_id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx_nc,
            &nc_id,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
    }

    #[tokio::test]
    async fn title_enrichment_merge_route_pinned_unpinned_unusable_and_nocred_481() {
        use std::os::unix::fs::PermissionsExt;

        let tok_dir = Scratch::new("title481_merge");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_title481_merge_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("title481_merge_hold", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) -> sentinel_gate_core::GateEvent {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return ev;
                }
            }
        }

        let pr_title =
            "fix(tests): align push_e2e audit parser with #465 logs and fail closed (F1-F3)";

        // 1. Pinned merge (head.sha present) -> displays real PR title without unpinned badge.
        let req = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/479/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_479 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let ev_479 = wait_title(&mut rx, &id_479, pr_title).await;
        assert_eq!(ev_479.action, "合併 PR #479");
        let card_479 = f
            .app
            .hold
            .view(&id_479)
            .and_then(|v| v.content)
            .and_then(|c| c.github_card)
            .expect("enriched github_card for #479");
        assert!(
            card_479
                .format_notification_text()
                .contains(&format!("PR: #479 — {pr_title}")),
            "notification text must carry PR title"
        );
        let _ = f.app.hold.deny(&id_479, "test");

        // 2. Unpinned merge (no head.sha / SHA not locked) -> displays real PR title + badge.
        let req = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/478/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_478 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let expected_unpinned = format!(
            "{pr_title} · {}",
            crate::card_display::MERGE_UNPINNED_SHA_BADGE
        );
        wait_title(&mut rx, &id_478, &expected_unpinned).await;
        let card_478 = f
            .app
            .hold
            .view(&id_478)
            .and_then(|v| v.content)
            .and_then(|c| c.github_card)
            .expect("enriched github_card for #478");
        let notif_478 = card_478.format_notification_text();
        assert!(
            notif_478.contains(&format!("PR: #478 — {pr_title}")),
            "{notif_478}"
        );
        assert!(
            notif_478.contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "{notif_478}"
        );
        let _ = f.app.hold.deny(&id_478, "test");

        // 3. Unusable titles (missing title / sanitizes to empty) on unpinned merge -> fallback + badge.
        let expected_fallback = format!(
            "{} · {}",
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
            crate::card_display::MERGE_UNPINNED_SHA_BADGE
        );
        for num in [480, 481] {
            let req = f
                .builder(
                    &f.key,
                    "PUT",
                    &format!("/github/repos/title481/demo/pulls/{num}/merge"),
                )
                .header("content-type", "application/json")
                .body(Body::from(r#"{"merge_method":"squash"}"#))
                .unwrap();
            let (p, b) = f.send(req).await.unwrap();
            assert_eq!(p.status.as_u16(), 202);
            let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
                .as_str()
                .unwrap()
                .to_string();
            wait_title(&mut rx, &id, &expected_fallback).await;
            let _ = f.app.hold.deny(&id, "test");
        }

        // 4. Merge route without enrichment_token_file -> unauthenticated public API resolves PR title
        //    while preserving unpinned SHA badge (#496, #436).
        let tail_nc = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#
        );
        let opts_nc = Opts {
            tail: tail_nc,
            port: Some(if port >= u16::MAX - 1 {
                port - 2
            } else {
                port + 2
            }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f_nc = Ht::with("title481_merge_nocred", &mock.up, opts_nc).await;
        let store_nc = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns_nc =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f_nc.app, store_nc.clone())
                .expect("attach GateStore");
        apns_nc.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx_nc = store_nc.subscribe();

        let req = f_nc
            .builder(
                &f_nc.key,
                "PUT",
                "/github/repos/title481/demo/pulls/479/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f_nc.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_nc = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx_nc, &id_nc, &expected_unpinned).await;
    }

    #[tokio::test]
    async fn public_api_title_enrichment_unauth_cache_rate_limit_and_metrics_496() {
        use std::os::unix::fs::PermissionsExt;

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        // Route WITHOUT enrichment_token_file -> exercises #496 unauthenticated public API fallback.
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = [
    "/repos/*/*/pulls/*/merge",
    "/repos/*/*/issues/*/comments",
]
decision = "hold"
"#
        );
        let opts = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("pub496_unauth", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return;
                }
            }
        }

        // 1. Unauthenticated PR merge + issue comment succeed with real title and ZERO Authorization header.
        let mut req_pr = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/496/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        req_pr.headers_mut().insert(
            "authorization",
            "Bearer ghp_caller_secret_never_sent_496".parse().unwrap(),
        );
        let (p, b) = f.send(req_pr).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_pr = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let expected_pr = format!(
            "Public API fallback PR #496 · {}",
            crate::card_display::MERGE_UNPINNED_SHA_BADGE
        );
        wait_title(&mut rx, &id_pr, &expected_pr).await;
        let _ = f.app.hold.deny(&id_pr, "test");

        // Repeat merge hold for same PR #496 -> hits 5-minute cache, ZERO extra upstream GETs.
        let req_pr2 = f
            .builder(&f.key, "PUT", "/github/repos/title481/demo/pulls/496/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req_pr2).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_pr2 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id_pr2, &expected_pr).await;
        let _ = f.app.hold.deny(&id_pr2, "test");

        let pr_496_gets: Vec<_> = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri == "/repos/title481/demo/pulls/496")
            .collect();
        assert_eq!(
            pr_496_gets.len(),
            1,
            "repeated unauthenticated PR holds must hit cache (expected 1 GET)"
        );
        assert!(
            !pr_496_gets[0]
                .headers
                .iter()
                .any(|(k, _)| k.eq_ignore_ascii_case("authorization")),
            "unauthenticated public API GET must send ZERO Authorization header"
        );
        // Unauthenticated merge must skip CI status/check-runs calls to conserve quota.
        assert!(
            !mock
                .recorded()
                .iter()
                .any(|r| r.method == "GET" && r.uri.contains("/commits/")),
            "unauthenticated merge must not burn quota on CI commit/check-runs calls"
        );
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.unauth_success_total, 1);
        assert_eq!(snap.failures_total, 0);

        // 2. Private repo (404) -> fallback 未取得標題 + increments failure counter (not rate-limited).
        let req_404 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/404/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"private"}"#))
            .unwrap();
        let (p, b) = f.send(req_404).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_404 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx,
            &id_404,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
        let _ = f.app.hold.deny(&id_404, "test");
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.failures_total, 1);
        assert_eq!(snap.unauth_failures_total, 1);
        assert_eq!(snap.rate_limited_total, 0);

        // 2b. Unauthenticated timeout (> ENRICH_TIMEOUT) -> hold returns 202 immediately without
        //     blocking, degrades to UNAVAILABLE_TITLE_LABEL, and increments failure counter.
        let t_started = std::time::Instant::now();
        let req_504 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/504/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"slow unauth"}"#))
            .unwrap();
        let (p, b) = f.send(req_504).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        assert!(t_started.elapsed() < Duration::from_secs(1));
        let id_504 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx,
            &id_504,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
        let _ = f.app.hold.deny(&id_504, "test");
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.failures_total, 2);
        assert_eq!(snap.unauth_failures_total, 2);
        assert_eq!(snap.rate_limited_total, 0);

        // 3. Simulated 403 rate-limit -> fallback within latency budget + increments rate_limited_total,
        //    and activates cooldown so a subsequent unauthenticated hold for another issue degrades
        //    immediately without hitting upstream.
        let started = std::time::Instant::now();
        let req_403 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/403/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"rl"}"#))
            .unwrap();
        let (p, b) = f.send(req_403).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        assert!(started.elapsed() < Duration::from_secs(1));
        let id_403 = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx,
            &id_403,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
        let _ = f.app.hold.deny(&id_403, "test");
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.failures_total, 3);
        assert_eq!(snap.rate_limited_total, 1);

        // Cooldown active: another uncached issue (#496) must NOT hit upstream and must fall back.
        let req_cd = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/title481/demo/issues/496/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"during cooldown"}"#))
            .unwrap();
        let (p, b) = f.send(req_cd).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_cd = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(
            &mut rx,
            &id_cd,
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
        )
        .await;
        assert!(
            !mock
                .recorded()
                .iter()
                .any(|r| r.method == "GET" && r.uri == "/repos/title481/demo/issues/496"),
            "during rate-limit cooldown, unauthenticated lookups must short-circuit without upstream GET"
        );
        let snap = f.app.enrichment_metrics.snapshot();
        // Local cooldown short-circuit increments cooldown_skipped_total without inflating upstream rate_limited_total (B5 F3).
        assert_eq!(snap.rate_limited_total, 1);
        assert_eq!(snap.cooldown_skipped_total, 1);

        // 4. Authenticated path (enrichment_token_file set) remains unchanged: sends proxy token & pins SHA.
        let tok_dir = Scratch::new("pub496_auth");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_pub496_proxy_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tail_auth = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts_auth = Opts {
            tail: tail_auth,
            port: Some(if port >= u16::MAX - 1 {
                port - 2
            } else {
                port + 2
            }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f_auth = Ht::with("pub496_auth_hold", &mock.up, opts_auth).await;
        let store_auth = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns_auth =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f_auth.app, store_auth.clone())
                .expect("attach GateStore");
        apns_auth.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx_auth = store_auth.subscribe();

        let req_auth = f_auth
            .builder(
                &f_auth.key,
                "PUT",
                "/github/repos/title481/demo/pulls/496/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f_auth.send(req_auth).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_auth = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        // Pinned merge displays bare PR title (no unpinned badge) using proxy token.
        wait_title(&mut rx_auth, &id_auth, "Public API fallback PR #496").await;
        let auth_get = mock
            .recorded()
            .into_iter()
            .rev()
            .find(|r| r.method == "GET" && r.uri == "/repos/title481/demo/pulls/496")
            .expect("authenticated GET recorded");
        let auth_hdr = auth_get
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .and_then(|(_, v)| std::str::from_utf8(v).ok());
        assert_eq!(auth_hdr, Some("Bearer ghp_pub496_proxy_token"));
    }

    #[tokio::test]
    async fn title_enrichment_496_r2_unloadable_token_no_unauth_singleflight_and_auth_403() {
        use std::os::unix::fs::PermissionsExt;

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        // 1. (B11 F1) Configured-but-unloadable enrichment_token_file MUST NOT fall back to unauth.
        let u_dir = Scratch::new("pub496_r2_unloadable_tok");
        let u_tok_path = u_dir.path().join("enrichment.tok");
        std::fs::write(
            &u_tok_path,
            "ghp_temp_tok
",
        )
        .unwrap();
        std::fs::set_permissions(&u_tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tail_unloadable = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = ["/repos/*/*/pulls/*/merge", "/repos/*/*/issues/*/comments"]
decision = "hold"
"#,
            u_tok_path.display()
        );
        let opts_u = Opts {
            tail: tail_unloadable,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f_u = Ht::with("pub496_r2_unloadable", &mock.up, opts_u).await;
        // Simulate configured-but-unloadable token file (e.g. file removed/unreadable after startup).
        std::fs::remove_file(&u_tok_path).unwrap();
        f_u.app.enrichment_tokens.write().unwrap().clear();
        let store_u = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns_u =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f_u.app, store_u.clone())
                .expect("attach GateStore");
        apns_u.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx_u = store_u.subscribe();

        let req = f_u
            .builder(
                &f_u.key,
                "PUT",
                "/github/repos/title481/demo/pulls/496/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f_u.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id_u = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let expected_fallback = format!(
            "{} · {}",
            crate::card_display::UNAVAILABLE_TITLE_LABEL,
            crate::card_display::MERGE_UNPINNED_SHA_BADGE
        );
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx_u.recv())
                .await
                .expect("timeout waiting for unloadable fallback")
                .unwrap();
            if ev.id == id_u && ev.title == expected_fallback {
                break;
            }
        }
        assert!(
            !mock
                .recorded()
                .iter()
                .any(|r| r.method == "GET" && r.uri == "/repos/title481/demo/pulls/496"),
            "unloadable enrichment_token_file must NOT fall back to unauthenticated GET"
        );

        // 2. (B4 F1) Concurrent singleflight on unauthenticated path hits upstream exactly ONCE.
        let tail_sf = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues/*/comments"]
decision = "hold"
"#
        );
        let opts_sf = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail: tail_sf,
            port: Some(if port >= u16::MAX - 1 {
                port - 2
            } else {
                port + 2
            }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let f_sf = Ht::with("pub496_r2_singleflight", &mock.up, opts_sf).await;
        let route_sf = f_sf
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();

        let mut futs = Vec::new();
        for _ in 0..8 {
            let app = Arc::clone(&f_sf.app);
            let r = route_sf.clone();
            futs.push(tokio::spawn(async move {
                super::github_enrich::enrich_card_budgeted(
                    &app,
                    &r,
                    "POST",
                    "/repos/title481/demo/issues/482/comments",
                    Some(br#"{"body":"burst"}"#),
                    None,
                )
                .await
            }));
        }
        for fut in futs {
            let card = fut.await.unwrap();
            assert_eq!(card.pr_title.as_deref(), Some("Coalesced issue #482"));
        }
        let sf_hits = mock
            .recorded()
            .into_iter()
            .filter(|r| r.method == "GET" && r.uri == "/repos/title481/demo/issues/482")
            .count();
        assert_eq!(
            sf_hits, 1,
            "8 concurrent unauthenticated enrich_card_budgeted calls must hit upstream exactly once"
        );

        // 3. (B5 F2) Authenticated 403 without rate-limit headers must NOT increment rate_limited_total.
        let tok_dir = Scratch::new("pub496_r2_auth403");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_auth_403_token\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let ax_app = axum::Router::new().route(
            "/repos/auth403/demo/issues/1",
            axum::routing::get(|| async { axum::http::StatusCode::FORBIDDEN }),
        );
        let ax_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ax_port = ax_l.local_addr().unwrap().port();
        tokio::spawn(async move {
            axum::serve(ax_l, ax_app).await.unwrap();
        });

        let client_plain = reqwest::Client::new();
        let resp = client_plain
            .get(format!(
                "http://127.0.0.1:{ax_port}/repos/auth403/demo/issues/1"
            ))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
        assert!(
            !super::github_enrich::is_github_rate_limit_response_for_test(
                resp.status(),
                resp.headers(),
                true
            ),
            "authenticated 403 without x-ratelimit-remaining:0 must not be classified as rate limit"
        );
    }

    #[tokio::test]
    async fn title_enrichment_actions_run_cache_isolates_auth_perspective_across_hot_reload_510() {
        use std::os::unix::fs::PermissionsExt;

        let mock = Mock::start().await;
        let port = mock.up.addr.port();

        let tok_dir = Scratch::new("actions_run_510");
        let tok_a_path = tok_dir.path().join("tok_a.tok");
        std::fs::write(&tok_a_path, "ghp_510_tok_a\n").unwrap();
        std::fs::set_permissions(&tok_a_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let tok_b_path = tok_dir.path().join("tok_b.tok");
        std::fs::write(&tok_b_path, "ghp_510_tok_b\n").unwrap();
        std::fs::set_permissions(&tok_b_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Start WITHOUT enrichment_token_file (unauthenticated perspective).
        let tail_unauth = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/actions/runs/*/rerun-failed-jobs"]
decision = "hold"
"#
        );
        let opts = Opts {
            tail: tail_unauth,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("actions_run_510_reload", &mock.up, opts).await;
        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: vec![],
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| {
                        panic!("timed out waiting for {event_id} title {expected:?}")
                    })
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return;
                }
            }
        }

        let run_path = "/github/repos/title481/demo/actions/runs/51001/rerun-failed-jobs";

        // 1. Unauthenticated lookup hits 404 (private repo) and caches negative unauth entry;
        //    initial `run #51001` title is preserved on actions_run lookup_failed.
        let req1 = f
            .builder(&f.key, "POST", run_path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (p1, b1) = f.send(req1).await.unwrap();
        assert_eq!(p1.status.as_u16(), 202);
        let id1 = serde_json::from_slice::<serde_json::Value>(&b1).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        until("unauth actions_run 404 finished", || {
            f.app
                .hold
                .view(&id1)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.enrichment_status == "lookup_failed")
        })
        .await;
        let ev1 = store
            .get_event(&id1, time::OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(ev1.title, "run #51001");
        let _ = f.app.hold.deny(&id1, "test");

        // 2. Hot-reload policy adding enrichment_token_file (Token A) within unauth TTL:
        //    must NOT reuse stale unauth 404 cache entry!
        let base_policy = std::fs::read_to_string(&f.policy).unwrap();
        let policy_tok_a = base_policy.replace(
            "async_hold_secs = 30",
            &format!(
                "async_hold_secs = 30\nenrichment_token_file = \"{}\"",
                tok_a_path.display()
            ),
        );
        std::fs::write(&f.policy, &policy_tok_a).unwrap();
        f.app.reload_tick();

        let req2 = f
            .builder(&f.key, "POST", run_path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (p2, b2) = f.send(req2).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);
        let id2 = serde_json::from_slice::<serde_json::Value>(&b2).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id2, "private-release-ci · run #51001").await;
        let _ = f.app.hold.deny(&id2, "test");

        // 3. Hot-reload policy rotating enrichment_token_file to Token B within auth TTL:
        //    must NOT reuse Token A's cached workflow title!
        let policy_tok_b = base_policy.replace(
            "async_hold_secs = 30",
            &format!(
                "async_hold_secs = 30\nenrichment_token_file = \"{}\"",
                tok_b_path.display()
            ),
        );
        std::fs::write(&f.policy, &policy_tok_b).unwrap();
        f.app.reload_tick();

        let req3 = f
            .builder(&f.key, "POST", run_path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (p3, b3) = f.send(req3).await.unwrap();
        assert_eq!(p3.status.as_u16(), 202);
        let id3 = serde_json::from_slice::<serde_json::Value>(&b3).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id3, "rotated-token-ci · run #51001").await;
        let _ = f.app.hold.deny(&id3, "test");

        // 4. Hot-reload policy removing enrichment_token_file (back to unauth) within auth TTL:
        //    must NOT leak Token B's private workflow title into unauthenticated view!
        std::fs::write(&f.policy, &base_policy).unwrap();
        f.app.reload_tick();

        let req4 = f
            .builder(&f.key, "POST", run_path)
            .header("content-type", "application/json")
            .body(Body::from("{}"))
            .unwrap();
        let (p4, b4) = f.send(req4).await.unwrap();
        assert_eq!(p4.status.as_u16(), 202);
        let id4 = serde_json::from_slice::<serde_json::Value>(&b4).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        until("post-removal unauth actions_run 404 finished", || {
            f.app
                .hold
                .view(&id4)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.enrichment_status == "lookup_failed")
        })
        .await;
        let ev4 = store
            .get_event(&id4, time::OffsetDateTime::now_utc())
            .unwrap();
        assert_eq!(ev4.title, "run #51001");
    }

    fn audit_records_498(f: &Ht) -> Vec<serde_json::Value> {
        let text = String::from_utf8_lossy(&f.audit.lock().unwrap()).into_owned();
        text.lines()
            .filter_map(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .collect()
    }

    /// Helper: start a custom HTTPS mock server trusted by `Ht` (`https://localhost:{port}`)
    /// so GitHub App discovery/mint endpoints and GitHub REST API endpoints share the EXACT
    /// same normalized origin (`#498` R2 blocker #1).
    async fn start_custom_https_mock<F, Fut>(
        handler: F,
    ) -> (
        Upstream,
        Arc<Mutex<Vec<(String, String, Vec<(String, String)>, Vec<u8>)>>>,
    )
    where
        F: Fn(String, String, Vec<(String, String)>, Vec<u8>) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = (u16, Vec<(String, String)>, Vec<u8>)> + Send + 'static,
    {
        let (server, ca_der) = tls_server_config(b"http/1.1");
        let acceptor = TlsAcceptor::from(Arc::new(server));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind custom mock");
        let addr = listener.local_addr().expect("custom mock addr");
        let hits = Arc::new(AtomicUsize::new(0));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let handler = Arc::new(handler);
        let (h, rec) = (Arc::clone(&hits), Arc::clone(&recorded));
        tokio::spawn(async move {
            while let Ok((tcp, _)) = listener.accept().await {
                h.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let rec = Arc::clone(&rec);
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    if let Ok(tls) = acceptor.accept(tcp).await {
                        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                            let rec = Arc::clone(&rec);
                            let handler = Arc::clone(&handler);
                            async move {
                                let method = req.method().as_str().to_string();
                                let uri = req.uri().to_string();
                                let headers: Vec<(String, String)> = req
                                    .headers()
                                    .iter()
                                    .map(|(k, v)| {
                                        (
                                            k.as_str().to_ascii_lowercase(),
                                            String::from_utf8_lossy(v.as_bytes()).into_owned(),
                                        )
                                    })
                                    .collect();
                                let body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes().to_vec())
                                    .unwrap_or_default();
                                rec.lock().unwrap().push((
                                    method.clone(),
                                    uri.clone(),
                                    headers.clone(),
                                    body.clone(),
                                ));
                                let (status, resp_headers, resp_body) =
                                    handler(method, uri, headers, body).await;
                                let mut rb = Response::builder().status(status);
                                for (k, v) in resp_headers {
                                    rb = rb.header(k, v);
                                }
                                Ok::<_, hyper::Error>(
                                    rb.body(Full::new(Bytes::from(resp_body))).unwrap(),
                                )
                            }
                        });
                        let _ = http1::Builder::new()
                            .serve_connection(TokioIo::new(tls), svc)
                            .await;
                    }
                });
            }
        });
        (Upstream::from_parts(addr, hits, ca_der), recorded)
    }

    #[tokio::test]
    async fn github_app_title_enrichment_four_step_fallback_chain_498() {
        use std::os::unix::fs::PermissionsExt;

        let minted_perms: Arc<Mutex<Vec<std::collections::BTreeMap<String, String>>>> =
            Arc::default();
        let mp = Arc::clone(&minted_perms);
        let merged_bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
        let mb = Arc::clone(&merged_bodies);

        let (up, recorded) = start_custom_https_mock(move |method, uri, headers, body| {
            let mp = Arc::clone(&mp);
            let mb = Arc::clone(&mb);
            async move {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let json_hdr = vec![("content-type".to_string(), "application/json".to_string())];

                // App installation discovery
                if method == "GET" && uri == "/repos/app498-ttmuse/yilai/installation" {
                    return (200, json_hdr, br#"{"id":777498}"#.to_vec());
                }
                if method == "GET" && uri.ends_with("/installation") {
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }

                // App token minting
                if method == "POST" && uri == "/app/installations/777498/access_tokens" {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    let perms: std::collections::BTreeMap<String, String> =
                        serde_json::from_value(parsed["permissions"].clone()).unwrap_or_default();
                    mp.lock().unwrap().push(perms);
                    let exp = crate::github_app::format_rfc3339_utc(
                        crate::github_app::unix_now_secs() + 3600,
                    );
                    let resp = serde_json::json!({
                        "token": "ghs_app_enrich_498_token",
                        "expires_at": exp,
                        "repository_selection": "selected",
                        "repositories": [{ "name": "yilai" }],
                        "permissions": parsed["permissions"]
                    });
                    return (201, json_hdr, serde_json::to_vec(&resp).unwrap());
                }

                // Step 1: Private cross-owner repo (only App token succeeds; PAT returns 404)
                if method == "GET" && uri == "/repos/app498-ttmuse/yilai/pulls/12" {
                    if auth == "Bearer ghs_app_enrich_498_token" {
                        let resp = serde_json::json!({
                            "number": 12,
                            "title": "Private Yilai App Fix",
                            "user": { "login": "alice" },
                            "head": { "sha": "deadbeef49800001" },
                            "base": { "repo": { "private": true } },
                            "additions": 10,
                            "deletions": 2,
                            "changed_files": 1
                        });
                        return (200, json_hdr, serde_json::to_vec(&resp).unwrap());
                    }
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }
                if method == "GET"
                    && uri.starts_with("/repos/app498-ttmuse/yilai/commits/deadbeef49800001/")
                {
                    if uri.ends_with("/status") {
                        return (
                            200,
                            json_hdr,
                            br#"{"state":"success","statuses":[]}"#.to_vec(),
                        );
                    }
                    return (200, json_hdr, br#"{"check_runs":[]}"#.to_vec());
                }
                if method == "PUT" && uri == "/repos/app498-ttmuse/yilai/pulls/12/merge" {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    mb.lock().unwrap().push(v);
                    return (200, json_hdr, br#"{"merged":true}"#.to_vec());
                }

                // Step 2: PAT fallback (only PAT succeeds; App discovery 404, Keyless 404)
                if method == "GET" && uri == "/repos/app498-pat-org/repo/issues/7" {
                    if auth == "Bearer ghp_transition_pat_498" {
                        return (
                            200,
                            json_hdr,
                            br#"{"title":"PAT Fallback Issue Title","user":{"login":"bob"}}"#
                                .to_vec(),
                        );
                    }
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }

                // Step 3: Keyless public API fallback (App discovery 404, PAT 404, Keyless 200)
                if method == "GET" && uri == "/repos/app498-pub-org/repo/issues/9" {
                    if auth.is_empty() {
                        return (
                            200,
                            json_hdr,
                            br#"{"title":"Public Keyless Issue Title","user":{"login":"carol"}}"#
                                .to_vec(),
                        );
                    }
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }

                // Step 4: All tiers fail -> honest fallback
                (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec())
            }
        })
        .await;

        let port = up.addr.port();
        let tok_dir = Scratch::new("app498_pat");
        let tok_path = tok_dir.path().join("enrichment.tok");
        std::fs::write(&tok_path, "ghp_transition_pat_498\n").unwrap();
        std::fs::set_permissions(&tok_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30
enrichment_token_file = "{}"

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT", "POST"]
path_patterns = [
    "/repos/*/*/pulls/*/merge",
    "/repos/*/*/issues/*/comments",
]
decision = "hold"
"#,
            tok_path.display()
        );
        let opts = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("app498_chain_e2e", &up, opts).await;

        // Wire origin-matched AppTokenProvider (SAME origin as route: https://{HOST}:{port})
        let pem = crate::github_app::test_helpers::generate_test_rsa_pem();
        let app_cfg = ap_core::config::GitHubApp {
            app_id: 999498,
            installation_id: 1,
            installations: std::collections::BTreeMap::new(),
            private_key_file: "/dev/null".to_string(),
            api_base_url: format!("https://{HOST}:{port}"),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 5,
            vend_route: "github".to_string(),
        };
        let provider = Arc::new(
            crate::github_app::AppTokenProvider::from_pem_bytes(
                app_cfg,
                &pem,
                f.app.client.clone(),
            )
            .expect("provider"),
        );
        let loaded_gen = f.app.policy.current().map(|l| l.generation).unwrap_or(1);
        *f.app.github_app.write().unwrap() = Some(provider);
        f.app
            .github_app_generation
            .store(loaded_gen, std::sync::atomic::Ordering::SeqCst);

        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        async fn wait_title(
            rx: &mut tokio::sync::broadcast::Receiver<sentinel_gate_core::GateEvent>,
            event_id: &str,
            expected: &str,
        ) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                let ev = tokio::time::timeout_at(deadline, rx.recv())
                    .await
                    .unwrap_or_else(|_| panic!("timeout waiting for {event_id} title {expected:?}"))
                    .expect("broadcast closed");
                if ev.id == event_id && ev.title == expected {
                    return;
                }
            }
        }

        // 1. Step 1 (App tier): private cross-owner merge PR -> resolves title, pins SHA, AND approves cleanly!
        let mut req1 = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/app498-ttmuse/yilai/pulls/12/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        req1.headers_mut().insert(
            "authorization",
            "Bearer caller_secret_AbCd_498".parse().unwrap(),
        );
        let (p1, b1) = f.send(req1).await.unwrap();
        assert_eq!(p1.status.as_u16(), 202);
        let id1 = serde_json::from_slice::<serde_json::Value>(&b1).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id1, "Private Yilai App Fix").await;
        // Approve the held merge -> revalidation MUST use App token (not 404 PAT) and pin sha!
        assert_eq!(
            f.app.hold.approve(&id1, "alice").await,
            crate::hold::ApproveResult::Success
        );
        // Wait for async merge forward to complete.
        until("pinned merge forwarded with sha", || {
            !merged_bodies.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(
            merged_bodies.lock().unwrap()[0]["sha"].as_str(),
            Some("deadbeef49800001"),
            "approved App-enriched merge must inject pinned head_sha"
        );
        // Exact permission key set checks:
        // - First mint (merge enrichment): pull_requests + statuses + checks (NO issues)
        // - Second mint (SHA revalidation): pull_requests ONLY (NO issues, NO statuses, NO checks)
        {
            let perms = minted_perms.lock().unwrap();
            assert_eq!(perms.len(), 2);
            assert_eq!(
                perms[0],
                std::collections::BTreeMap::from([
                    ("checks".into(), "read".into()),
                    ("pull_requests".into(), "read".into()),
                    ("statuses".into(), "read".into()),
                ])
            );
            assert!(!perms[0].contains_key("issues"));
            assert_eq!(
                perms[1],
                std::collections::BTreeMap::from([("pull_requests".into(), "read".into())])
            );
        }

        // 2. Step 2 (PAT fallback): App 404 -> PAT resolves; failures_total stays 0!
        let mut req2 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/app498-pat-org/repo/issues/7/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hi"}"#))
            .unwrap();
        req2.headers_mut().insert(
            "authorization",
            "token CALLER_SECRET_AbCd_498".parse().unwrap(),
        );
        let (p2, b2) = f.send(req2).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);
        let id2 = serde_json::from_slice::<serde_json::Value>(&b2).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id2, "PAT Fallback Issue Title").await;
        let _ = f.app.hold.deny(&id2, "test");

        // 3. Step 3 (Keyless public API fallback): App 404, PAT 404 -> Keyless resolves; failures_total stays 0!
        let mut req3 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/app498-pub-org/repo/issues/9/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hi"}"#))
            .unwrap();
        req3.headers_mut().insert(
            "authorization",
            "Basic Y2FsbGVyX3NlY3JldF9BYkNkXzQ5OA==".parse().unwrap(),
        );
        let (p3, b3) = f.send(req3).await.unwrap();
        assert_eq!(p3.status.as_u16(), 202);
        let id3 = serde_json::from_slice::<serde_json::Value>(&b3).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id3, "Public Keyless Issue Title").await;
        let _ = f.app.hold.deny(&id3, "test");

        // 4. Step 4 (All tiers fail -> 未取得標題, failures_total increments ONCE, not 3x!)
        let req4 = f
            .builder(
                &f.key,
                "POST",
                "/github/repos/app498-none-org/repo/issues/11/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"body":"hi"}"#))
            .unwrap();
        let (p4, b4) = f.send(req4).await.unwrap();
        assert_eq!(p4.status.as_u16(), 202);
        let id4 = serde_json::from_slice::<serde_json::Value>(&b4).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        wait_title(&mut rx, &id4, crate::card_display::UNAVAILABLE_TITLE_LABEL).await;
        let _ = f.app.hold.deny(&id4, "test");

        // Assert exact per-tier upstream HTTP request counts (#498 R3 item #15):
        {
            let recs = recorded.lock().unwrap();
            let discovery_gets = recs
                .iter()
                .filter(|(m, u, _, _)| m == "GET" && u.ends_with("/installation"))
                .count();
            let mint_posts = recs
                .iter()
                .filter(|(m, u, _, _)| {
                    m == "POST" && u == "/app/installations/777498/access_tokens"
                })
                .count();
            let app_rest_gets = recs
                .iter()
                .filter(|(m, u, hdrs, _)| {
                    m == "GET"
                        && u == "/repos/app498-ttmuse/yilai/pulls/12"
                        && hdrs.iter().any(|(k, v)| {
                            k == "authorization" && v == "Bearer ghs_app_enrich_498_token"
                        })
                })
                .count();
            let pat_rest_gets = recs
                .iter()
                .filter(|(m, u, hdrs, _)| {
                    m == "GET"
                        && u.starts_with("/repos/app498-")
                        && u.contains("/issues/")
                        && hdrs.iter().any(|(k, v)| {
                            k == "authorization" && v == "Bearer ghp_transition_pat_498"
                        })
                })
                .count();
            let keyless_rest_gets = recs
                .iter()
                .filter(|(m, u, hdrs, _)| {
                    m == "GET"
                        && u.starts_with("/repos/app498-")
                        && u.contains("/issues/")
                        && !hdrs.iter().any(|(k, _)| k == "authorization")
                })
                .count();
            assert_eq!(
                discovery_gets, 4,
                "4 distinct repos must each trigger 1 discovery GET"
            );
            assert_eq!(
                mint_posts, 2,
                "1 merge enrich mint + 1 approve-time SHA revalidation mint"
            );
            assert_eq!(
                app_rest_gets, 2,
                "1 App PR enrich GET + 1 App SHA revalidation GET"
            );
            assert_eq!(
                pat_rest_gets, 3,
                "PAT fallback attempted on pat-org (200), pub-org (404), none-org (404)"
            );
            assert_eq!(
                keyless_rest_gets, 2,
                "Keyless fallback attempted on pub-org (200) and none-org (404)"
            );
        }

        // Assert exact per-source metrics (zero double-counting!)
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.app_success_total, 1);
        assert_eq!(snap.app_failures_total, 3);
        assert_eq!(snap.pat_success_total, 1);
        assert_eq!(snap.pat_failures_total, 2);
        assert_eq!(snap.unauth_success_total, 1);
        assert_eq!(snap.unauth_failures_total, 1);
        assert_eq!(
            snap.failures_total, 1,
            "failures_total must increment at most once per failed request"
        );
        assert_eq!(snap.rate_limited_total, 0);

        // Assert zero caller-credential leakage (case-insensitive substring across ALL non-merge-forward requests,
        // including App discovery, App mint, and REST enrichment/revalidation!)
        for (method, uri, headers, body) in recorded.lock().unwrap().iter() {
            if (method == "PUT" && uri.ends_with("/merge")) || (method == "GET" && uri == "/user") {
                // Approved passthrough forward and #204 acting-identity GET /user are the only
                // paths permitted to carry caller auth; EVERY enrichment/discovery/mint/revalidation
                // request MUST have zero caller credential!
                continue;
            }
            for (_, v) in headers {
                let lower = v.to_ascii_lowercase();
                assert!(
                    !lower.contains("caller_secret") && !lower.contains("y2fsbgvy"),
                    "caller credential leaked to {method} {uri} header: {v}"
                );
            }
            let body_lower = String::from_utf8_lossy(body).to_ascii_lowercase();
            assert!(
                !body_lower.contains("caller_secret"),
                "caller credential leaked in body to {method} {uri}"
            );
        }

        // Assert structured `github_enrichment` audit records carry correlation fields + real HTTP status 404!
        let enrich_recs: Vec<serde_json::Value> = audit_records_498(&f)
            .into_iter()
            .filter(|v| v["event"] == "github_enrichment")
            .collect();
        assert!(
            enrich_recs.iter().any(|v| v["request_id"] == id1
                && v["route"] == "github"
                && v["org_repo"] == "app498-ttmuse/yilai"
                && v["target"] == "pr#12"
                && v["source"] == "app"
                && v["outcome"] == "resolved"
                && v["status"] == 200),
            "missing correlated App resolved audit record: {enrich_recs:?}"
        );
        assert!(
            enrich_recs.iter().any(|v| v["request_id"] == id2
                && v["org_repo"] == "app498-pat-org/repo"
                && v["source"] == "app"
                && v["outcome"] == "failed"
                && v["status"] == 404),
            "missing App 404 status audit record: {enrich_recs:?}"
        );
        assert!(
            enrich_recs.iter().any(|v| v["request_id"] == id4
                && v["source"] == "none"
                && v["outcome"] == "failed"
                && v["failures_total"] == 1),
            "missing final failed audit record with live metrics: {enrich_recs:?}"
        );
    }

    #[tokio::test]
    async fn github_app_origin_mismatch_blocks_mint_and_app_only_merge_pin_approve_498() {
        let live_sha = Arc::new(Mutex::new("app_only_sha_21".to_string()));
        let ls = Arc::clone(&live_sha);
        let merged_bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();
        let mb = Arc::clone(&merged_bodies);

        let (up, recorded) = start_custom_https_mock(move |method, uri, headers, body| {
            let ls = Arc::clone(&ls);
            let mb = Arc::clone(&mb);
            async move {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let json_hdr = vec![("content-type".to_string(), "application/json".to_string())];
                if method == "GET" && uri == "/repos/app498-only/repo/installation" {
                    return (200, json_hdr, br#"{"id":888498}"#.to_vec());
                }
                if method == "POST" && uri == "/app/installations/888498/access_tokens" {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    let exp = crate::github_app::format_rfc3339_utc(
                        crate::github_app::unix_now_secs() + 3600,
                    );
                    let resp = serde_json::json!({
                        "token": "ghs_app_only_498_token",
                        "expires_at": exp,
                        "repository_selection": "selected",
                        "repositories": [{ "name": "repo" }],
                        "permissions": parsed["permissions"]
                    });
                    return (201, json_hdr, serde_json::to_vec(&resp).unwrap());
                }
                if method == "GET" && uri == "/repos/app498-only/repo/pulls/21" {
                    if auth == "Bearer ghs_app_only_498_token" {
                        let sha = ls.lock().unwrap().clone();
                        let resp = serde_json::json!({
                            "number": 21,
                            "title": "App-Only Pinned Merge",
                            "user": { "login": "alice" },
                            "head": { "sha": sha },
                            "base": { "repo": { "private": true } }
                        });
                        return (200, json_hdr, serde_json::to_vec(&resp).unwrap());
                    }
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }
                if method == "GET" && uri.starts_with("/repos/app498-only/repo/commits/") {
                    if uri.ends_with("/status") {
                        return (
                            200,
                            json_hdr,
                            br#"{"state":"success","statuses":[]}"#.to_vec(),
                        );
                    }
                    return (200, json_hdr, br#"{"check_runs":[]}"#.to_vec());
                }
                if method == "PUT" && uri == "/repos/app498-only/repo/pulls/21/merge" {
                    let v: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                    mb.lock().unwrap().push(v);
                    return (200, json_hdr, br#"{"merged":true}"#.to_vec());
                }
                (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec())
            }
        })
        .await;

        // Separate mock server on a DIFFERENT port to prove origin-mismatch blocks minting!
        let (other_up, other_recorded) = start_custom_https_mock(|_, _, _, _| async {
            (
                200,
                vec![("content-type".to_string(), "application/json".to_string())],
                br#"{"id":999999}"#.to_vec(),
            )
        })
        .await;

        let port = up.addr.port();
        // App-only route: NO enrichment_token_file!
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#
        );
        let opts = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("app498_origin_and_app_only", &up, opts).await;
        let pem = crate::github_app::test_helpers::generate_test_rsa_pem();
        let loaded_gen = f.app.policy.current().map(|l| l.generation).unwrap_or(1);

        // Part A: Mismatched origin -> MUST NOT call discovery/mint and MUST NOT send App token!
        let mismatched_cfg = ap_core::config::GitHubApp {
            app_id: 999498,
            installation_id: 1,
            installations: std::collections::BTreeMap::new(),
            private_key_file: "/dev/null".to_string(),
            api_base_url: format!("https://{HOST}:{}", other_up.addr.port()),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 5,
            vend_route: "github".to_string(),
        };
        *f.app.github_app.write().unwrap() = Some(Arc::new(
            crate::github_app::AppTokenProvider::from_pem_bytes(
                mismatched_cfg,
                &pem,
                f.app.client.clone(),
            )
            .unwrap(),
        ));
        f.app
            .github_app_generation
            .store(loaded_gen, std::sync::atomic::Ordering::SeqCst);

        let route = f
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();
        let card_mismatch = super::github_enrich::enrich_card_budgeted(
            &f.app,
            &route,
            "PUT",
            "/repos/app498-only/repo/pulls/21/merge",
            Some(br#"{"merge_method":"squash"}"#),
            Some("req-mismatch"),
        )
        .await;
        assert_eq!(card_mismatch.enrichment_status, "lookup_failed");
        assert!(
            other_recorded.lock().unwrap().is_empty(),
            "origin-mismatched AppTokenProvider must NEVER be called for another route's origin"
        );
        assert!(
            !recorded.lock().unwrap().iter().any(|(_, _, hdrs, _)| {
                hdrs.iter()
                    .any(|(k, v)| k == "authorization" && v.contains("ghs_"))
            }),
            "no minted App token may be sent to an origin-mismatched route"
        );

        // Part B: Matching origin on App-only config (enrichment_token_file = None) ->
        // pins head_sha, displays NO unpinned badge, approves with injected sha, and rejects moved sha!
        let matched_cfg = ap_core::config::GitHubApp {
            app_id: 999498,
            installation_id: 1,
            installations: std::collections::BTreeMap::new(),
            private_key_file: "/dev/null".to_string(),
            api_base_url: format!("https://{HOST}:{port}"),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 5,
            vend_route: "github".to_string(),
        };
        *f.app.github_app.write().unwrap() = Some(Arc::new(
            crate::github_app::AppTokenProvider::from_pem_bytes(
                matched_cfg,
                &pem,
                f.app.client.clone(),
            )
            .unwrap(),
        ));
        f.app.enrichment_cache.lock().unwrap().clear();

        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: false,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.test".to_string()));
        let mut rx = store.subscribe();

        let req = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/app498-only/repo/pulls/21/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p, b) = f.send(req).await.unwrap();
        assert_eq!(p.status.as_u16(), 202);
        let id = serde_json::from_slice::<serde_json::Value>(&b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline, rx.recv())
                .await
                .expect("title timeout")
                .expect("closed");
            if ev.id == id && ev.title == "App-Only Pinned Merge" {
                assert!(
                    !ev.title
                        .contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
                    "App-only pinned merge must NOT show unpinned badge"
                );
                break;
            }
        }
        assert_eq!(
            f.app.hold.approve(&id, "alice").await,
            crate::hold::ApproveResult::Success
        );
        until("app-only merge forwarded", || {
            !merged_bodies.lock().unwrap().is_empty()
        })
        .await;
        assert_eq!(
            merged_bodies.lock().unwrap()[0]["sha"].as_str(),
            Some("app_only_sha_21")
        );

        // Hold a second merge, mutate live head SHA before approval -> must fail closed (409)!
        let req2 = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/app498-only/repo/pulls/21/merge",
            )
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let (p2, b2) = f.send(req2).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);
        let id2 = serde_json::from_slice::<serde_json::Value>(&b2).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let ev = tokio::time::timeout_at(deadline2, rx.recv())
                .await
                .expect("title2 timeout")
                .expect("closed");
            if ev.id == id2 && ev.title == "App-Only Pinned Merge" {
                break;
            }
        }
        *live_sha.lock().unwrap() = "moved_sha_99".to_string();
        let _ = f.app.hold.approve(&id2, "alice").await;
        until("head_sha_mismatch audit record", || {
            audit_records_498(&f)
                .iter()
                .any(|v| v["request_id"] == id2 && v["code"] == "head_sha_mismatch")
        })
        .await;
        assert_eq!(
            merged_bodies.lock().unwrap().len(),
            1,
            "moved SHA must NOT forward merge upstream"
        );
    }

    #[tokio::test]
    async fn github_app_r2_cache_ttl_singleflight_barrier_and_dry_run_isolation_498() {
        let sf_entered = Arc::new(tokio::sync::Notify::new());
        let sf_release = Arc::new(tokio::sync::Notify::new());
        let sf_hits = Arc::new(AtomicUsize::new(0));
        let sfe = Arc::clone(&sf_entered);
        let sfr = Arc::clone(&sf_release);
        let sfh = Arc::clone(&sf_hits);

        let (up, _recorded) = start_custom_https_mock(move |method, uri, headers, _body| {
            let sfe = Arc::clone(&sfe);
            let sfr = Arc::clone(&sfr);
            let sfh = Arc::clone(&sfh);
            async move {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k == "authorization")
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let json_hdr = vec![("content-type".to_string(), "application/json".to_string())];
                // Case 1: App discovery returns 500 (transient), Keyless returns 429 (rate-limited)
                if method == "GET" && uri == "/repos/r2-ttl/repo/installation" {
                    return (500, json_hdr, br#"{"message":"Internal Error"}"#.to_vec());
                }
                if method == "GET" && uri == "/repos/r2-ttl/repo/issues/1" && auth.is_empty() {
                    return (
                        429,
                        vec![
                            ("content-type".to_string(), "application/json".to_string()),
                            ("x-ratelimit-remaining".to_string(), "0".to_string()),
                        ],
                        br#"{"message":"rate limit"}"#.to_vec(),
                    );
                }
                // Case 2: Barrier/Notify deterministic singleflight on keyless issue #2
                if method == "GET" && uri == "/repos/r2-sf/repo/issues/2" {
                    sfh.fetch_add(1, Ordering::SeqCst);
                    sfe.notify_one();
                    sfr.notified().await;
                    return (
                        200,
                        json_hdr,
                        br#"{"title":"Barrier Coalesced Title","user":{"login":"alice"}}"#.to_vec(),
                    );
                }
                (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec())
            }
        })
        .await;

        let port = up.addr.port();
        let tail = format!(
            r#"
[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["POST"]
path_patterns = ["/repos/*/*/issues/*/comments"]
decision = "hold"
"#
        );
        let opts = Opts {
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let f = Ht::with("app498_r2_semantics", &up, opts).await;
        let route = f
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();

        // 1. Multi-step cache TTL (Item #8): App 500 + Keyless 429 must cache with short auth
        //    failure TTL (5s), NOT 60s unauth rate-limit TTL, and preserve real status 500!
        let pem = crate::github_app::test_helpers::generate_test_rsa_pem();
        let loaded_gen = f.app.policy.current().map(|l| l.generation).unwrap_or(1);
        let app_cfg = ap_core::config::GitHubApp {
            app_id: 999498,
            installation_id: 1,
            installations: std::collections::BTreeMap::new(),
            private_key_file: "/dev/null".to_string(),
            api_base_url: format!("https://{HOST}:{port}"),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 5,
            vend_route: "github".to_string(),
        };
        *f.app.github_app.write().unwrap() = Some(Arc::new(
            crate::github_app::AppTokenProvider::from_pem_bytes(
                app_cfg,
                &pem,
                f.app.client.clone(),
            )
            .unwrap(),
        ));
        f.app
            .github_app_generation
            .store(loaded_gen, std::sync::atomic::Ordering::SeqCst);

        let card_ttl = super::github_enrich::enrich_card_budgeted(
            &f.app,
            &route,
            "POST",
            "/repos/r2-ttl/repo/issues/1/comments",
            Some(br#"{"body":"test"}"#),
            Some("req-ttl"),
        )
        .await;
        assert_eq!(card_ttl.enrichment_status, "lookup_failed");
        {
            let cache = f.app.enrichment_cache.lock().unwrap();
            let (_, entry) = cache.values().next().expect("cached failure entry");
            assert_eq!(
                entry.ttl,
                Duration::from_secs(5),
                "transient App 500 + Keyless 429 must NOT overwrite cache TTL to 60s"
            );
        }
        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.app_failures_total, 1);
        assert_eq!(snap.unauth_failures_total, 1);
        assert_eq!(snap.rate_limited_total, 1);
        assert_eq!(snap.failures_total, 1);
        assert!(
            audit_records_498(&f).iter().any(|v| {
                v["event"] == "github_enrichment"
                    && v["request_id"] == "req-ttl"
                    && v["source"] == "app"
                    && v["status"] == 500
            }),
            "App MintStatus(500) must preserve real status=500 in structured audit log"
        );

        // 2. BudgetExhausted attribution (Item #11): does NOT attribute to app/pat/unauth tiers!
        let held_permits = f
            .app
            .enrichment_slots
            .clone()
            .acquire_many_owned(super::github_enrich::MAX_CONCURRENT_ENRICHMENTS as u32)
            .await
            .unwrap();
        let card_budget = super::github_enrich::enrich_card_budgeted(
            &f.app,
            &route,
            "POST",
            "/repos/r2-budget/repo/issues/99/comments",
            Some(br#"{"body":"test"}"#),
            Some("req-budget"),
        )
        .await;
        assert_eq!(card_budget.enrichment_status, "lookup_failed");
        let snap2 = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap2.failures_total, snap.failures_total + 1);
        assert_eq!(snap2.app_failures_total, snap.app_failures_total);
        assert_eq!(snap2.pat_failures_total, snap.pat_failures_total);
        assert_eq!(snap2.unauth_failures_total, snap.unauth_failures_total);
        drop(held_permits);

        // 3. Dry-run semaphore isolation (Item #10): exhausting dry_run_enrichment_slots leaves
        //    hold enrichment_slots completely unaffected!
        let dry_permits = f
            .app
            .dry_run_enrichment_slots
            .clone()
            .acquire_many_owned(super::github_enrich::MAX_CONCURRENT_ENRICHMENTS as u32)
            .await
            .unwrap();
        assert_eq!(
            f.app.enrichment_slots.available_permits(),
            super::github_enrich::MAX_CONCURRENT_ENRICHMENTS,
            "dry-run semaphore saturation must not starve real hold enrichment_slots"
        );
        drop(dry_permits);

        // 4. Deterministic Barrier/Notify singleflight test (Item #16): 6 concurrent callers -> 1 GET!
        *f.app.github_app.write().unwrap() = None;
        *f.app.enrichment_unauth_rate_limited_until.lock().unwrap() = None;
        let barrier = Arc::new(tokio::sync::Barrier::new(6));
        let mut handles = Vec::new();
        for i in 0..6 {
            let app = Arc::clone(&f.app);
            let r = route.clone();
            let b = Arc::clone(&barrier);
            handles.push(tokio::spawn(async move {
                b.wait().await;
                super::github_enrich::enrich_card_budgeted(
                    &app,
                    &r,
                    "POST",
                    "/repos/r2-sf/repo/issues/2/comments",
                    Some(br#"{"body":"burst"}"#),
                    Some(&format!("req-sf-{i}")),
                )
                .await
            }));
        }
        sf_entered.notified().await;
        // Deterministically wait until all 5 sibling tasks have subscribed to the inflight broadcast.
        loop {
            let subs: usize = f
                .app
                .enrichment_hold_inflight
                .lock()
                .unwrap()
                .values()
                .map(|tx| tx.receiver_count())
                .sum();
            if subs >= 5 {
                break;
            }
            tokio::task::yield_now().await;
        }
        sf_release.notify_one();
        for h in handles {
            let c = h.await.unwrap();
            assert_eq!(c.pr_title.as_deref(), Some("Barrier Coalesced Title"));
        }
        assert_eq!(
            sf_hits.load(Ordering::SeqCst),
            1,
            "6 concurrent Barrier-synchronized enrich_card_budgeted calls must coalesce into 1 upstream GET"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn production_path_gate_event_carries_scan_summary_and_tier_source_516() {
        fn make_store() -> sentinel_gate_core::GateStore {
            sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
                rp_id: "gate.example.test".to_string(),
                rp_name: "Sentinel".to_string(),
                expected_origin: "https://gate.example.test".to_string(),
                apple_app_id: "TEAM.com.example.sentinel".to_string(),
                server_public_key_b64: None,
                protocol_version: "1".to_string(),
                production_mode: true,
                require_passkey_session: false,
                owner_identities: Vec::new(),
            })
        }

        // Case 1: Pattern-escalated comment (infra_tailnet_ip + infra_tailnet_host)
        // must publish real scan.hits, scan.escalated=true, and tier_source="pattern: ...".
        let up = start_upstream().await;
        let mut ht = Ht::with("scan-source-pattern", &up, autopilot_opts("green", false)).await;
        let store = make_store();
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut ht.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let req = ht
            .builder(
                &ht.key,
                "POST",
                "/discord/repos/org/repo/issues/516/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"body":"endpoint 100.64.0.42 at demo.tail00000.ts.net:8444"}"#,
            ))
            .unwrap();
        let handler = tokio::spawn({
            let app = Arc::clone(&ht.app);
            async move { crate::passthrough::handle_inner(app, req, None).await }
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        let held_id = loop {
            if let Some(p) = ht.app.hold.list().into_iter().next() {
                break p.id;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "pattern-escalated request was not admitted into hold"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        let ev = store
            .get_event(&held_id, time::OffsetDateTime::now_utc())
            .expect("GateEvent must be published");
        assert_eq!(ev.risk, sentinel_gate_core::RiskLevel::Orange);
        assert_eq!(ev.scan.hits.get("infra_tailnet_ip"), Some(&1));
        assert_eq!(ev.scan.hits.get("infra_tailnet_host"), Some(&1));
        assert_eq!(ev.scan.hits.get("infra_host_port"), Some(&1));
        assert!(ev.scan.escalated);
        assert_eq!(
            ev.tier_source.as_deref(),
            Some("pattern: infra_tailnet_ip, infra_tailnet_host, infra_host_port")
        );

        let _ = ht.app.hold.deny(&held_id, "owner");
        let _ = handler.await;

        // Case 2: Policy-override escalated merge (zero pattern hits) must publish
        // empty scan.hits, scan.escalated=false, and tier_source="override: merge".
        let up2 = start_upstream().await;
        let mut opts2 = autopilot_opts("green", false);
        opts2.tail.push_str(
            r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PUT"]
decision = "hold"
path_patterns = ["/repos/*/*/pulls/*/merge"]
"#,
        );
        let mut ht2 = Ht::with("scan-source-override", &up2, opts2).await;
        let store2 = make_store();
        let apns2 =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut ht2.app, store2.clone())
                .expect("attach GateStore");
        apns2.set_publish_identity(Some("alice@example.ts.net".to_string()));

        let req2 = ht2
            .builder(&ht2.key, "PUT", "/discord/repos/org/repo/pulls/514/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let handler2 = tokio::spawn({
            let app = Arc::clone(&ht2.app);
            async move { crate::passthrough::handle_inner(app, req2, None).await }
        });

        let deadline2 = tokio::time::Instant::now() + Duration::from_secs(2);
        let held_id2 = loop {
            if let Some(p) = ht2.app.hold.list().into_iter().next() {
                break p.id;
            }
            assert!(
                tokio::time::Instant::now() < deadline2,
                "merge request was not admitted into hold"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        };

        let ev2 = store2
            .get_event(&held_id2, time::OffsetDateTime::now_utc())
            .expect("GateEvent must be published");
        assert_eq!(ev2.risk, sentinel_gate_core::RiskLevel::Orange);
        assert!(ev2.scan.hits.is_empty());
        assert!(!ev2.scan.escalated);
        assert_eq!(ev2.tier_source.as_deref(), Some("override: merge"));

        let _ = ht2.app.hold.deny(&held_id2, "owner");
        let _ = handler2.await;

        // Case 3 (B4-F3): HoldMode::Async end-to-end path carries scan_summary and tier_source
        // for BOTH pattern-escalated comments and override-escalated merges.
        let up3 = start_upstream().await;
        let mut opts3 = autopilot_opts("green", true);
        opts3.tail.push_str(
            r#"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["PUT"]
decision = "hold"
path_patterns = ["/repos/*/*/pulls/*/merge"]
"#,
        );
        let mut ht3 = Ht::with("scan-source-async", &up3, opts3).await;
        let store3 = make_store();
        let apns3 =
            crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut ht3.app, store3.clone())
                .expect("attach GateStore");
        apns3.set_publish_identity(Some("alice@example.ts.net".to_string()));

        // 3a. Async pattern-escalated comment -> 202 Accepted + real scan.hits + pattern tier_source.
        let req3a = ht3
            .builder(
                &ht3.key,
                "POST",
                "/discord/repos/org/repo/issues/516/comments",
            )
            .header("content-type", "application/json")
            .body(Body::from(
                r#"{"body":"endpoint 100.64.0.42 at demo.tail00000.ts.net:8444"}"#,
            ))
            .unwrap();
        let resp3a = crate::passthrough::handle_inner(Arc::clone(&ht3.app), req3a, None)
            .await
            .unwrap();
        assert_eq!(resp3a.status(), StatusCode::ACCEPTED);
        let body3a = axum::body::to_bytes(resp3a.into_body(), 64 * 1024)
            .await
            .unwrap();
        let id3a = serde_json::from_slice::<serde_json::Value>(&body3a).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let ev3a = store3
            .get_event(&id3a, time::OffsetDateTime::now_utc())
            .expect("Async pattern GateEvent must be published");
        assert_eq!(ev3a.risk, sentinel_gate_core::RiskLevel::Orange);
        assert_eq!(ev3a.scan.hits.get("infra_tailnet_ip"), Some(&1));
        assert_eq!(ev3a.scan.hits.get("infra_tailnet_host"), Some(&1));
        assert_eq!(ev3a.scan.hits.get("infra_host_port"), Some(&1));
        assert!(ev3a.scan.escalated);
        assert_eq!(
            ev3a.tier_source.as_deref(),
            Some("pattern: infra_tailnet_ip, infra_tailnet_host, infra_host_port")
        );
        let _ = ht3.app.hold.deny(&id3a, "owner");

        // 3b. Async override-escalated merge -> 202 Accepted + empty scan.hits + override: merge.
        let req3b = ht3
            .builder(&ht3.key, "PUT", "/discord/repos/org/repo/pulls/514/merge")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        let resp3b = crate::passthrough::handle_inner(Arc::clone(&ht3.app), req3b, None)
            .await
            .unwrap();
        assert_eq!(resp3b.status(), StatusCode::ACCEPTED);
        let body3b = axum::body::to_bytes(resp3b.into_body(), 64 * 1024)
            .await
            .unwrap();
        let id3b = serde_json::from_slice::<serde_json::Value>(&body3b).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();
        let ev3b = store3
            .get_event(&id3b, time::OffsetDateTime::now_utc())
            .expect("Async override GateEvent must be published");
        assert_eq!(ev3b.risk, sentinel_gate_core::RiskLevel::Orange);
        assert!(ev3b.scan.hits.is_empty());
        assert!(!ev3b.scan.escalated);
        assert_eq!(ev3b.tier_source.as_deref(), Some("override: merge"));
        let _ = ht3.app.hold.deny(&id3b, "owner");
    }

    #[tokio::test]
    async fn github_app_enrich_422_fallback_resolves_private_merge_card_and_app_bot_login_534() {
        let app_hits = Arc::new(AtomicUsize::new(0));
        let user_hits = Arc::new(AtomicUsize::new(0));
        let ci_hits = Arc::new(AtomicUsize::new(0));
        let mint_ci_422_hits = Arc::new(AtomicUsize::new(0));
        let mint_pr_ok_hits = Arc::new(AtomicUsize::new(0));
        let live_sha = Arc::new(Mutex::new("deadbeef534".to_string()));
        let merged_bodies: Arc<Mutex<Vec<serde_json::Value>>> = Arc::default();

        let ah = Arc::clone(&app_hits);
        let uh = Arc::clone(&user_hits);
        let ch = Arc::clone(&ci_hits);
        let m422 = Arc::clone(&mint_ci_422_hits);
        let mok = Arc::clone(&mint_pr_ok_hits);
        let ls = Arc::clone(&live_sha);
        let mb = Arc::clone(&merged_bodies);

        let (up, _recorded) = start_custom_https_mock(move |method, uri, headers, body| {
            let ah = Arc::clone(&ah);
            let uh = Arc::clone(&uh);
            let ch = Arc::clone(&ch);
            let m422 = Arc::clone(&m422);
            let mok = Arc::clone(&mok);
            let ls = Arc::clone(&ls);
            let mb = Arc::clone(&mb);
            async move {
                let auth = headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                    .map(|(_, v)| v.as_str())
                    .unwrap_or("");
                let json_hdr = vec![("content-type".to_string(), "application/json".to_string())];

                if method == "GET" && uri == "/app" {
                    ah.fetch_add(1, Ordering::SeqCst);
                    return (
                        200,
                        json_hdr,
                        serde_json::to_vec(&serde_json::json!({
                            "id": 999534,
                            "slug": "oab-sentinel-gate"
                        }))
                        .unwrap(),
                    );
                }
                if method == "GET" && uri == "/user" {
                    uh.fetch_add(1, Ordering::SeqCst);
                    return (
                        200,
                        json_hdr,
                        br#"{"login":"should-never-be-called"}"#.to_vec(),
                    );
                }
                if method == "GET" && uri == "/repos/priv-org/priv-repo/installation" {
                    return (200, json_hdr, br#"{"id":534001}"#.to_vec());
                }
                if method == "POST" && uri == "/app/installations/534001/access_tokens" {
                    let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    let perms = parsed["permissions"].as_object().unwrap();
                    if perms.contains_key("checks") || perms.contains_key("statuses") {
                        m422.fetch_add(1, Ordering::SeqCst);
                        return (
                            422,
                            json_hdr,
                            serde_json::to_vec(&serde_json::json!({
                                "message": "The permissions requested are not granted to this installation."
                            }))
                            .unwrap(),
                        );
                    }
                    let exp = crate::github_app::format_rfc3339_utc(
                        crate::github_app::unix_now_secs() + 3600,
                    );
                    if perms.get("pull_requests").and_then(|v| v.as_str()) == Some("write") {
                        return (
                            201,
                            json_hdr,
                            serde_json::to_vec(&serde_json::json!({
                                "token": "ghs_proxy_merge_write_534",
                                "expires_at": exp,
                                "repository_selection": "selected",
                                "repositories": [{ "name": "priv-repo" }],
                                "permissions": parsed["permissions"]
                            }))
                            .unwrap(),
                        );
                    }
                    mok.fetch_add(1, Ordering::SeqCst);
                    return (
                        201,
                        json_hdr,
                        serde_json::to_vec(&serde_json::json!({
                            "token": "ghs_enrich_pr_only_534",
                            "expires_at": exp,
                            "repository_selection": "selected",
                            "repositories": [{ "name": "priv-repo" }],
                            "permissions": { "pull_requests": "read", "metadata": "read" }
                        }))
                        .unwrap(),
                    );
                }
                if method == "GET" && uri == "/repos/priv-org/priv-repo/pulls/77" {
                    if auth == "Bearer ghs_enrich_pr_only_534" {
                        let sha = ls.lock().unwrap().clone();
                        return (
                            200,
                            json_hdr,
                            serde_json::to_vec(&serde_json::json!({
                                "title": "Private PR #77 title",
                                "user": { "login": "pr-author" },
                                "head": { "sha": sha },
                                "changed_files": 3,
                                "additions": 40,
                                "deletions": 10,
                                "body": "PR body excerpt",
                                "base": { "repo": { "private": true } }
                            }))
                            .unwrap(),
                        );
                    }
                    return (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec());
                }
                if method == "PUT" && uri == "/repos/priv-org/priv-repo/pulls/77/merge" {
                    let parsed: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    mb.lock().unwrap().push(parsed);
                    return (200, json_hdr, br#"{"merged":true}"#.to_vec());
                }
                if uri.contains("/status") || uri.contains("/check-runs") {
                    ch.fetch_add(1, Ordering::SeqCst);
                    return (403, json_hdr, br#"{"message":"Forbidden"}"#.to_vec());
                }
                (404, json_hdr, br#"{"message":"Not Found"}"#.to_vec())
            }
        })
        .await;

        use std::os::unix::fs::PermissionsExt;

        let dir = Scratch::new("app534_key");
        let pem_path = dir.path().join("app.pem");
        let pem = crate::github_app::test_helpers::generate_test_rsa_pem();
        std::fs::write(&pem_path, &pem).unwrap();
        std::fs::set_permissions(&pem_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let port = up.addr.port();
        let tail = format!(
            r#"
[github_app]
app_id = 999534
installation_id = 534001
private_key_file = "{}"
api_base_url = "https://{HOST}:{port}"
mint_timeout_secs = 5

[[route]]
name = "github"
host = "{HOST}"
port = {port}
mode = "passthrough"
upstream_auth = "github_app"
hold_mode = "async"
async_hold_secs = 30

[[grant]]
identity = "muse-pilot"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
"#,
            pem_path.display()
        );
        let opts = Opts {
            limits: Limits {
                hold: Duration::from_secs(30),
                max_total: 32,
                max_per_identity: 32,
                cooldown: Duration::ZERO,
            },
            tail,
            port: Some(if port == u16::MAX { port - 1 } else { port + 1 }),
            notifier: None,
            buttons: false,
            ..Opts::default()
        };
        let mut f = Ht::with("app534_enrich_422_and_bot_login", &up, opts).await;
        let loaded_gen = f.app.policy.current().map(|l| l.generation).unwrap_or(1);
        let app_cfg = ap_core::config::GitHubApp {
            app_id: 999534,
            installation_id: 534001,
            installations: std::collections::BTreeMap::new(),
            private_key_file: pem_path.display().to_string(),
            api_base_url: format!("https://{HOST}:{port}"),
            token_refresh_margin_secs: 300,
            mint_timeout_secs: 5,
            vend_route: "github".to_string(),
        };
        *f.app.github_app.write().unwrap() = Some(Arc::new(
            crate::github_app::AppTokenProvider::from_pem_bytes(
                app_cfg,
                &pem,
                f.app.client.clone(),
            )
            .unwrap(),
        ));
        f.app
            .github_app_generation
            .store(loaded_gen, std::sync::atomic::Ordering::SeqCst);

        let store = sentinel_gate_core::GateStore::new(sentinel_gate_core::GateConfig {
            rp_id: "gate.example.test".to_string(),
            rp_name: "Sentinel".to_string(),
            expected_origin: "https://gate.example.test".to_string(),
            apple_app_id: "TEAM.com.example.sentinel".to_string(),
            server_public_key_b64: None,
            protocol_version: "1".to_string(),
            production_mode: true,
            require_passkey_session: false,
            owner_identities: Vec::new(),
        });
        let apns = crate::apns_wiring::ApnsDaemonState::wire_from_env(&mut f.app, store.clone())
            .expect("attach GateStore");
        apns.set_publish_identity(Some("alice@example.ts.net".to_string()));

        // 1. Cold start: PUT merge with NO Authorization header on a github_app route.
        let mut req1 = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/priv-org/priv-repo/pulls/77/merge",
            )
            .header("content-type", "application/json")
            .header("x-sentinel-reason", "Merge private PR #77")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        req1.headers_mut().remove("authorization");

        let (p1, b1) = f.send(req1).await.unwrap();
        assert_eq!(p1.status.as_u16(), 202);
        let id1 = serde_json::from_slice::<serde_json::Value>(&b1).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let now = time::OffsetDateTime::now_utc();
        until(
            "GateEvent enriched via 422 fallback with title, private visibility, and bot login",
            || {
                store.get_event(&id1, now).is_ok_and(|ev| {
                    ev.github_login.is_some()
                        && ev.visibility.is_some()
                        && ev.title.contains("Private PR #77 title")
                })
            },
        )
        .await;

        let ev1 = store.get_event(&id1, now).unwrap();
        assert_eq!(ev1.title, "Private PR #77 title");
        assert!(
            !ev1.title
                .contains(crate::card_display::MERGE_UNPINNED_SHA_BADGE),
            "422-fallback pinned merge card must NOT display unpinned SHA badge: {}",
            ev1.title
        );
        assert_eq!(ev1.visibility.as_deref(), Some("private"));
        assert_eq!(ev1.github_login.as_deref(), Some("oab-sentinel-gate[bot]"));

        // Verify stored GitHubCard fields resolved via EnrichSource::App and SHA pinning is active.
        let route = f
            .app
            .policy
            .current()
            .unwrap()
            .cfg
            .routes
            .iter()
            .find(|r| r.name == "github")
            .unwrap()
            .clone();
        let card1 = f
            .app
            .hold
            .view(&id1)
            .expect("pending view")
            .content
            .expect("content")
            .github_card
            .expect("github_card");
        assert_eq!(card1.pr_title.as_deref(), Some("Private PR #77 title"));
        assert_eq!(card1.pr_author.as_deref(), Some("pr-author"));
        assert_eq!(card1.head_sha.as_deref(), Some("deadbeef534"));
        assert_eq!(card1.head_sha_authenticated, Some(true));
        assert!(
            !ap_core::github::merge_is_unpinned_passthrough(&route, &card1),
            "422-fallback App enrichment must restore #435 SHA pinning (not unpinned passthrough)"
        );
        assert_eq!(card1.diff_stat.as_deref(), Some("3 files (+40/-10)"));
        assert_eq!(card1.body_excerpt.as_deref(), Some("PR body excerpt"));
        assert_eq!(card1.repo_private, Some(true));
        assert_eq!(card1.enrichment_status, "partial");

        let snap = f.app.enrichment_metrics.snapshot();
        assert_eq!(snap.app_success_total, 1);
        assert_eq!(snap.app_failures_total, 0);
        assert_eq!(snap.unauth_failures_total, 0);
        assert_eq!(mint_ci_422_hits.load(Ordering::SeqCst), 1);
        assert_eq!(mint_pr_ok_hits.load(Ordering::SeqCst), 1);
        assert_eq!(
            ci_hits.load(Ordering::SeqCst),
            0,
            "downgraded PR-only token must skip /status and /check-runs sub-calls"
        );
        assert_eq!(
            user_hits.load(Ordering::SeqCst),
            0,
            "GET /user must NEVER be called under upstream_auth=github_app"
        );
        assert_eq!(app_hits.load(Ordering::SeqCst), 1);

        // 2. Warm cache: PUT merge with a dummy surrogate Authorization header must immediately
        //    publish github_login = Some("oab-sentinel-gate[bot]") and NEVER call GET /user.
        let mut req2 = f
            .builder(
                &f.key,
                "PUT",
                "/github/repos/priv-org/priv-repo/pulls/77/merge",
            )
            .header("content-type", "application/json")
            .header("x-sentinel-reason", "Second merge with surrogate header")
            .body(Body::from(r#"{"merge_method":"squash"}"#))
            .unwrap();
        req2.headers_mut().insert(
            "authorization",
            "Bearer dummy-surrogate-token".parse().unwrap(),
        );

        let (p2, b2) = f.send(req2).await.unwrap();
        assert_eq!(p2.status.as_u16(), 202);
        let id2 = serde_json::from_slice::<serde_json::Value>(&b2).unwrap()["request_id"]
            .as_str()
            .unwrap()
            .to_string();

        let immediate = store
            .get_event(&id2, time::OffsetDateTime::now_utc())
            .expect("immediate warm-cache GateEvent");
        assert_eq!(
            immediate.github_login.as_deref(),
            Some("oab-sentinel-gate[bot]"),
            "warm-cache github_app hold must carry bot login on initial publish"
        );
        assert_eq!(
            user_hits.load(Ordering::SeqCst),
            0,
            "GET /user must NEVER be called even when caller sends dummy Authorization header"
        );
        assert_eq!(
            app_hits.load(Ordering::SeqCst),
            1,
            "warm cache must not re-fetch GET /app"
        );

        // Wait for id2's GitHubCard enrichment (hits cache) before testing #435 SHA revalidation.
        until("id2 enriched with head_sha", || {
            f.app
                .hold
                .view(&id2)
                .and_then(|v| v.content)
                .and_then(|c| c.github_card)
                .is_some_and(|c| c.head_sha.as_deref() == Some("deadbeef534"))
        })
        .await;

        // 3. #435 enforce_merge_head_sha revalidation succeeds when live SHA matches pinned SHA.
        assert_eq!(
            f.app.hold.approve(&id1, "owner").await,
            ApproveResult::Success
        );
        until("id1 merge forwarded with pinned sha", || {
            merged_bodies.lock().unwrap().len() == 1
        })
        .await;
        assert_eq!(
            merged_bodies.lock().unwrap()[0]["sha"].as_str(),
            Some("deadbeef534"),
            "approved merge must pin the authenticated head_sha"
        );

        // 4. #435 enforce_merge_head_sha rejects approval if live head SHA moved after hold!
        *live_sha.lock().unwrap() = "moved_sha_999".to_string();
        assert_eq!(
            f.app.hold.approve(&id2, "owner").await,
            ApproveResult::ConnectFailed
        );
        until("id2 rejected with head_sha_mismatch", || {
            audit_records_498(&f).iter().any(|r| {
                r.get("request_id").and_then(|v| v.as_str()) == Some(id2.as_str())
                    && r.get("transition").and_then(|v| v.as_str()) == Some("head_sha_mismatch")
            })
        })
        .await;
        assert_eq!(
            merged_bodies.lock().unwrap().len(),
            1,
            "moved head SHA must block forwarding a second merge"
        );
    }
}
