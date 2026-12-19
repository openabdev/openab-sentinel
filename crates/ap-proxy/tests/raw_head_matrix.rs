//! Black-box wire-level TCP test matrix (F01–F24) for `ap_proxy::raw_head::RawHeadGate`.
//!
//! Spawns a real loopback TCP listener backed by `RawHeadGate::serve_one_http1` and a counting
//! hyper service. Every rejected case verifies:
//! - the expected minimal HTTP error status (`400`, `408`, or `431`) with `Connection: close`,
//! - immediate socket close (EOF), and
//! - zero handler invocations (B11: unvalidated input never reaches classification/policy/hold).
//!
//! See `docs/design/direct-bind-raw-head-gate.md`.

use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ap_proxy::raw_head::{RawHeadGate, RawHeadLimits};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::service::service_fn;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Default)]
struct SpyState {
    calls: AtomicUsize,
    seen: Mutex<Vec<(String, Vec<u8>)>>,
}

struct TestServer {
    addr: SocketAddr,
    spy: Arc<SpyState>,
    handle: JoinHandle<()>,
}

impl TestServer {
    async fn spawn(limits: RawHeadLimits) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local_addr");
        let spy = Arc::new(SpyState::default());
        let spy_bg = Arc::clone(&spy);

        let handle = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.expect("accept");
            let spy_svc = Arc::clone(&spy_bg);
            let svc = service_fn(move |req: Request<Incoming>| {
                let spy_req = Arc::clone(&spy_svc);
                async move {
                    spy_req.calls.fetch_add(1, Ordering::SeqCst);
                    let path = req.uri().path().to_owned();
                    let body = req
                        .into_body()
                        .collect()
                        .await
                        .expect("collect body")
                        .to_bytes()
                        .to_vec();
                    let reply_len = body.len();
                    spy_req.seen.lock().unwrap().push((path.clone(), body));
                    let resp_body = format!("ok:{path}:{reply_len}");
                    Ok::<_, Infallible>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .body(Full::new(Bytes::from(resp_body)))
                            .unwrap(),
                    )
                }
            });
            let _ = RawHeadGate::serve_one_http1(stream, limits, svc).await;
        });

        Self { addr, spy, handle }
    }

    async fn finish(self) -> Arc<SpyState> {
        let _ = tokio::time::timeout(Duration::from_secs(5), self.handle).await;
        self.spy
    }
}

async fn send_and_read_all(raw: &[u8]) -> (Vec<u8>, Arc<SpyState>) {
    send_and_read_all_with_limits(raw, RawHeadLimits::default()).await
}

async fn send_and_read_all_with_limits(
    raw: &[u8],
    limits: RawHeadLimits,
) -> (Vec<u8>, Arc<SpyState>) {
    let server = TestServer::spawn(limits).await;
    let mut client = TcpStream::connect(server.addr).await.expect("connect");
    client.write_all(raw).await.expect("write");
    client.flush().await.expect("flush");
    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.expect("read_to_end");
    let spy = server.finish().await;
    (resp, spy)
}

fn assert_rejected(resp: &[u8], expected_status: u16, spy: &SpyState, case_id: &str) {
    let text = String::from_utf8_lossy(resp);
    let expected_prefix = format!("HTTP/1.1 {expected_status} ");
    assert!(
        text.starts_with(&expected_prefix),
        "{case_id}: expected status {expected_status}, got: {text:?}"
    );
    assert!(
        text.contains("Connection: close\r\n"),
        "{case_id}: missing Connection: close header in: {text:?}"
    );
    assert_eq!(
        spy.calls.load(Ordering::SeqCst),
        0,
        "{case_id}: rejected request must never reach handler"
    );
}

#[tokio::test]
async fn f01_cl_te() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F01");
}

#[tokio::test]
async fn f02_te_cl() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F02");
}

#[tokio::test]
async fn f03_get_with_cl_and_te() {
    let raw = b"GET /x HTTP/1.1\r\nHost: h\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F03");
}

#[tokio::test]
async fn f04_duplicate_identical_content_length() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F04");
}

#[tokio::test]
async fn f05_duplicate_differing_content_length() {
    let raw =
        b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 8\r\n\r\n12345678";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F05");
}

#[tokio::test]
async fn f06_comma_content_length() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5, 5\r\n\r\nhello";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F06");
}

#[tokio::test]
async fn f07_plus_signed_content_length() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: +5\r\n\r\nhello";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F07");
}

#[tokio::test]
async fn f08_multi_transfer_encoding() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F08");
}

#[tokio::test]
async fn f09_duplicate_transfer_encoding() {
    let raw = b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F09");
}

#[tokio::test]
async fn f10_ows_transfer_encoding() {
    for (label, raw) in [
        (
            "F10-leading-extra-sp",
            &b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding:  chunked\r\n\r\n0\r\n\r\n"[..],
        ),
        (
            "F10-trailing-sp",
            &b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked \r\n\r\n0\r\n\r\n"[..],
        ),
        (
            "F10-leading-htab",
            &b"POST /x HTTP/1.1\r\nHost: h\r\nTransfer-Encoding:\tchunked\r\n\r\n0\r\n\r\n"[..],
        ),
    ] {
        let (resp, spy) = send_and_read_all(raw).await;
        assert_rejected(&resp, 400, &spy, label);
    }
}

#[tokio::test]
async fn f11_bare_lf() {
    let raw = b"GET /x HTTP/1.1\nHost: h\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F11");
}

#[tokio::test]
async fn f12_bare_cr() {
    let raw = b"GET /x HTTP/1.1\rHost: h\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F12");
}

#[tokio::test]
async fn f13_obs_fold() {
    for (label, raw) in [
        (
            "F13-sp",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n continued\r\n\r\n"[..],
        ),
        (
            "F13-htab",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n\tcontinued\r\n\r\n"[..],
        ),
    ] {
        let (resp, spy) = send_and_read_all(raw).await;
        assert_rejected(&resp, 400, &spy, label);
    }
}

#[tokio::test]
async fn f14_space_before_colon() {
    let raw = b"GET /x HTTP/1.1\r\nHost: h\r\nX-Test : 1\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F14");
}

#[tokio::test]
async fn f15_nul_ctl_non_ascii() {
    for (label, raw) in [
        (
            "F15-nul",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-Bad: a\x00b\r\n\r\n"[..],
        ),
        (
            "F15-ctl",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-Bad: a\x01b\r\n\r\n"[..],
        ),
        (
            "F15-del",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-Bad: a\x7fb\r\n\r\n"[..],
        ),
        (
            "F15-non-ascii",
            &b"GET /x HTTP/1.1\r\nHost: h\r\nX-Bad: a\x80b\r\n\r\n"[..],
        ),
    ] {
        let (resp, spy) = send_and_read_all(raw).await;
        assert_rejected(&resp, 400, &spy, label);
    }
}

#[tokio::test]
async fn f16_duplicate_and_missing_host() {
    let (resp, spy) = send_and_read_all(b"GET /x HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").await;
    assert_rejected(&resp, 400, &spy, "F16-dup");

    let (resp, spy) = send_and_read_all(b"GET /x HTTP/1.1\r\n\r\n").await;
    assert_rejected(&resp, 400, &spy, "F16-missing");
}

#[tokio::test]
async fn f17_double_sp_request_line() {
    let raw = b"GET  /x HTTP/1.1\r\nHost: h\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F17");
}

#[tokio::test]
async fn f18_absolute_form_request_target() {
    let raw = b"GET http://example.com/x HTTP/1.1\r\nHost: example.com\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    assert_rejected(&resp, 400, &spy, "F18");
}

#[tokio::test]
async fn f19_pipelining_first_request_only_and_close() {
    // Only the 1st request is processed, connection closes immediately after response,
    // and the 2nd pipelined request never reaches the handler (keep_alive = false).
    let raw = b"GET /first HTTP/1.1\r\nHost: h\r\n\r\nGET /second HTTP/1.1\r\nHost: h\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    let text = String::from_utf8_lossy(&resp);

    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n"),
        "F19: unexpected {text:?}"
    );
    assert!(
        text.to_ascii_lowercase().contains("connection: close\r\n"),
        "F19: missing connection: close in {text:?}"
    );
    assert!(
        text.ends_with("ok:/first:0"),
        "F19: unexpected body {text:?}"
    );
    assert!(
        !text.contains("/second"),
        "F19: second pipelined request must not be served: {text:?}"
    );
    assert_eq!(
        spy.calls.load(Ordering::SeqCst),
        1,
        "F19: only the 1st request may reach the handler"
    );
    let seen = spy.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/first");
    assert!(seen[0].1.is_empty());
}

#[tokio::test]
async fn f20_trailing_bytes_first_request_only_and_close() {
    // Only the 1st request is processed, connection closes immediately after response,
    // and trailing bytes beyond Content-Length never reach the handler (keep_alive = false).
    let raw = b"POST /only HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhelloGET /smuggled HTTP/1.1\r\nHost: h\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    let text = String::from_utf8_lossy(&resp);

    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n"),
        "F20: unexpected {text:?}"
    );
    assert!(
        text.to_ascii_lowercase().contains("connection: close\r\n"),
        "F20: missing connection: close in {text:?}"
    );
    assert!(
        text.ends_with("ok:/only:5"),
        "F20: unexpected body {text:?}"
    );
    assert!(
        !text.contains("/smuggled"),
        "F20: trailing bytes must not be served as a second request: {text:?}"
    );
    assert_eq!(
        spy.calls.load(Ordering::SeqCst),
        1,
        "F20: only the 1st request may reach the handler"
    );
    let seen = spy.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, "/only");
    assert_eq!(seen[0].1, b"hello");
}

#[tokio::test]
async fn f21_slowloris_byte_drip_timeout() {
    let limits = RawHeadLimits {
        header_read: Duration::from_millis(200),
        ..RawHeadLimits::default()
    };
    let server = TestServer::spawn(limits).await;
    let mut client = TcpStream::connect(server.addr).await.expect("connect");

    // Drip bytes slower than the total wall-clock header_read deadline.
    for chunk in [b"GET /slow ".as_slice(), b"HTTP/1.1\r\n", b"Host: "] {
        let _ = client.write_all(chunk).await;
        let _ = client.flush().await;
        tokio::time::sleep(Duration::from_millis(90)).await;
    }

    let mut resp = Vec::new();
    client.read_to_end(&mut resp).await.expect("read_to_end");
    let spy = server.finish().await;
    assert_rejected(&resp, 408, &spy, "F21");
}

#[tokio::test]
async fn f22_oversized_head_and_too_many_headers() {
    // > 16 KiB head -> 431
    let mut big = Vec::with_capacity(17 * 1024);
    big.extend_from_slice(b"GET /big HTTP/1.1\r\nHost: h\r\nX-Pad: ");
    big.extend(std::iter::repeat_n(b'a', 17 * 1024));
    big.extend_from_slice(b"\r\n\r\n");
    let (resp, spy) = send_and_read_all(&big).await;
    assert_rejected(&resp, 431, &spy, "F22-oversized-head");

    // > 64 headers -> 431
    let mut many = Vec::new();
    many.extend_from_slice(b"GET /many HTTP/1.1\r\nHost: h\r\n");
    for i in 0..64 {
        many.extend_from_slice(format!("X-H-{i}: v\r\n").as_bytes());
    }
    many.extend_from_slice(b"\r\n");
    let (resp, spy) = send_and_read_all(&many).await;
    assert_rejected(&resp, 431, &spy, "F22-too-many-headers");
}

#[tokio::test]
async fn f23_happy_path_get_and_post_content_length() {
    let (resp, spy) = send_and_read_all(b"GET /ping HTTP/1.1\r\nHost: h\r\n\r\n").await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "F23-get: {text:?}");
    assert!(text.ends_with("ok:/ping:0"), "F23-get: {text:?}");
    assert_eq!(spy.calls.load(Ordering::SeqCst), 1);

    let (resp, spy) = send_and_read_all(
        b"POST /data HTTP/1.1\r\nHost: h\r\nContent-Length: 11\r\n\r\nhello world",
    )
    .await;
    let text = String::from_utf8_lossy(&resp);
    assert!(
        text.starts_with("HTTP/1.1 200 OK\r\n"),
        "F23-post: {text:?}"
    );
    assert!(text.ends_with("ok:/data:11"), "F23-post: {text:?}");
    assert_eq!(spy.calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.seen.lock().unwrap()[0].1, b"hello world");
}

#[tokio::test]
async fn f24_happy_path_post_chunked() {
    let raw = b"POST /chunked HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (resp, spy) = send_and_read_all(raw).await;
    let text = String::from_utf8_lossy(&resp);
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "F24: {text:?}");
    assert!(text.ends_with("ok:/chunked:11"), "F24: {text:?}");
    assert_eq!(spy.calls.load(Ordering::SeqCst), 1);
    assert_eq!(spy.seen.lock().unwrap()[0].1, b"hello world");
}
