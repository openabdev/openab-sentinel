# Direct-Bind Pre-Hyper `RawHeadGate` Design (`#109`)

- **Issue**: `openabdev/openab-sentinel#109`
- **Parent design record**: `openabdev/openab-sentinel#107` (owner ruling 2026-12-19: direct-bind, no B-http interim)
- **Prior context**: `docs/design/muse-gated-passthrough.md` §3.1 (known parser-differential gap while behind `tailscale serve`)
- **Decision**: **Option A — pre-hyper `RawHeadGate<S>` + `http1::Builder::new().keep_alive(false)`** on the direct-bind listener accept path.

## 1. Decision & Rationale (Option A vs Option B / C)

When the proxy listener moves off loopback (`tailscale serve`) onto a direct tailnet bind (`#110`), untrusted peers can send raw HTTP/1.1 bytes directly to `hyper`. In `muse-gated-passthrough.md` §3.1 we recorded that `hyper`:
1. Accepts bare `\n` line endings.
2. Collapses identical duplicate `Content-Length` headers into a single header.
3. Normalizes/accepts forms whose differential was tolerable only because `tailscale serve` fronted the listener.

Three options were evaluated:

| Option | Summary | Verdict |
|---|---|---|
| **Option A (Chosen)** | Single-pass `RawHeadGate<S>` stream wrapper in front of `hyper`, paired with `http1::Builder::new().keep_alive(false)`. | **Approved.** Small, auditable, zero extra dependencies, replays unmodified wire bytes on pass, enforces strict framing before `hyper` or any application code sees a single byte, and eliminates cross-request framing desync completely. |
| **Option B** | Re-argue acceptance of `hyper`'s lenient parsing without a scanner. | Rejected. Direct-bind removes the `tailscale serve` front; leaving bare LF, identical duplicate `Content-Length`, and CL+TE combinations reachable violates the `#107` / B11 requirement. |
| **Option C** | Replace `hyper`'s HTTP/1.1 parser with a full custom HTTP parser or proxy. | Rejected. Much larger attack surface, maintenance cost, and semantic drift vs. `hyper` without extra benefit for our single-request-per-connection model. |

### `keep_alive(false)` Trade-Off & Revisit Trigger

Pairing `RawHeadGate<S>` with `hyper::server::conn::http1::Builder::new().keep_alive(false)` means **each TCP/TLS connection processes at most one request head** and is closed immediately after the response is sent.

- **Security benefit**: eliminates an entire class of HTTP/1.1 request-smuggling bugs (keep-alive framing desync, pipelined second-request injection, and trailing-byte carryover into a subsequent request head). `RawHeadGate` only ever needs to validate a single head per connection.
- **Cost**: one TCP + TLS handshake per request on the direct-bind tailnet listener.
- **Trigger to revisit**: **only if measured tailnet latency becomes a bottleneck**. Any future decision to re-enable HTTP/1.1 keep-alive would require re-validating every subsequent request head boundary on the same stream and extending the black-box matrix accordingly.

## 2. Direct-Bind Connection Pipeline Order

The direct-bind listener (`#110`) executes these stages strictly in order:

```text
TCP accept
  → Semaphore (connection concurrency cap)
  → WhoIs / self-deny check
  → TLS handshake (5s wall-clock deadline)
  → RawHeadGate<S> (10s wall-clock head deadline, 16 KiB max head, 64 max headers)
  → hyper HTTP/1.1 (keep_alive = false)
  → gated passthrough / classifier / policy / hold
```

### B11 Compliance (Unvalidated Input Isolation)

`RawHeadGate::accept` (invoked internally by `RawHeadGate::serve_one_http1`) runs **before** `hyper` reads a single byte from the decrypted stream:
- On any rejection, `RawHeadGate` writes a minimal static response:
  - `HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n` (syntax / framing / smuggling rejections)
  - `HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n` (`head_too_large`, `too_many_headers`)
  - `HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n` (`header_read_timeout`)
- It then flushes and shuts down the stream best-effort (bounded by a 2s write timeout).
- **Classifier, policy, and hold machinery are never invoked.**
- **`RawHeadError` carries no raw header names or values** — only static `reason_code()` strings — so logging rejections can never leak untrusted bytes or credentials.
- On pass, `RawHeadGate<S>` implements `AsyncRead + AsyncWrite` and replays the **exact unmodified buffered bytes** (including any body or pipelined bytes read in the same chunk) followed by the underlying stream.

The existing loopback listener behavior is intentionally unchanged. `RawHeadGate<S>`, `RawHeadLimits`, `RawHeadError`, `RawHeadServeError` (implementing `std::error::Error::source()`), and `RawHeadGate::serve_one_http1` are exported from `ap_proxy::raw_head`.

### Structural Single-Request API Invariant & `#110` Integration Contract

- `RawHeadGate::accept` is private to `raw_head.rs`, `validate_raw_head` is `pub(crate)`, and `RawHeadGate<S>` keeps its fields private with no `into_inner` or `buffered_head` escape hatches. **`RawHeadGate::serve_one_http1` is the only entry point** (internal or external) for serving a connection, and it unconditionally enforces `hyper::server::conn::http1::Builder::new().keep_alive(false)`. No caller — including sibling modules in `ap-proxy` — can accidentally attach `keep_alive(true)`.
- **No `axum::serve` bypass**: the direct-bind listener (`#110`) must **never** call `axum::serve(...)`, which would hand the raw TLS stream directly to `hyper` and bypass `RawHeadGate`. Instead, after the TLS handshake completes, `#110` adapts the handler into a `hyper::service::Service` (e.g., `hyper::service::service_fn(|req| passthrough::handle(Arc::clone(&app), req.map(Body::new)))`, matching `crates/ap-proxy/src/listener/public.rs`, or an `axum::Router` adapted via `service_fn` / `TowerToHyperService`) and passes it directly to `RawHeadGate::serve_one_http1(tls_stream, limits, svc)`.
- **Graceful shutdown contract**: `#110` stops accepting new sockets when its `watch::Receiver<bool>` shutdown signal fires (using `tokio::select!` on `listener.accept()`). For already-accepted connections, each task holds a semaphore permit (`OwnedSemaphorePermit`) until `RawHeadGate::serve_one_http1` returns; because `keep_alive(false)` caps every connection at a single request, in-flight requests drain naturally when the handler finishes without needing a keep-alive idle-close signal (and `#110` can bound total drain time with its existing `request_deadline_secs` wait on `permits.acquire_many(max_connections)`).

## 3. Slowloris & Resource Limits

| Control | Default | Behavior | Owner |
|---|---|---|---|
| TLS handshake deadline | `5s` | Handshake aborted and socket dropped before `RawHeadGate` runs. | Direct listener (`#110`) |
| `RawHeadLimits::header_read` | `10s` | Single **wall-clock** deadline (`tokio::time::timeout_at`) covering the entire head read up to `\r\n\r\n`. Byte-drip Slowloris clients cannot reset the timer. Returns `408` and closes. **Not double-fed into `hyper`**: because `RawHeadGate` buffers the full head before `hyper` reads a byte and `keep_alive(false)` forbids a second head, `RawHeadGate` solely owns the raw-head deadline. | `RawHeadGate` (`#109`) |
| `RawHeadLimits::max_head_bytes` | `16 KiB` (`16384`) | Hard cap on head length through `\r\n\r\n` (a valid head of exactly `16384` bytes followed by body bytes is accepted). Exceeding returns `431` and closes. | `RawHeadGate` (`#109`) |
| `RawHeadLimits::max_headers` | `64` | Hard cap on header lines (excluding the request line). Exceeding returns `431` and closes. | `RawHeadGate` (`#109`) |
| Error response write timeout | `2s` | Bounds flush/shutdown on rejection so a peer that stops reading cannot pin a task. | `RawHeadGate` (`#109`) |
| Body read deadline | Listener / handler | Applied after `RawHeadGate` passes valid head; owned by the direct listener / passthrough issue. | Direct listener (`#110`) |

## 4. Validation Rules Enforced Before `hyper`

1. Single-pass read up to `\r\n\r\n` within wall-clock deadline and size cap.
2. Reject bare `\n` (not preceded by `\r`) and bare `\r` (not followed by `\n`) incrementally during read.
3. Reject `obs-fold` (header line starting with SP `0x20` or HTAB `0x09`).
4. Request line must have:
   - No CTL (`< 0x20`, `0x7f`) or non-ASCII (`>= 0x80`) bytes (HTAB disallowed in request line).
   - Exactly two single SP (`0x20`) bytes separating `<method> <target> <version>`.
   - Non-empty RFC 9110 `tchar` method.
   - Origin-form target starting with `/` (rejects `absolute-form` / `authority-form`).
   - Exact version `HTTP/1.1`.
5. Header lines must have:
   - Non-empty name containing only RFC 9110 `tchar` (no whitespace before `:`, no missing `:`).
   - Value bytes limited to HTAB (`0x09`) and `0x20..=0x7e` (rejects NUL, other CTLs, DEL, and `>= 0x80`).
6. ASCII case-insensitive framing header checks:
   - `Content-Length` AND `Transfer-Encoding` both present → `cl_and_te` (`400`).
   - `Content-Length` count > 1 (even identical values) → `duplicate_content_length` (`400`).
   - Single `Content-Length` not strictly ASCII digits `[0-9]+` → `invalid_content_length` (`400`).
   - `Transfer-Encoding` count > 1, or value (after stripping at most one SP immediately after `:`) not exact ASCII case-insensitive `chunked` (rejects extra OWS, multi-codings, `gzip`, etc.) → `invalid_transfer_encoding` (`400`).
   - `Host` count != 1 → `invalid_host_count` (`400`).

## 5. Black-Box Test Matrix (`F01–F24`)

Implemented in `crates/ap-proxy/tests/raw_head_matrix.rs` over real loopback TCP sockets driving `RawHeadGate::serve_one_http1` in front of a counting handler (asserting handler invocation count == `0` for every rejected case and `1` for accepted/truncated cases).

| ID | Case | Expected Status | Handler Calls |
|---|---|---|---|
| **F01** | `CL.TE` (`Content-Length: 4` + `Transfer-Encoding: chunked`) | `400` | `0` |
| **F02** | `TE.CL` (`Transfer-Encoding: chunked` + `Content-Length: 4`) | `400` | `0` |
| **F03** | `GET` with both `Content-Length` and `Transfer-Encoding` | `400` | `0` |
| **F04** | Duplicate identical `Content-Length: 4` | `400` | `0` |
| **F05** | Duplicate differing `Content-Length: 4` / `Content-Length: 8` | `400` | `0` |
| **F06** | Comma-separated `Content-Length: 5, 5` | `400` | `0` |
| **F07** | Signed `Content-Length: +5` | `400` | `0` |
| **F08** | Multi-coding `Transfer-Encoding: gzip, chunked` | `400` | `0` |
| **F09** | Duplicate `Transfer-Encoding: chunked` | `400` | `0` |
| **F10** | Extra OWS `Transfer-Encoding:  chunked` / trailing SP / HTAB | `400` | `0` |
| **F11** | Bare `\n` line ending | `400` | `0` |
| **F12** | Bare `\r` line ending | `400` | `0` |
| **F13** | `obs-fold` continuation line (SP and HTAB) | `400` | `0` |
| **F14** | Whitespace before colon (`X-Test : 1`) | `400` | `0` |
| **F15** | NUL (`0x00`), CTL (`0x01`/`0x7f`), non-ASCII (`0x80`) in header value | `400` | `0` |
| **F16** | Duplicate `Host` header (and missing `Host` header) | `400` | `0` |
| **F17** | Double SP in request line (`GET  / HTTP/1.1`) | `400` | `0` |
| **F18** | Absolute-form request target (`GET http://example.com/ HTTP/1.1`) | `400` | `0` |
| **F19** | Pipelined 2nd request after valid 1st request | `200` then EOF | `1` (1st only; 2nd never reaches handler) |
| **F20** | Trailing garbage bytes after valid `Content-Length` body | `200` then EOF | `1` (1st only; trailing bytes never reach handler) |
| **F21** | Byte-drip Slowloris exceeding wall-clock `header_read` deadline | `408` | `0` |
| **F22** | Oversized head (`> 16 KiB`) and too many headers (`> 64`) | `431` | `0` |
| **F23** | Happy-path `GET` and `POST` with `Content-Length` | `200` | `1` |
| **F24** | Happy-path `POST` with `Transfer-Encoding: chunked` | `200` | `1` |

## 6. Fuzz Target (`fuzz/fuzz_targets/raw_head.rs`)

Matches the existing `canon_*` cargo-fuzz targets outside the root workspace:
- **No-panic on arbitrary bytes**: feeds raw bytes into both `HeadScanner` and `validate_raw_head`.
- **Accepted-input invariant**: independently verifies every accepted head satisfies strict CRLF framing, size/header caps, RFC 9110 `tchar` method and header names, allowed value bytes, single `Host`, and non-ambiguous `Content-Length` / `Transfer-Encoding: chunked`.
- **Split-position invariance**: exhaustively checks every 2-chunk split offset for inputs `<= 512` bytes and deterministic multi-chunk splits (small strides, CRLF-adjacent boundaries, and `max_head_bytes` boundaries) up to and past the `16 KiB` head cap. Wired into `.github/workflows/fuzz.yml` with `-max_len=16400`.
