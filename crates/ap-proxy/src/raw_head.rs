//! Pre-hyper HTTP/1.1 raw-head validator (`RawHeadGate`).
//!
//! Reads a single request head (up to `\r\n\r\n`) under a wall-clock deadline and hard size/count
//! caps before `hyper` sees a single byte. On failure, writes a minimal HTTP error response with
//! `Connection: close` and closes the stream without invoking classification, policy, or hold
//! logic and without logging raw header values. On success, replays the exact unmodified buffered
//! bytes followed by the underlying stream bytes via `AsyncRead` + `AsyncWrite`.
//!
//! Designed to be paired with `hyper::server::conn::http1::Builder::new().keep_alive(false)` so
//! every connection parses at most one request head (eliminating cross-request framing desync).
//! See `docs/design/direct-bind-raw-head-gate.md`.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{timeout, timeout_at, Instant};

/// Default wall-clock deadline for receiving a complete request head (`\r\n\r\n`).
pub const DEFAULT_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// Default maximum raw head size in bytes (including request line, headers, and `\r\n\r\n`).
pub const DEFAULT_MAX_HEAD_BYTES: usize = 16 * 1024;
/// Default maximum number of header lines (excluding the request line).
pub const DEFAULT_MAX_HEADERS: usize = 64;
/// Upper bound on sending the minimal rejection response and closing the socket.
const ERROR_WRITE_TIMEOUT: Duration = Duration::from_secs(2);

/// Limits enforced by [`RawHeadGate`] before `hyper` reads from the connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RawHeadLimits {
    /// Total wall-clock deadline for reading the complete request head.
    pub header_read: Duration,
    /// Maximum allowed length of the request head up to and including `\r\n\r\n`.
    pub max_head_bytes: usize,
    /// Maximum allowed number of header lines.
    pub max_headers: usize,
}

impl Default for RawHeadLimits {
    fn default() -> Self {
        Self {
            header_read: DEFAULT_HEADER_READ_TIMEOUT,
            max_head_bytes: DEFAULT_MAX_HEAD_BYTES,
            max_headers: DEFAULT_MAX_HEADERS,
        }
    }
}

/// Reason a connection was rejected by [`RawHeadGate`].
///
/// Intentionally carries no raw header names or values so error formatting and logging can never
/// leak untrusted wire bytes or credentials.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RawHeadError {
    /// Reading the request head exceeded `RawHeadLimits::header_read`.
    HeaderReadTimeout,
    /// Peer closed the connection before sending a complete request head.
    UnexpectedEof,
    /// Underlying I/O error while reading the request head.
    Io(io::ErrorKind),
    /// Request head exceeded `RawHeadLimits::max_head_bytes`.
    HeadTooLarge,
    /// Number of header lines exceeded `RawHeadLimits::max_headers`.
    TooManyHeaders,
    /// Bare `\n` (not preceded by `\r`) appeared in the request head.
    BareLf,
    /// Bare `\r` (not followed by `\n`) appeared in the request head.
    BareCr,
    /// Obsolete line folding (header line starting with SP or HTAB).
    ObsFold,
    /// Request line did not match `<method> <origin-form-target> <version>` with single SPs.
    InvalidRequestLine,
    /// Request line HTTP version was not exactly `HTTP/1.1`.
    UnsupportedVersion,
    /// Request head contained a disallowed CTL or non-ASCII byte.
    InvalidByte,
    /// Header line started with `:`.
    EmptyHeaderName,
    /// Whitespace appeared before `:` in a header line.
    WhitespaceBeforeColon,
    /// Header line contained no `:`.
    MissingColon,
    /// Header name contained a byte outside RFC 9110 `tchar`.
    InvalidHeaderName,
    /// Both `Content-Length` and `Transfer-Encoding` headers were present.
    ClAndTe,
    /// More than one `Content-Length` header was present (even with identical values).
    DuplicateContentLength,
    /// `Content-Length` value was not strictly one or more ASCII digits `[0-9]+`.
    InvalidContentLength,
    /// `Transfer-Encoding` appeared more than once or was not exact ASCII case-insensitive `chunked`.
    InvalidTransferEncoding,
    /// `Host` header count was not exactly 1.
    InvalidHostCount,
}

impl RawHeadError {
    /// Stable, machine-readable reason code (safe for logs and metrics).
    pub fn reason_code(self) -> &'static str {
        match self {
            Self::HeaderReadTimeout => "header_read_timeout",
            Self::UnexpectedEof => "unexpected_eof",
            Self::Io(_) => "io_error",
            Self::HeadTooLarge => "head_too_large",
            Self::TooManyHeaders => "too_many_headers",
            Self::BareLf => "bare_lf",
            Self::BareCr => "bare_cr",
            Self::ObsFold => "obs_fold",
            Self::InvalidRequestLine => "invalid_request_line",
            Self::UnsupportedVersion => "unsupported_version",
            Self::InvalidByte => "invalid_byte",
            Self::EmptyHeaderName => "empty_header_name",
            Self::WhitespaceBeforeColon => "whitespace_before_colon",
            Self::MissingColon => "missing_colon",
            Self::InvalidHeaderName => "invalid_header_name",
            Self::ClAndTe => "cl_and_te",
            Self::DuplicateContentLength => "duplicate_content_length",
            Self::InvalidContentLength => "invalid_content_length",
            Self::InvalidTransferEncoding => "invalid_transfer_encoding",
            Self::InvalidHostCount => "invalid_host_count",
        }
    }

    /// HTTP status code written on rejection, or `None` when the socket failed before a response
    /// can be sent.
    pub fn status_code(self) -> Option<u16> {
        match self {
            Self::UnexpectedEof | Self::Io(_) => None,
            Self::HeadTooLarge | Self::TooManyHeaders => Some(431),
            Self::HeaderReadTimeout => Some(408),
            Self::BareLf
            | Self::BareCr
            | Self::ObsFold
            | Self::InvalidRequestLine
            | Self::UnsupportedVersion
            | Self::InvalidByte
            | Self::EmptyHeaderName
            | Self::WhitespaceBeforeColon
            | Self::MissingColon
            | Self::InvalidHeaderName
            | Self::ClAndTe
            | Self::DuplicateContentLength
            | Self::InvalidContentLength
            | Self::InvalidTransferEncoding
            | Self::InvalidHostCount => Some(400),
        }
    }

    fn response_bytes(self) -> Option<&'static [u8]> {
        match self.status_code()? {
            431 => Some(
                b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
            408 => Some(
                b"HTTP/1.1 408 Request Timeout\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
            _ => Some(
                b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
            ),
        }
    }
}

impl fmt::Display for RawHeadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.reason_code())
    }
}

impl std::error::Error for RawHeadError {}

/// Error returned by [`RawHeadGate::serve_one_http1`].
#[derive(Debug)]
pub enum RawHeadServeError {
    /// Connection was rejected by [`RawHeadGate`] before `hyper` ran.
    Rejected(RawHeadError),
    /// `hyper` reported a connection error after the raw head passed validation.
    Hyper(hyper::Error),
}

impl fmt::Display for RawHeadServeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rejected(e) => write!(f, "raw head rejected: {e}"),
            Self::Hyper(e) => write!(f, "hyper connection error: {e}"),
        }
    }
}

impl std::error::Error for RawHeadServeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Rejected(e) => Some(e),
            Self::Hyper(e) => Some(e),
        }
    }
}

/// Async stream wrapper that validates the HTTP/1.1 request head before exposing any bytes to
/// `hyper`, then replays the exact unmodified buffered bytes followed by the underlying stream.
///
/// Structural single-request invariant: construction via [`Self::accept`] is private to this
/// module, so [`Self::serve_one_http1`] is the **only** entry point (internal or external) for
/// serving a connection. No caller can unwrap the gated stream or attach
/// `hyper::server::conn::http1::Builder::keep_alive(true)`.
pub struct RawHeadGate<S> {
    head: Vec<u8>,
    cursor: usize,
    inner: S,
}

impl<S> RawHeadGate<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    /// Read and validate a single HTTP/1.1 request head from `stream`.
    ///
    /// On rejection, sends a minimal HTTP error response (`400`, `408`, or `431`) with
    /// `Connection: close`, shuts down the stream best-effort, and returns the [`RawHeadError`].
    ///
    /// Private to this module so all callers (including sibling modules in `ap-proxy`) must use
    /// [`Self::serve_one_http1`], which unconditionally enforces `keep_alive(false)`.
    async fn accept(mut stream: S, limits: RawHeadLimits) -> Result<Self, RawHeadError> {
        let result = read_and_validate_head(&mut stream, limits).await;
        match result {
            Ok(head) => Ok(Self {
                head,
                cursor: 0,
                inner: stream,
            }),
            Err(err) => {
                if let Some(resp) = err.response_bytes() {
                    let _ = timeout(ERROR_WRITE_TIMEOUT, async {
                        let _ = stream.write_all(resp).await;
                        let _ = stream.flush().await;
                        let _ = stream.shutdown().await;
                    })
                    .await;
                } else {
                    let _ = timeout(ERROR_WRITE_TIMEOUT, stream.shutdown()).await;
                }
                Err(err)
            }
        }
    }

    /// Read and validate a single request head, then hand the unmodified stream to `hyper` with
    /// `keep_alive(false)` so at most one request head is processed per connection.
    ///
    /// Timeout ownership: `RawHeadGate` solely owns the wall-clock `limits.header_read` deadline
    /// up to `\r\n\r\n`. Because the entire head is already buffered before `hyper` reads a
    /// single byte and `keep_alive(false)` forbids a second head on the same connection,
    /// `header_read` is intentionally not double-fed into `hyper`; post-head / body read deadlines
    /// are owned separately by the direct-bind listener (`#110`) and handler.
    pub async fn serve_one_http1<Sv, B>(
        stream: S,
        limits: RawHeadLimits,
        service: Sv,
    ) -> Result<(), RawHeadServeError>
    where
        S: Send + 'static,
        Sv: hyper::service::Service<
            http::Request<hyper::body::Incoming>,
            Response = http::Response<B>,
        >,
        Sv::Future: Send + 'static,
        Sv::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let gated = Self::accept(stream, limits)
            .await
            .map_err(RawHeadServeError::Rejected)?;
        let io = hyper_util::rt::TokioIo::new(gated);
        hyper::server::conn::http1::Builder::new()
            .keep_alive(false)
            .serve_connection(io, service)
            .await
            .map_err(RawHeadServeError::Hyper)
    }

    /// Same single-head raw-head gate as [`Self::serve_one_http1`], but with hyper HTTP/1.1 upgrade
    /// support enabled so an allowlisted WebSocket endpoint (for example,
    /// `GET /api/v1/events/stream` on `[direct_bind]`) can complete `101 Switching Protocols`.
    ///
    /// Sets `keep_alive(true)` on hyper's HTTP/1.1 builder so `101 Switching Protocols` emits exact
    /// `connection: upgrade` (without a `, close` token required to be absent by strict RFC 6455
    /// clients such as OkHttp), while wrapping `service` in [`ForceCloseNonUpgrade`] to:
    /// - dispatch at most one request head per connection (rejecting any pipelined second head
    ///   before it reaches `service`), and
    /// - force `Connection: close` on every non-`101` response so ordinary requests close promptly.
    ///
    /// Callers remain responsible for refusing `Upgrade` on every non-allowlisted route.
    pub async fn serve_one_http1_with_upgrades<Sv, B>(
        stream: S,
        limits: RawHeadLimits,
        service: Sv,
    ) -> Result<(), RawHeadServeError>
    where
        S: Send + 'static,
        Sv: hyper::service::Service<
            http::Request<hyper::body::Incoming>,
            Response = http::Response<B>,
        >,
        Sv::Future: Send + 'static,
        Sv::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
        B: hyper::body::Body + Send + 'static,
        B::Data: Send,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let gated = Self::accept(stream, limits)
            .await
            .map_err(RawHeadServeError::Rejected)?;
        let io = hyper_util::rt::TokioIo::new(gated);
        let wrapped = ForceCloseNonUpgrade {
            inner: service,
            dispatched: AtomicBool::new(false),
        };
        hyper::server::conn::http1::Builder::new()
            .keep_alive(true)
            .serve_connection(io, wrapped)
            .with_upgrades()
            .await
            .map_err(RawHeadServeError::Hyper)
    }
}

/// Error returned by [`ForceCloseNonUpgrade`] when hyper attempts to dispatch a pipelined second
/// request head on a single-request connection.
enum ForceCloseError<E> {
    Inner(E),
    PipelinedRequest,
}

impl<E: Into<Box<dyn std::error::Error + Send + Sync>>> From<ForceCloseError<E>>
    for Box<dyn std::error::Error + Send + Sync>
{
    fn from(err: ForceCloseError<E>) -> Self {
        match err {
            ForceCloseError::Inner(e) => e.into(),
            ForceCloseError::PipelinedRequest => {
                io::Error::new(io::ErrorKind::InvalidData, "pipelined request rejected").into()
            }
        }
    }
}

/// Service wrapper for [`RawHeadGate::serve_one_http1_with_upgrades`] that enforces at most one
/// dispatched request head per connection and forces `Connection: close` on every non-`101`
/// response while leaving `101 Switching Protocols` untouched so hyper emits exact
/// `connection: upgrade` with no `close` token.
struct ForceCloseNonUpgrade<Sv> {
    inner: Sv,
    dispatched: AtomicBool,
}

impl<Sv, B> hyper::service::Service<http::Request<hyper::body::Incoming>>
    for ForceCloseNonUpgrade<Sv>
where
    Sv: hyper::service::Service<http::Request<hyper::body::Incoming>, Response = http::Response<B>>,
    Sv::Future: Send + 'static,
{
    type Response = http::Response<B>;
    type Error = ForceCloseError<Sv::Error>;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn call(&self, req: http::Request<hyper::body::Incoming>) -> Self::Future {
        if self.dispatched.swap(true, Ordering::AcqRel) {
            return Box::pin(async { Err(ForceCloseError::PipelinedRequest) });
        }
        let fut = self.inner.call(req);
        Box::pin(async move {
            let mut resp = fut.await.map_err(ForceCloseError::Inner)?;
            if resp.status() != http::StatusCode::SWITCHING_PROTOCOLS {
                resp.headers_mut().insert(
                    http::header::CONNECTION,
                    http::HeaderValue::from_static("close"),
                );
            }
            Ok(resp)
        })
    }
}

impl<S> AsyncRead for RawHeadGate<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.cursor < self.head.len() {
            let remaining = &self.head[self.cursor..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.cursor += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S> AsyncWrite for RawHeadGate<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Incremental CRLF head-boundary scanner shared by `read_and_validate_head` and the
/// `raw_head` fuzz/property tests so split-position invariance is checked against the exact
/// production state machine.
pub(crate) struct HeadScanner {
    buf: Vec<u8>,
    scan_pos: usize,
    crlf_run: u8,
    max_head_bytes: usize,
}

impl HeadScanner {
    pub(crate) fn new(max_head_bytes: usize) -> Self {
        Self {
            buf: Vec::with_capacity(max_head_bytes.min(4096)),
            scan_pos: 0,
            crlf_run: 0,
            max_head_bytes,
        }
    }

    pub(crate) fn max_next_chunk(&self, cap: usize) -> Result<usize, RawHeadError> {
        let allowed = self.max_head_bytes.saturating_add(1);
        if self.buf.len() >= allowed {
            return Err(RawHeadError::HeadTooLarge);
        }
        Ok((allowed - self.buf.len()).min(cap))
    }

    /// Feed `chunk` into the scanner. Returns `Ok(Some(head_end))` once `\r\n\r\n` is complete
    /// within `max_head_bytes`, `Ok(None)` when more bytes are needed, or `Err(...)` immediately
    /// on bare CR, bare LF, or exceeding `max_head_bytes`.
    pub(crate) fn push(&mut self, chunk: &[u8]) -> Result<Option<usize>, RawHeadError> {
        self.buf.extend_from_slice(chunk);

        // Never scan past `max_head_bytes` so single-buffer and chunked feeds always agree on
        // `HeadTooLarge` vs a syntax error occurring beyond the head-size boundary.
        let scan_limit = self.buf.len().min(self.max_head_bytes);
        let mut found_end = None;
        while self.scan_pos < scan_limit {
            let b = self.buf[self.scan_pos];
            match b {
                b'\r' => {
                    if self.scan_pos + 1 >= scan_limit {
                        // Need the next byte (within `max_head_bytes`) to distinguish `\r\n` from
                        // bare `\r`; if `buf.len() > max_head_bytes`, we return `HeadTooLarge` below.
                        break;
                    }
                    if self.buf[self.scan_pos + 1] != b'\n' {
                        return Err(RawHeadError::BareCr);
                    }
                    self.scan_pos += 2;
                    self.crlf_run = self.crlf_run.saturating_add(1);
                    if self.crlf_run == 2 {
                        found_end = Some(self.scan_pos);
                        break;
                    }
                }
                b'\n' => {
                    return Err(RawHeadError::BareLf);
                }
                _ => {
                    self.crlf_run = 0;
                    self.scan_pos += 1;
                }
            }
        }

        if let Some(end) = found_end {
            if end > self.max_head_bytes {
                return Err(RawHeadError::HeadTooLarge);
            }
            return Ok(Some(end));
        }
        if self.buf.len() > self.max_head_bytes {
            return Err(RawHeadError::HeadTooLarge);
        }
        Ok(None)
    }

    pub(crate) fn into_buf(self) -> Vec<u8> {
        self.buf
    }

    pub(crate) fn buf(&self) -> &[u8] {
        &self.buf
    }
}

async fn read_and_validate_head<S>(
    stream: &mut S,
    limits: RawHeadLimits,
) -> Result<Vec<u8>, RawHeadError>
where
    S: AsyncRead + Unpin,
{
    let deadline = Instant::now() + limits.header_read;
    let mut scanner = HeadScanner::new(limits.max_head_bytes);
    let mut tmp = [0u8; 2048];

    let head_end = loop {
        let max_chunk = scanner.max_next_chunk(tmp.len())?;
        let n = match timeout_at(deadline, stream.read(&mut tmp[..max_chunk])).await {
            Err(_) => return Err(RawHeadError::HeaderReadTimeout),
            Ok(Err(e)) => return Err(RawHeadError::Io(e.kind())),
            Ok(Ok(0)) => return Err(RawHeadError::UnexpectedEof),
            Ok(Ok(n)) => n,
        };
        if let Some(end) = scanner.push(&tmp[..n])? {
            break end;
        }
    };

    validate_raw_head(&scanner.buf()[..head_end], limits)?;
    Ok(scanner.into_buf())
}

/// Pure validator for a complete raw HTTP/1.1 head ending in `\r\n\r\n`.
pub(crate) fn validate_raw_head(head: &[u8], limits: RawHeadLimits) -> Result<(), RawHeadError> {
    if head.len() > limits.max_head_bytes {
        return Err(RawHeadError::HeadTooLarge);
    }
    if !head.ends_with(b"\r\n\r\n") {
        return Err(RawHeadError::InvalidRequestLine);
    }
    // Strip the final empty line's `\r\n\r\n` so splitting on `\r\n` yields request line + headers.
    let body = &head[..head.len() - 4];

    // Re-check for bare CR/LF in case callers invoke `validate_raw_head` directly.
    let mut lines = Vec::new();
    let mut line_start = 0usize;
    let mut i = 0usize;
    while i < body.len() {
        match body[i] {
            b'\r' => {
                if i + 1 >= body.len() || body[i + 1] != b'\n' {
                    return Err(RawHeadError::BareCr);
                }
                lines.push(&body[line_start..i]);
                i += 2;
                line_start = i;
            }
            b'\n' => return Err(RawHeadError::BareLf),
            _ => i += 1,
        }
    }
    lines.push(&body[line_start..]);

    let (req_line, header_lines) = lines
        .split_first()
        .ok_or(RawHeadError::InvalidRequestLine)?;

    validate_request_line(req_line)?;

    if header_lines.len() > limits.max_headers {
        return Err(RawHeadError::TooManyHeaders);
    }

    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut host_count = 0usize;

    for &line in header_lines {
        if line.is_empty() {
            // An unexpected empty line before the terminating `\r\n\r\n`.
            return Err(RawHeadError::MissingColon);
        }
        if matches!(line[0], b' ' | b'\t') {
            return Err(RawHeadError::ObsFold);
        }

        let colon = line
            .iter()
            .position(|&b| b == b':')
            .ok_or(RawHeadError::MissingColon)?;
        let name = &line[..colon];
        let value = &line[colon + 1..];

        if name.is_empty() {
            return Err(RawHeadError::EmptyHeaderName);
        }
        if name.iter().any(|&b| matches!(b, b' ' | b'\t')) {
            return Err(RawHeadError::WhitespaceBeforeColon);
        }
        if !name.iter().all(|&b| is_tchar(b)) {
            return Err(RawHeadError::InvalidHeaderName);
        }

        // Values may contain HTAB (0x09) and VCHAR/SP (0x20..=0x7e); reject all other CTLs and >= 0x80.
        if !value
            .iter()
            .all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(RawHeadError::InvalidByte);
        }

        if name.eq_ignore_ascii_case(b"content-length") {
            cl_count += 1;
            if cl_count > 1 {
                return Err(RawHeadError::DuplicateContentLength);
            }
            let trimmed = trim_ows(value);
            if trimmed.is_empty() || !trimmed.iter().all(|b| b.is_ascii_digit()) {
                return Err(RawHeadError::InvalidContentLength);
            }
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            te_count += 1;
            if te_count > 1 {
                return Err(RawHeadError::InvalidTransferEncoding);
            }
            // Strip at most a single SP immediately following `:`; reject extra OWS, multi-codings,
            // gzip, or anything other than exact ASCII case-insensitive `chunked`.
            let after_sp = value.strip_prefix(b" ").unwrap_or(value);
            if !after_sp.eq_ignore_ascii_case(b"chunked") {
                return Err(RawHeadError::InvalidTransferEncoding);
            }
        } else if name.eq_ignore_ascii_case(b"host") {
            host_count += 1;
        }
    }

    if cl_count > 0 && te_count > 0 {
        return Err(RawHeadError::ClAndTe);
    }
    if host_count != 1 {
        return Err(RawHeadError::InvalidHostCount);
    }

    Ok(())
}

fn validate_request_line(line: &[u8]) -> Result<(), RawHeadError> {
    // Reject any CTL (< 0x20, 0x7f) or non-ASCII (>= 0x80) byte (including HTAB in request line).
    if line.iter().any(|&b| !(0x20..=0x7e).contains(&b)) {
        return Err(RawHeadError::InvalidByte);
    }

    // Must contain exactly two single SP bytes separating method, target, and version.
    let mut sp_positions = [0usize; 2];
    let mut sp_count = 0usize;
    for (idx, &b) in line.iter().enumerate() {
        if b == b' ' {
            if sp_count >= 2 {
                return Err(RawHeadError::InvalidRequestLine);
            }
            sp_positions[sp_count] = idx;
            sp_count += 1;
        }
    }
    if sp_count != 2 {
        return Err(RawHeadError::InvalidRequestLine);
    }

    let method = &line[..sp_positions[0]];
    let target = &line[sp_positions[0] + 1..sp_positions[1]];
    let version = &line[sp_positions[1] + 1..];

    if method.is_empty() || !method.iter().all(|&b| is_tchar(b)) {
        return Err(RawHeadError::InvalidRequestLine);
    }
    // Require origin-form request target (`/...`), rejecting absolute-form / authority-form.
    if target.is_empty() || target[0] != b'/' {
        return Err(RawHeadError::InvalidRequestLine);
    }
    if version != b"HTTP/1.1" {
        return Err(RawHeadError::UnsupportedVersion);
    }

    Ok(())
}

fn trim_ows(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !matches!(b, b' ' | b'\t'))
        .map(|i| i + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

/// RFC 9110 §5.6.2 `tchar`.
fn is_tchar(b: u8) -> bool {
    matches!(
        b,
        b'!' | b'#'
            | b'$'
            | b'%'
            | b'&'
            | b'\''
            | b'*'
            | b'+'
            | b'-'
            | b'.'
            | b'^'
            | b'_'
            | b'`'
            | b'|'
            | b'~'
            | b'0'..=b'9'
            | b'A'..=b'Z'
            | b'a'..=b'z'
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn check(raw: &[u8]) -> Result<(), RawHeadError> {
        validate_raw_head(raw, RawHeadLimits::default())
    }

    #[test]
    fn valid_get_and_post_heads() {
        assert_eq!(
            check(b"GET /v1/ping HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            Ok(())
        );
        assert_eq!(
            check(b"POST /v1/items HTTP/1.1\r\nHost: example.com\r\nContent-Length: 42\r\n\r\n"),
            Ok(())
        );
        assert_eq!(
            check(b"POST /v1/items HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Ok(())
        );
        assert_eq!(
            check(b"POST /v1/items HTTP/1.1\r\nHost: example.com\r\ntransfer-encoding: ChUnKeD\r\n\r\n"),
            Ok(())
        );
    }

    #[test]
    fn framing_and_syntax_rejections() {
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(RawHeadError::ClAndTe)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 4\r\nContent-Length: 4\r\n\r\n"),
            Err(RawHeadError::DuplicateContentLength)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: +5\r\n\r\n"),
            Err(RawHeadError::InvalidContentLength)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nContent-Length: 5, 5\r\n\r\n"),
            Err(RawHeadError::InvalidContentLength)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
            Err(RawHeadError::InvalidTransferEncoding)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding:  chunked\r\n\r\n"),
            Err(RawHeadError::InvalidTransferEncoding)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked \r\n\r\n"),
            Err(RawHeadError::InvalidTransferEncoding)
        );
        assert_eq!(
            check(b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"),
            Err(RawHeadError::InvalidTransferEncoding)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\nHost: h\r\n\r\n"),
            Err(RawHeadError::BareLf)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\rHost: h\r\n\r\n"),
            Err(RawHeadError::BareCr)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nX-A: 1\r\n continued\r\n\r\n"),
            Err(RawHeadError::ObsFold)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nX-A : 1\r\n\r\n"),
            Err(RawHeadError::WhitespaceBeforeColon)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\n: val\r\n\r\n"),
            Err(RawHeadError::EmptyHeaderName)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nNoColon\r\n\r\n"),
            Err(RawHeadError::MissingColon)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nBad@Name: 1\r\n\r\n"),
            Err(RawHeadError::InvalidHeaderName)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nX-Nul: a\x00b\r\n\r\n"),
            Err(RawHeadError::InvalidByte)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: h\r\nX-NonAscii: \x80\r\n\r\n"),
            Err(RawHeadError::InvalidByte)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
            Err(RawHeadError::InvalidHostCount)
        );
        assert_eq!(
            check(b"GET / HTTP/1.1\r\n\r\n"),
            Err(RawHeadError::InvalidHostCount)
        );
        assert_eq!(
            check(b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            Err(RawHeadError::InvalidRequestLine)
        );
        assert_eq!(
            check(b"GET  / HTTP/1.1\r\nHost: h\r\n\r\n"),
            Err(RawHeadError::InvalidRequestLine)
        );
        assert_eq!(
            check(b"GET / HTTP/1.0\r\nHost: h\r\n\r\n"),
            Err(RawHeadError::UnsupportedVersion)
        );
    }

    #[test]
    fn reason_codes_never_contain_raw_values() {
        let err = check(
            b"POST / HTTP/1.1\r\nHost: secret.internal\r\nContent-Length: bearer-tok\r\n\r\n",
        )
        .unwrap_err();
        let display = err.to_string();
        assert_eq!(display, "invalid_content_length");
        assert!(!display.contains("secret"));
        assert!(!display.contains("bearer"));
    }

    #[tokio::test]
    async fn accept_replays_exact_bytes_including_body_tail() {
        let (mut client, server) = tokio::io::duplex(1024);
        let payload = b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello";
        client.write_all(payload).await.unwrap();
        client.shutdown().await.unwrap();

        let mut gated = RawHeadGate::accept(server, RawHeadLimits::default())
            .await
            .expect("valid head");
        let mut out = Vec::new();
        gated.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, payload);
    }

    #[tokio::test]
    async fn accept_handles_split_crlf_across_reads() {
        let (mut client, server) = tokio::io::duplex(1024);
        let writer = tokio::spawn(async move {
            client.write_all(b"GET /split HTTP/1.1\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            client.write_all(b"\nHost: h\r\n\r").await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
            client.write_all(b"\n").await.unwrap();
            client.shutdown().await.unwrap();
        });

        let mut gated = RawHeadGate::accept(server, RawHeadLimits::default())
            .await
            .expect("split CRLF valid");
        writer.await.unwrap();
        let mut out = Vec::new();
        gated.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, b"GET /split HTTP/1.1\r\nHost: h\r\n\r\n");
    }

    #[tokio::test]
    async fn head_exactly_at_limit_succeeds() {
        let limits = RawHeadLimits {
            max_head_bytes: 64,
            ..RawHeadLimits::default()
        };
        let prefix = b"GET / HTTP/1.1\r\nHost: h\r\nX-Pad: ";
        let suffix = b"\r\n\r\n";
        let pad_len = 64 - prefix.len() - suffix.len();
        let mut req = Vec::with_capacity(64 + 4);
        req.extend_from_slice(prefix);
        req.extend(std::iter::repeat_n(b'a', pad_len));
        req.extend_from_slice(suffix);
        assert_eq!(req.len(), 64);
        req.extend_from_slice(b"tail");

        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&req).await.unwrap();
        client.shutdown().await.unwrap();

        let mut gated = RawHeadGate::accept(server, limits).await.unwrap();
        let mut out = Vec::new();
        gated.read_to_end(&mut out).await.unwrap();
        assert_eq!(out, req);
    }

    #[tokio::test]
    async fn reject_writes_minimal_response_and_closes() {
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: h\r\nHost: h2\r\n\r\n")
            .await
            .unwrap();
        let err = RawHeadGate::accept(server, RawHeadLimits::default())
            .await
            .err()
            .unwrap();
        assert_eq!(err, RawHeadError::InvalidHostCount);

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert_eq!(
            resp,
            b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }

    #[tokio::test]
    async fn limits_return_431() {
        let limits = RawHeadLimits {
            max_head_bytes: 32,
            max_headers: 2,
            ..RawHeadLimits::default()
        };
        let (mut client, server) = tokio::io::duplex(1024);
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: h\r\nX-Very-Long-Header: 1234567890\r\n\r\n")
            .await
            .unwrap();
        let err = RawHeadGate::accept(server, limits).await.err().unwrap();
        assert_eq!(err, RawHeadError::HeadTooLarge);

        let mut resp = Vec::new();
        client.read_to_end(&mut resp).await.unwrap();
        assert!(resp.starts_with(b"HTTP/1.1 431 Request Header Fields Too Large\r\n"));
    }

    #[test]
    fn serve_error_exposes_source() {
        let err = RawHeadServeError::Rejected(RawHeadError::BareLf);
        let src = std::error::Error::source(&err).expect("source present");
        assert_eq!(src.to_string(), "bare_lf");
    }

    #[test]
    fn scanner_split_position_invariance() {
        let limits = RawHeadLimits::default();
        let cases: &[&[u8]] = &[
            b"GET / HTTP/1.1\r\nHost: h\r\n\r\n",
            b"POST /x HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\nhello",
            b"GET / HTTP/1.1\nHost: h\r\n\r\n",
            b"GET / HTTP/1.1\rHost: h\r\n\r\n",
            b"GET / HTTP/1.1\r\nHost: h\r\n",
        ];

        for &input in cases {
            let mut whole = HeadScanner::new(limits.max_head_bytes);
            let expected = whole.push(input);
            for split in 0..=input.len() {
                let mut s = HeadScanner::new(limits.max_head_bytes);
                let first = s.push(&input[..split]);
                let actual = match first {
                    Ok(None) => s.push(&input[split..]),
                    other => other,
                };
                assert_eq!(
                    actual, expected,
                    "split mismatch at offset {split} for {:?}",
                    input
                );
            }
        }
    }

    #[test]
    fn scanner_over_limit_split_invariance() {
        let limits = RawHeadLimits::default();
        let max = limits.max_head_bytes;

        // 1. Over-limit input with bare LF strictly past max_head_bytes: must always be HeadTooLarge.
        let mut bare_lf_past = vec![b'a'; max + 1];
        bare_lf_past[max] = b'\n';

        // 2. Over-limit input with CR at max_head_bytes - 1 and non-LF at max_head_bytes.
        let mut cr_at_edge = vec![b'a'; max + 1];
        cr_at_edge[max - 1] = b'\r';
        cr_at_edge[max] = b'x';

        // 3. Valid terminator completing exactly at max_head_bytes with 1 trailing byte.
        let mut exact_end = vec![b'a'; max + 1];
        exact_end[max - 4..max].copy_from_slice(b"\r\n\r\n");
        exact_end[max] = b'\n';

        let cases = [
            (bare_lf_past.as_slice(), Err(RawHeadError::HeadTooLarge)),
            (cr_at_edge.as_slice(), Err(RawHeadError::HeadTooLarge)),
            (exact_end.as_slice(), Ok(Some(max))),
        ];

        for (input, expected) in cases {
            let mut whole = HeadScanner::new(max);
            assert_eq!(whole.push(input), expected, "single-buffer mismatch");

            for &chunk_size in &[1usize, 3, 17, 128, 2048, 4096] {
                let mut s = HeadScanner::new(max);
                let mut actual = Ok(None);
                for chunk in input.chunks(chunk_size) {
                    actual = s.push(chunk);
                    if !matches!(actual, Ok(None)) {
                        break;
                    }
                }
                assert_eq!(
                    actual, expected,
                    "chunked mismatch for chunk_size={chunk_size}"
                );
            }

            for split in [max - 4, max - 3, max - 2, max - 1, max] {
                let mut s = HeadScanner::new(max);
                let actual = match s.push(&input[..split]) {
                    Ok(None) => s.push(&input[split..]),
                    other => other,
                };
                assert_eq!(actual, expected, "2-chunk mismatch at split={split}");
            }
        }
    }

    #[tokio::test]
    async fn serve_one_http1_with_upgrades_dispatches_at_most_one_request_when_pipelined() {
        use std::sync::atomic::AtomicUsize;
        use std::sync::Arc;

        let (mut client, server) = tokio::io::duplex(4096);
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_for_svc = Arc::clone(&calls);
        let svc = hyper::service::service_fn(move |_req: http::Request<hyper::body::Incoming>| {
            calls_for_svc.fetch_add(1, Ordering::SeqCst);
            async {
                Ok::<_, std::convert::Infallible>(
                    http::Response::builder()
                        .status(http::StatusCode::OK)
                        .body(http_body_util::Full::new(bytes::Bytes::from_static(b"ok")))
                        .unwrap(),
                )
            }
        });

        let server_task = tokio::spawn(async move {
            RawHeadGate::serve_one_http1_with_upgrades(server, RawHeadLimits::default(), svc).await
        });

        // Two pipelined HTTP/1.1 requests sent in a single write.
        let pipelined = b"GET /one HTTP/1.1\r\nHost: example.test\r\n\r\nGET /two HTTP/1.1\r\nHost: example.test\r\n\r\n";
        client.write_all(pipelined).await.unwrap();
        client.flush().await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), client.read_to_end(&mut resp))
            .await
            .expect("server must close after first request")
            .unwrap();
        let _ = server_task.await;

        let text = String::from_utf8_lossy(&resp);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "pipelined second request must never be dispatched to the inner service"
        );
        assert!(
            text.starts_with("HTTP/1.1 200 OK"),
            "expected first response 200 OK, got: {text}"
        );
        assert!(
            text.to_ascii_lowercase().contains("connection: close"),
            "non-101 response must include Connection: close, got: {text}"
        );
        assert_eq!(
            text.matches("HTTP/1.1 ").count(),
            1,
            "at most one HTTP response may be written on the connection, got: {text}"
        );
    }
}
