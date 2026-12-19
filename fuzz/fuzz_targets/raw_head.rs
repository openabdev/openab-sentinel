//! Pre-hyper HTTP/1.1 raw-head scanner and validator (`crates/ap-proxy/src/raw_head.rs`).
//!
//! Checks:
//! - No panic on arbitrary byte sequences.
//! - Accepted-input invariant: every head accepted by `validate_raw_head` satisfies strict CRLF,
//!   request-line (including RFC 9110 `tchar` method), header-syntax (including RFC 9110 `tchar`
//!   header names), size/count, and framing-header rules.
//! - Split-position invariance: feeding the input through `HeadScanner` split across two chunks
//!   (exhaustive for `<= 512` bytes) or deterministic multi-chunk patterns (up to and past the
//!   `16 KiB` boundary) yields the exact same accept/reject result as feeding it in a single chunk.
#![no_main]

#[allow(dead_code)]
#[path = "../../crates/ap-proxy/src/raw_head.rs"]
mod raw_head;

use libfuzzer_sys::fuzz_target;
use raw_head::{HeadScanner, RawHeadError, RawHeadLimits};

/// Independent RFC 9110 §5.6.2 `tchar` oracle (deliberately separate from production `is_tchar`).
fn is_rfc_tchar(b: u8) -> bool {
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

fn assert_accepted_invariants(head: &[u8], limits: RawHeadLimits) {
    assert!(head.len() <= limits.max_head_bytes);
    assert!(head.ends_with(b"\r\n\r\n"));

    let body = &head[..head.len() - 4];
    // No bare CR or bare LF anywhere in the head body.
    let mut i = 0;
    let mut lines = Vec::new();
    let mut line_start = 0;
    while i < body.len() {
        match body[i] {
            b'\r' => {
                assert!(i + 1 < body.len() && body[i + 1] == b'\n', "bare CR accepted");
                lines.push(&body[line_start..i]);
                i += 2;
                line_start = i;
            }
            b'\n' => panic!("bare LF accepted"),
            _ => i += 1,
        }
    }
    lines.push(&body[line_start..]);

    let (req_line, headers) = lines.split_first().expect("request line present");
    assert!(req_line.iter().all(|&b| (0x20..=0x7e).contains(&b)));
    assert_eq!(req_line.iter().filter(|&&b| b == b' ').count(), 2);
    let mut parts = req_line.split(|&b| b == b' ');
    let method = parts.next().unwrap();
    let target = parts.next().unwrap();
    let version = parts.next().unwrap();
    assert!(!method.is_empty());
    assert!(
        method.iter().all(|&b| is_rfc_tchar(b)),
        "non-tchar byte accepted in method: {method:?}"
    );
    assert!(target.starts_with(b"/"));
    assert_eq!(version, b"HTTP/1.1");

    assert!(headers.len() <= limits.max_headers);
    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut host_count = 0usize;

    for &line in headers {
        assert!(!line.is_empty());
        assert!(!matches!(line[0], b' ' | b'\t'), "obs-fold accepted");
        let colon = line.iter().position(|&b| b == b':').expect("colon present");
        let name = &line[..colon];
        let value = &line[colon + 1..];
        assert!(!name.is_empty());
        assert!(
            name.iter().all(|&b| is_rfc_tchar(b)),
            "non-tchar byte accepted in header name: {name:?}"
        );
        assert!(value.iter().all(|&b| b == b'\t' || (0x20..=0x7e).contains(&b)));

        if name.eq_ignore_ascii_case(b"content-length") {
            cl_count += 1;
            let trimmed = {
                let s = value
                    .iter()
                    .position(|&b| !matches!(b, b' ' | b'\t'))
                    .unwrap_or(value.len());
                let e = value
                    .iter()
                    .rposition(|&b| !matches!(b, b' ' | b'\t'))
                    .map(|idx| idx + 1)
                    .unwrap_or(s);
                &value[s..e]
            };
            assert!(!trimmed.is_empty() && trimmed.iter().all(|b| b.is_ascii_digit()));
        } else if name.eq_ignore_ascii_case(b"transfer-encoding") {
            te_count += 1;
            let after_sp = value.strip_prefix(b" ").unwrap_or(value);
            assert!(after_sp.eq_ignore_ascii_case(b"chunked"));
        } else if name.eq_ignore_ascii_case(b"host") {
            host_count += 1;
        }
    }

    assert!(cl_count <= 1);
    assert!(te_count <= 1);
    assert!(!(cl_count > 0 && te_count > 0));
    assert_eq!(host_count, 1);
}

fn scan_in_two(data: &[u8], split: usize, max_head_bytes: usize) -> Result<Option<usize>, RawHeadError> {
    let mut s = HeadScanner::new(max_head_bytes);
    match s.push(&data[..split]) {
        Ok(None) => s.push(&data[split..]),
        other => other,
    }
}

fn scan_in_chunks(data: &[u8], chunk_size: usize, max_head_bytes: usize) -> Result<Option<usize>, RawHeadError> {
    let mut s = HeadScanner::new(max_head_bytes);
    let mut res = Ok(None);
    for chunk in data.chunks(chunk_size.max(1)) {
        res = s.push(chunk);
        if !matches!(res, Ok(None)) {
            break;
        }
    }
    res
}

fn scan_with_boundaries(data: &[u8], cuts: &[usize], max_head_bytes: usize) -> Result<Option<usize>, RawHeadError> {
    let mut s = HeadScanner::new(max_head_bytes);
    let mut pos = 0usize;
    let mut res = Ok(None);
    for &cut in cuts {
        let end = cut.min(data.len());
        if end < pos {
            continue;
        }
        res = s.push(&data[pos..end]);
        pos = end;
        if !matches!(res, Ok(None)) {
            return res;
        }
    }
    if pos < data.len() {
        res = s.push(&data[pos..]);
    }
    res
}

fuzz_target!(|data: &[u8]| {
    let limits = RawHeadLimits::default();

    // 1. No-panic + accepted-input invariants on direct validator.
    match raw_head::validate_raw_head(data, limits) {
        Ok(()) => assert_accepted_invariants(data, limits),
        Err(err) => assert!(!err.reason_code().is_empty()),
    }

    // 2. Single-chunk scan + full validation.
    let mut whole = HeadScanner::new(limits.max_head_bytes);
    let expected = whole.push(data);
    if let Ok(Some(end)) = expected {
        if raw_head::validate_raw_head(&whole.buf()[..end], limits).is_ok() {
            assert_accepted_invariants(&whole.buf()[..end], limits);
        }
    }

    // 3. Exhaustive 2-chunk split-position invariance for smaller inputs.
    if data.len() <= 512 {
        for split in 0..=data.len() {
            let actual = scan_in_two(data, split, limits.max_head_bytes);
            assert_eq!(actual, expected, "split-position mismatch at {split}");
        }
    } else {
        // 4. Multi-chunk & 16 KiB boundary split-position invariance for large inputs.
        for &chunk_size in &[1usize, 3, 17, 128, 2048, 4096] {
            let actual = scan_in_chunks(data, chunk_size, limits.max_head_bytes);
            assert_eq!(actual, expected, "chunked mismatch for chunk_size={chunk_size}");
        }

        let len = data.len();
        let m = limits.max_head_bytes;
        let cuts = [
            1,
            len / 4,
            len / 2,
            (len * 3) / 4,
            m.saturating_sub(3),
            m.saturating_sub(1),
            m,
            m.saturating_add(1),
        ];
        let mut sorted = cuts;
        sorted.sort_unstable();
        let actual = scan_with_boundaries(data, &sorted, limits.max_head_bytes);
        assert_eq!(actual, expected, "boundary split mismatch for len={len}");
    }
});
