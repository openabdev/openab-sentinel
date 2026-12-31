//! Direct-bind tailnet TLS listener for the passthrough profile (`#110`).
//!
//! Pipeline order per accepted TCP connection:
//!   TCP accept
//!   -> Semaphore (`max_connections`)
//!   -> Source IP check (`100.64.0.0/10` tailnet IPv4 only)
//!   -> First-hand WhoIs lookup (bounded timeout, cached via `oab_tailnet_identity::WhoIs`)
//!   -> Fail closed on lookup failure, timeout, missing `Node.StableID`, self-connect, or policy mismatch
//!   -> TLS handshake (`tokio_rustls::TlsAcceptor` from `TlsHolder`, bounded timeout)
//!   -> `RawHeadGate::serve_one_http1_with_upgrades` (single request enforced by `ForceCloseNonUpgrade`; `keep_alive(true)` for exact `connection: upgrade` on `101`, `Connection: close` on non-`101`; upgrades only for `GET /api/v1/events/stream`)
//!   -> Strip untrusted identity headers
//!   -> `passthrough::handle_with_peer` (caller key remains required)
//!
//! WhoIs transport note (`#107` condition 2): production uses
//! `oab_tailnet_identity::tailscale_cli` (subprocess `tailscale whois --json` with bounded
//! timeout, coalescing, and positive/negative caching) rather than tailscaled's LocalAPI Unix
//! socket. Compared to LocalAPI, the CLI path adds fork/exec latency on cache misses and relies
//! on the `tailscale` binary being in `PATH`, while keeping the crate surface minimal and
//! consistent with `oab-computer`.
//!
//! This module does not relax `listener::bind_loopback`.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ap_core::audit::{AuditRec, PeerAudit};
use axum::body::Body;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::get;
use axum::Router;
use http::Method;
use hyper::body::Incoming;
use hyper::service::{service_fn, Service as HyperService};
use hyper_util::service::TowerToHyperService;
use oab_tailnet_identity::tls_cert::TlsHolder;
use oab_tailnet_identity::{
    binding_decision, is_identity_header_to_strip, is_tailnet_ipv4, BindingPolicy,
    PreAuthAuditLimiter, SelfIdentity, WhoIs, WhoIsMode, WHOIS_TIMEOUT,
};
use sentinel_gate_core::GateRoute;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio_rustls::TlsAcceptor;

use crate::listener::public::PublicLimits;
use crate::passthrough::{self, PtApp};
use crate::raw_head::{RawHeadGate, RawHeadLimits};

/// Default wall-clock timeout for the server-side TLS handshake.
pub const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Safety margin added on top of `WHOIS_TIMEOUT` for the async wrapper around blocking WhoIs.
const WHOIS_ASYNC_MARGIN: Duration = Duration::from_millis(500);

/// Maximum lifetime for any direct-bind connection, including upgraded WebSocket streams on
/// `GET /api/v1/events/stream` (R2-F2 decision record).
///
/// Decision: enforce a bounded 1-hour maximum lifetime rather than an indefinite stream. Once
/// reached, `PermitIo` signals EOF so the upgraded WebSocket task closes cleanly, releases its
/// `direct_permits` slot, and forces the client to reconnect through a fresh Tailscale `WhoIs`
/// `Enforce` verification (bounding the revocation window without adding background polling).
const WS_MAX_LIFETIME: Duration = Duration::from_secs(3600);

/// Lifecycle state of [`PermitIo`]'s shutdown / `WS_MAX_LIFETIME` stop guard.
///
/// The guard stays disarmed for ordinary HTTP requests so they finish cleanly under their own
/// deadlines and `app.hold.drain_pending()`, and is armed only when `101 Switching Protocols` is
/// negotiated on `GET /api/v1/events/stream`.
enum StopState {
    /// Waiting for upgrade arm signal (and then shutdown or `WS_MAX_LIFETIME`).
    /// Resolves to `true` to terminate the upgraded WebSocket, or `false` if the request finished
    /// without upgrading.
    Pending(Pin<Box<dyn Future<Output = bool> + Send>>),
    /// Non-upgrade HTTP request: never interrupt in-flight reads or writes.
    Disarmed,
    /// Stop condition fired: fused so the completed future is never re-polled.
    Stopped,
}

/// Wraps the TLS stream handed to `hyper::server::conn::http1` so:
/// - the `OwnedSemaphorePermit` remains held across the entire lifetime of an upgraded WebSocket
///   connection (R2-F1), not just until `101 Switching Protocols` returns;
/// - once armed on `101 Switching Protocols`, shutdown or `WS_MAX_LIFETIME` signals EOF on
///   `poll_read` and `BrokenPipe` on `poll_write`/`poll_flush`, waking both read-idle and
///   write-backpressured WebSockets so they exit promptly and release their permit.
struct PermitIo<S> {
    inner: S,
    _permit: Option<OwnedSemaphorePermit>,
    stop: StopState,
}

impl<S> PermitIo<S> {
    fn poll_stop(&mut self, cx: &mut Context<'_>) -> bool {
        match &mut self.stop {
            StopState::Pending(stop) => match stop.as_mut().poll(cx) {
                Poll::Ready(true) => {
                    self.stop = StopState::Stopped;
                    true
                }
                Poll::Ready(false) => {
                    self.stop = StopState::Disarmed;
                    false
                }
                Poll::Pending => false,
            },
            StopState::Disarmed => false,
            StopState::Stopped => true,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PermitIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.poll_stop(cx) {
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PermitIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.poll_stop(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.poll_stop(cx) {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "connection closed",
            )));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Bind the direct-bind listener. Only a tailnet IPv4 address (`100.64.0.0/10`) is accepted;
/// wildcard, loopback, LAN, and IPv6 addresses are refused before binding.
pub async fn bind_tailnet(addr: SocketAddr) -> io::Result<TcpListener> {
    match addr.ip() {
        IpAddr::V4(v4) if is_tailnet_ipv4(v4) => TcpListener::bind(addr).await,
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "direct-bind listener address must be a tailnet IPv4 address in 100.64.0.0/10",
        )),
    }
}

/// Parse `tailscale status --json` into a [`SelfIdentity`].
///
/// Direct-bind requires both at least one tailnet IP and a non-empty node StableID (`Self.ID` or
/// `Self.StableID`) so self-connect refusal works reliably.
pub fn parse_self_identity(status_json: &str) -> Result<SelfIdentity, String> {
    let v: Value =
        serde_json::from_str(status_json).map_err(|e| format!("invalid status json: {e}"))?;
    let ips: Vec<IpAddr> = v
        .pointer("/Self/TailscaleIPs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .filter_map(|s| s.parse::<IpAddr>().ok())
                .collect()
        })
        .unwrap_or_default();
    let node_id = v
        .pointer("/Self/StableID")
        .or_else(|| v.pointer("/Self/ID"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    if ips.is_empty() {
        return Err("tailscale status Self.TailscaleIPs is empty".to_string());
    }
    if node_id.is_none() {
        return Err("tailscale status Self.ID / Self.StableID is missing".to_string());
    }
    Ok(SelfIdentity { ips, node_id })
}

/// Runtime dependencies and limits for the direct-bind listener.
#[derive(Clone)]
pub struct DirectListenerConfig {
    pub limits: PublicLimits,
    pub tls_handshake_timeout: Duration,
    pub self_id: SelfIdentity,
    pub whois: Arc<WhoIs>,
    pub tls: TlsHolder,
    pub preauth_audit: Arc<PreAuthAuditLimiter>,
}

async fn closed(rx: &mut watch::Receiver<bool>) {
    let _ = rx.wait_for(|down| *down).await;
}

/// Source-IP pre-filter run **before** acquiring a `direct_permits` slot so non-tailnet TCP
/// floods cannot consume direct-listener capacity. On rejection it writes a synchronous audit line
/// (mutex + flush) rate-limited per peer IP via `PreAuthAuditLimiter` — not zero-cost O(1) I/O.
fn allow_source_or_audit(
    app: &PtApp,
    limiter: &PreAuthAuditLimiter,
    peer_addr: SocketAddr,
) -> bool {
    let peer_ip = peer_addr.ip();
    let is_tailnet = match peer_ip {
        IpAddr::V4(v4) => is_tailnet_ipv4(v4),
        IpAddr::V6(_) => false,
    };
    if !is_tailnet {
        audit_transport_deny(
            app,
            limiter,
            peer_ip,
            PeerAudit {
                ip: peer_ip.to_string(),
                port: peer_addr.port(),
                node_id: None,
                tags: Vec::new(),
                user: None,
            },
            "non_tailnet_peer",
        );
        return false;
    }
    true
}

/// Serve the direct-bind tailnet TLS listener until `shutdown` becomes `true`.
///
/// Flood-control note (`#117`):
/// - Non-tailnet peers are rejected by [`allow_source_or_audit`] **before** acquiring a `permits`
///   slot, so they cannot consume `direct_permits`.
/// - Tailnet peers can still exhaust `direct_permits` (legacy loopback traffic remains isolated by
///   its own separate semaphore in `dual` mode).
/// - A permit is held for the full `handle_accepted_stream` lifecycle (WhoIs lookup, TLS
///   handshake, raw-head gate, and one full request lifecycle, where `request_deadline` can reach
///   3600s).
/// - The pre-permit rejection path writes its audit line synchronously (mutex + flush) inside the
///   accept loop; it is per-IP rate-limited by `PreAuthAuditLimiter`, not zero-cost O(1) I/O.
pub async fn serve_direct_until(
    listener: TcpListener,
    app: Arc<PtApp>,
    cfg: DirectListenerConfig,
    permits: Arc<Semaphore>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        let accepted = tokio::select! {
            r = listener.accept() => r,
            () = closed(&mut shutdown) => return,
        };
        let (stream, peer_addr) = match accepted {
            Ok(c) => c,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        if !allow_source_or_audit(&app, &cfg.preauth_audit, peer_addr) {
            drop(stream);
            continue;
        }
        let Ok(permit) = Arc::clone(&permits).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let _ = stream.set_nodelay(true);
        let app = Arc::clone(&app);
        let cfg = cfg.clone();
        let down = shutdown.clone();
        tokio::spawn(async move {
            handle_accepted_stream_with_permit(stream, peer_addr, app, cfg, down, Some(permit))
                .await;
        });
    }
}

/// Matched `(tag, node_id)` from `direct_bind.require_tag_nodes`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MatchedTagNode {
    tag: String,
    node_id: String,
}

/// Evaluate `direct_bind.require_tag_nodes` dual-condition bindings for a tagged node.
///
/// Matches only when `peer.user.is_none()`, `peer.tags` is non-empty and contains `rule.tag`,
/// `peer.node_id` equals `rule.node_id`, and (when set) `peer_ip` equals `rule.ip`.
fn match_tag_node_binding(
    peer_ip: IpAddr,
    peer: &oab_tailnet_identity::PeerIdentity,
    bindings: &[ap_core::config::TagNodeBinding],
) -> Option<MatchedTagNode> {
    if peer.user.is_some() || peer.tags.is_empty() {
        return None;
    }
    let peer_node_id = peer.node_id.as_deref()?.trim();
    if peer_node_id.is_empty() {
        return None;
    }
    for rule in bindings {
        let rule_tag = oab_tailnet_identity::normalize_tag(&rule.tag);
        let rule_node_id = rule.node_id.trim();
        if rule_tag.is_empty() || rule_node_id.is_empty() {
            continue;
        }
        if peer_node_id != rule_node_id {
            continue;
        }
        if let Some(expected_ip) = rule.ip {
            if peer_ip != IpAddr::V4(expected_ip) {
                continue;
            }
        }
        if peer
            .tags
            .iter()
            .any(|t| oab_tailnet_identity::normalize_tag(t) == rule_tag)
        {
            return Some(MatchedTagNode {
                tag: rule_tag,
                node_id: rule_node_id.to_string(),
            });
        }
    }
    None
}

/// Emit an audit record when a tagged peer is allowed via `direct_bind.require_tag_nodes`.
fn audit_tag_node_matched(app: &PtApp, peer: &PeerAudit, matched: &MatchedTagNode) {
    let rec = AuditRec {
        identity: String::new(),
        session: None,
        generation: None,
        route: None,
        method: String::new(),
        path: String::new(),
        aws_target: None,
        decision: "allow",
        code: Some("tag_node_matched".to_string()),
        status: 0,
        duration_ms: 0,
        bytes_sent: None,
        peer: Some(PeerAudit {
            ip: peer.ip.clone(),
            port: peer.port,
            node_id: Some(matched.node_id.clone()),
            tags: vec![matched.tag.clone()],
            user: None,
        }),
    };
    app.audit.write_rec(&rec);
}

/// Emit a pre-auth / transport-layer denial audit record, rate-limited per peer IP.
fn audit_transport_deny(
    app: &PtApp,
    limiter: &PreAuthAuditLimiter,
    peer_ip: IpAddr,
    peer: PeerAudit,
    code: &'static str,
) {
    if !limiter.allow(peer_ip) {
        return;
    }
    let rec = AuditRec {
        identity: String::new(),
        session: None,
        generation: None,
        route: None,
        method: String::new(),
        path: String::new(),
        aws_target: None,
        decision: "deny",
        code: Some(code.to_string()),
        status: 403,
        duration_ms: 0,
        bytes_sent: None,
        peer: Some(peer),
    };
    app.audit.write_rec(&rec);
}

/// Handle one accepted TCP stream using the provided `peer_addr`.
///
/// In production `serve_direct_until` always passes the real peer address returned by
/// `TcpListener::accept()`. Tests invoke this directly over loopback sockets with simulated
/// tailnet / self / non-tailnet peer addresses so production has zero test backdoors.
#[cfg(test)]
async fn handle_accepted_stream(
    stream: TcpStream,
    peer_addr: SocketAddr,
    app: Arc<PtApp>,
    cfg: DirectListenerConfig,
    shutdown: watch::Receiver<bool>,
) {
    handle_accepted_stream_with_permit(stream, peer_addr, app, cfg, shutdown, None).await;
}

async fn handle_accepted_stream_with_permit(
    stream: TcpStream,
    peer_addr: SocketAddr,
    app: Arc<PtApp>,
    cfg: DirectListenerConfig,
    shutdown: watch::Receiver<bool>,
    permit: Option<OwnedSemaphorePermit>,
) {
    let peer_ip = peer_addr.ip();
    let peer_port = peer_addr.port();

    // 1. Source IP must be tailnet IPv4 (100.64.0.0/10).
    if !allow_source_or_audit(&app, &cfg.preauth_audit, peer_addr) {
        return;
    }

    // 2. First-hand WhoIs lookup with bounded timeout.
    let whois = Arc::clone(&cfg.whois);
    let lookup_res = tokio::time::timeout(
        WHOIS_TIMEOUT.saturating_add(WHOIS_ASYNC_MARGIN),
        tokio::task::spawn_blocking(move || whois.lookup(peer_ip)),
    )
    .await;
    let peer = match lookup_res {
        Ok(Ok(Some(p))) => p,
        _ => {
            audit_transport_deny(
                &app,
                &cfg.preauth_audit,
                peer_ip,
                PeerAudit {
                    ip: peer_ip.to_string(),
                    port: peer_port,
                    node_id: None,
                    tags: Vec::new(),
                    user: None,
                },
                "whois_unavailable",
            );
            return;
        }
    };

    let peer_audit = PeerAudit {
        ip: peer_ip.to_string(),
        port: peer_port,
        node_id: peer.node_id.clone(),
        tags: peer.tags.clone(),
        user: peer.user.clone(),
    };

    // 3. Require non-empty Node.StableID before proceeding.
    if peer
        .node_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        audit_transport_deny(
            &app,
            &cfg.preauth_audit,
            peer_ip,
            peer_audit,
            "missing_node_id",
        );
        return;
    }

    // 4. Read binding policy from the current policy snapshot so allowlist changes (and
    // disabling `[direct_bind]`) hot-reload without restarting. Listener address and TLS cert
    // stay startup-owned.
    let (binding_policy, require_tag_nodes) = match app.policy.current() {
        Some(snap) => match snap.cfg.direct_bind.as_ref() {
            Some(d) if d.enabled => {
                // Defense in depth: even if a config bypassed validation, never let a tag bound
                // by `require_tag_nodes` be admitted via legacy tag-only `require_tags`.
                let bound_tags: std::collections::HashSet<String> = d
                    .require_tag_nodes
                    .iter()
                    .map(|b| oab_tailnet_identity::normalize_tag(&b.tag))
                    .filter(|t| !t.is_empty())
                    .collect();
                let effective_tags = d
                    .require_tags
                    .iter()
                    .filter(|t| !bound_tags.contains(&oab_tailnet_identity::normalize_tag(t)));
                let policy = BindingPolicy::new(
                    WhoIsMode::Enforce,
                    true,
                    d.require_users.iter(),
                    effective_tags,
                );
                // R1 F1 (matches #176 direct_bind_policy_source): fail closed when all allowlists
                // are empty so `binding_decision` cannot treat it as `no-binding`.
                if policy.require_users.is_empty()
                    && policy.require_tags.is_empty()
                    && d.require_tag_nodes.is_empty()
                {
                    audit_transport_deny(
                        &app,
                        &cfg.preauth_audit,
                        peer_ip,
                        peer_audit,
                        "direct_bind_allowlist_empty",
                    );
                    return;
                }
                (policy, d.require_tag_nodes.clone())
            }
            _ => {
                audit_transport_deny(
                    &app,
                    &cfg.preauth_audit,
                    peer_ip,
                    peer_audit,
                    "direct_bind_disabled",
                );
                return;
            }
        },
        None => {
            audit_transport_deny(
                &app,
                &cfg.preauth_audit,
                peer_ip,
                peer_audit,
                "policy_unavailable",
            );
            return;
        }
    };
    let (allowed, reason) =
        binding_decision(peer_ip, Some(&peer), &binding_policy, Some(&cfg.self_id));
    let mut matched_tag_node: Option<MatchedTagNode> = None;
    if !allowed {
        let denied_by_guard = matches!(
            reason,
            "self-peer" | "self-identity-unavailable" | "invalid-binding"
        );
        if !denied_by_guard {
            matched_tag_node = match_tag_node_binding(peer_ip, &peer, &require_tag_nodes);
        }
        if let Some(ref matched) = matched_tag_node {
            audit_tag_node_matched(&app, &peer_audit, matched);
        } else {
            audit_transport_deny(&app, &cfg.preauth_audit, peer_ip, peer_audit, reason);
            return;
        }
    } else if reason == "no-binding" {
        // require_users and require_tags are empty; require_tag_nodes is the active allowlist.
        matched_tag_node = match_tag_node_binding(peer_ip, &peer, &require_tag_nodes);
        if let Some(ref matched) = matched_tag_node {
            audit_tag_node_matched(&app, &peer_audit, matched);
        } else {
            audit_transport_deny(
                &app,
                &cfg.preauth_audit,
                peer_ip,
                peer_audit,
                "binding-not-matched",
            );
            return;
        }
    }

    // 5. Terminate TLS using the current published certificate.
    let server_cfg = match cfg.tls.read() {
        Ok(guard) => guard.clone(),
        Err(_) => {
            audit_transport_deny(
                &app,
                &cfg.preauth_audit,
                peer_ip,
                peer_audit,
                "tls_unavailable",
            );
            return;
        }
    };
    let Some(server_cfg) = server_cfg else {
        audit_transport_deny(
            &app,
            &cfg.preauth_audit,
            peer_ip,
            peer_audit,
            "tls_unavailable",
        );
        return;
    };
    let acceptor = TlsAcceptor::from(server_cfg);
    let tls_stream =
        match tokio::time::timeout(cfg.tls_handshake_timeout, acceptor.accept(stream)).await {
            Ok(Ok(s)) => s,
            _ => return,
        };

    // 6. Pre-hyper raw-head gate + single HTTP/1 request (enforced by ForceCloseNonUpgrade).
    // Requests matching the exact GateStore mobile route allowlist bypass caller-key auth ONLY
    // here after WhoIs Enforce has verified the peer; everything else goes to passthrough.
    let raw_limits = RawHeadLimits {
        header_read: cfg.limits.header_read,
        ..RawHeadLimits::default()
    };
    let gate_router = app.apns.as_ref().map(|a| a.router());
    let peer = Arc::new(peer);
    let binding_policy = Arc::new(binding_policy);
    let matched_tag_node = Arc::new(matched_tag_node);
    let self_id = cfg.self_id.clone();
    let (arm_tx, arm_rx) = tokio::sync::oneshot::channel::<()>();
    let arm_tx = Arc::new(std::sync::Mutex::new(Some(arm_tx)));
    let svc = service_fn(move |mut req: hyper::Request<Incoming>| {
        let app = Arc::clone(&app);
        let peer_audit = peer_audit.clone();
        let gate_router = gate_router.clone();
        let peer = Arc::clone(&peer);
        let binding_policy = Arc::clone(&binding_policy);
        let matched_tag_node = Arc::clone(&matched_tag_node);
        let self_id = self_id.clone();
        let arm_tx = Arc::clone(&arm_tx);
        async move {
            strip_identity_headers(req.headers_mut());
            // Only GET /api/v1/events/stream may perform an HTTP/1.1 upgrade on [direct_bind].
            // Route every other Upgrade attempt (allowlisted non-stream or passthrough) through
            // passthrough's structured `websocket_unsupported` refusal so it returns 501 JSON
            // and emits the standard deny + evidence audit records without leaking headers/tokens.
            let is_events_ws =
                req.method() == Method::GET && req.uri().path() == "/api/v1/events/stream";
            if req.headers().contains_key(http::header::UPGRADE) && !is_events_ws {
                drop(arm_tx.lock().ok().and_then(|mut g| g.take()));
                return passthrough::handle_with_peer(app, req.map(Body::new), peer_audit).await;
            }
            if let Some(router) = gate_router {
                if is_gate_route(req.method(), req.uri().path()) {
                    // Never trust a pre-existing PeerIdentity extension from any outer layer.
                    req.extensions_mut()
                        .remove::<sentinel_gate_core::PeerIdentity>();
                    let gate_peer = if matched_tag_node.is_some() {
                        let identity = peer.node_name.trim().to_ascii_lowercase();
                        if identity.is_empty() {
                            drop(arm_tx.lock().ok().and_then(|mut g| g.take()));
                            return Ok(sentinel_gate_core::GateError::untrusted_peer(
                                "tailnet peer identity has no login or node name",
                            )
                            .into_response());
                        }
                        sentinel_gate_core::PeerIdentity::new_machine(
                            identity,
                            peer.node_id.clone(),
                        )
                    } else {
                        match sentinel_gate_core::verify_whois_enforce(
                            peer_ip,
                            Some(peer.as_ref()),
                            binding_policy.as_ref(),
                            Some(&self_id),
                        ) {
                            Ok(id) => id,
                            Err(err) => {
                                drop(arm_tx.lock().ok().and_then(|mut g| g.take()));
                                return Ok(err.into_response());
                            }
                        }
                    };
                    req.extensions_mut().insert(gate_peer);
                    let gate_svc = TowerToHyperService::new(router);
                    return match gate_svc.call(req.map(Body::new)).await {
                        Ok(resp) => {
                            if let Some(tx) = arm_tx.lock().ok().and_then(|mut g| g.take()) {
                                if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                                    let _ = tx.send(());
                                }
                            }
                            Ok(resp)
                        }
                        Err(never) => match never {},
                    };
                }
            }
            drop(arm_tx.lock().ok().and_then(|mut g| g.take()));
            passthrough::handle_with_peer(app, req.map(Body::new), peer_audit).await
        }
    });
    // F3: scope shutdown and `WS_MAX_LIFETIME` to upgraded WebSocket connections only. Ordinary
    // in-flight HTTP requests disarm the stop guard and finish cleanly under their own deadlines
    // and `app.hold.drain_pending()`.
    let mut shutdown_rx = shutdown;
    let stop = Box::pin(async move {
        if arm_rx.await.is_err() {
            return false;
        }
        tokio::select! {
            () = closed(&mut shutdown_rx) => {}
            () = tokio::time::sleep(WS_MAX_LIFETIME) => {}
        }
        true
    });
    let guarded_stream = PermitIo {
        inner: tls_stream,
        _permit: permit,
        stop: StopState::Pending(stop),
    };
    let _ = RawHeadGate::serve_one_http1_with_upgrades(guarded_stream, raw_limits, svc).await;
}

/// Remove untrusted forwarded/identity headers before entering the passthrough handler.
fn strip_identity_headers(headers: &mut http::HeaderMap) {
    let to_remove: Vec<http::HeaderName> = headers
        .keys()
        .filter(|name| is_identity_header_to_strip(name.as_str()))
        .cloned()
        .collect();
    for name in to_remove {
        headers.remove(name);
    }
}

/// Returns `true` only for a safe single path segment (no traversal, encoding, or separators).
fn is_safe_gate_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains("..")
        && seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GateRoutePolicy {
    Allow,
    Deny,
}

/// Explicit `[direct_bind]` exposure policy for every route in [`GateRoute`].
///
/// This match is intentionally exhaustive (no wildcard arm) so adding a new route to
/// `sentinel_gate_core::GateRoute` fails to compile until it is explicitly allowed or denied.
const fn gate_route_policy(route: GateRoute) -> GateRoutePolicy {
    match route {
        // Intentionally not exposed on `[direct_bind]`.
        GateRoute::SpaIndex => GateRoutePolicy::Deny,
        GateRoute::WellKnown
        | GateRoute::AppleAppSiteAssociation
        | GateRoute::PairingOptions
        | GateRoute::PairingComplete
        | GateRoute::PasskeyRegisterOptions
        | GateRoute::PasskeyRegisterComplete
        | GateRoute::PasskeyAuthOptions
        | GateRoute::PasskeyAuthComplete
        | GateRoute::UpdateApns
        | GateRoute::DeleteApns
        | GateRoute::UpdateFcm
        | GateRoute::DeleteFcm
        | GateRoute::UpdateLocale
        | GateRoute::RevokeDevice
        | GateRoute::EventsStream
        | GateRoute::ListEvents
        | GateRoute::GetEvent
        | GateRoute::GetStats
        | GateRoute::SubmitDecision
        | GateRoute::GetAutopilotStatus
        | GateRoute::SetAutopilotMode
        | GateRoute::UpdateAutopilotPreferences
        | GateRoute::GetTierOverrides
        | GateRoute::TierOverrideStepUpKeyChallenge
        | GateRoute::RegisterTierOverrideStepUpKey
        | GateRoute::TierOverrideStepUpChallenge
        | GateRoute::UpdateTierOverride => GateRoutePolicy::Allow,
    }
}

/// Matches a request path against a `GateRoute` pattern segment-by-segment.
///
/// Static segments must match verbatim; `{param}` segments must satisfy [`is_safe_gate_segment`].
fn matches_gate_route_pattern(pattern: &str, path: &str) -> bool {
    let mut pat_segs = pattern.split('/');
    let mut path_segs = path.split('/');
    loop {
        match (pat_segs.next(), path_segs.next()) {
            (None, None) => return true,
            (Some(pat), Some(actual)) => {
                let matched = if pat.starts_with('{') && pat.ends_with('}') && pat.len() > 2 {
                    is_safe_gate_segment(actual)
                } else {
                    actual == pat
                };
                if !matched {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Strict exact method+path allowlist for `sentinel-gate-core` GateStore mobile routes mounted on the
/// WhoIs-Enforce-verified `[direct_bind]` TLS listener.
///
/// Driven by [`GateRoute::ALL`] and [`gate_route_policy`] so router and allowlist cannot drift.
/// Rejects percent-encoding (`%`), backslashes (`\`), double slashes (`//`), control bytes,
/// whitespace, and dot-segment traversal so non-allowlisted paths can never bypass caller-key auth.
pub(crate) fn is_gate_route(method: &Method, path: &str) -> bool {
    is_gate_route_with(
        GateRoute::ALL
            .iter()
            .map(|&route| (route.method(), route.path(), gate_route_policy(route))),
        method,
        path,
    )
}

/// Evaluates `method`/`path` against route policies; any matching `Deny` is an immediate fail-closed veto regardless of ordering.
fn is_gate_route_with<'a>(
    routes: impl IntoIterator<Item = (Method, &'a str, GateRoutePolicy)>,
    method: &Method,
    path: &str,
) -> bool {
    if !path.starts_with('/') {
        return false;
    }
    if path
        .bytes()
        .any(|b| matches!(b, b'%' | b'\\' | b'\0') || b <= 0x20 || b == 0x7f)
    {
        return false;
    }
    if path.contains("//") {
        return false;
    }
    let mut allowed = false;
    for (route_method, pattern, policy) in routes {
        if route_method == *method && matches_gate_route_pattern(pattern, path) {
            match policy {
                GateRoutePolicy::Deny => return false,
                GateRoutePolicy::Allow => allowed = true,
            }
        }
    }
    allowed
}

/// Minimal health/smoke-only loopback listener used in `direct_only` mode.
///
/// It holds no reference to `PtApp`, policy, classifier, credentials, or hold table, so a local
/// process can never reach the passthrough data plane through loopback.
pub async fn serve_health_only_until(listener: TcpListener, mut shutdown: watch::Receiver<bool>) {
    let router = Router::new().route(
        "/healthz",
        get(|| async { (StatusCode::OK, r#"{"ok":true,"mode":"direct_only"}"#) }),
    );
    let _ = axum::serve(listener, router)
        .with_graceful_shutdown(async move {
            closed(&mut shutdown).await;
        })
        .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{buffer_sink, caller_key, client_for, start_upstream, Scratch, HOST};
    use ap_broker::registry::sha256_hex;
    use oab_tailnet_identity::{CliFn, WhoIsConfig};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::RwLock;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    fn make_self_signed_tls() -> (Arc<rustls::ServerConfig>, Arc<rustls::ClientConfig>) {
        let cert = rcgen::generate_simple_self_signed(vec!["gate.example.test".into()]).unwrap();
        let cert_der = cert.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(cert.key_pair.serialize_der().into());

        let server_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();

        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(cert_der.to_vec())).unwrap();
        let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();

        (Arc::new(server_cfg), Arc::new(client_cfg))
    }

    fn whois_json(name: &str, stable_id: &str, user: Option<&str>, tags: &[&str]) -> String {
        let user_profile = match user {
            Some(login) => serde_json::json!({ "LoginName": login }),
            None => serde_json::json!({}),
        };
        serde_json::json!({
            "Node": {
                "Name": format!("{name}.tailnet.ts.net."),
                "StableID": stable_id,
                "Tags": tags,
            },
            "UserProfile": user_profile
        })
        .to_string()
    }

    fn mock_whois(response: Result<String, String>, delay: Duration) -> Arc<WhoIs> {
        let cli: Arc<CliFn> = Arc::new(move |args: &[&str], _timeout: Duration| {
            if !delay.is_zero() {
                std::thread::sleep(delay);
            }
            assert_eq!(args[0], "whois");
            response.clone()
        });
        Arc::new(WhoIs::with_config(
            cli,
            WhoIsConfig {
                timeout: Duration::from_millis(200),
                ..WhoIsConfig::default()
            },
        ))
    }

    async fn setup_app_with(
        require_users: &[&str],
        require_tags: &[&str],
        direct_authority: Option<&str>,
    ) -> (
        Arc<PtApp>,
        Arc<std::sync::Mutex<Vec<u8>>>,
        String,
        Scratch,
        crate::test_support::Upstream,
    ) {
        let up = start_upstream().await;
        let s = Scratch::new("direct");
        let key = caller_key();
        let users_toml = serde_json::to_string(require_users).unwrap();
        let tags_toml = serde_json::to_string(require_tags).unwrap();
        let auth_line = match direct_authority {
            Some(a) => format!("public_authority = \"{a}\"\n"),
            None => String::new(),
        };
        let text = format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = {users_toml}
require_tags = {tags_toml}
{auth_line}[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{}"
[[route]]
name = "discord"
host = "{HOST}"
port = {}
mode = "passthrough"
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["POST"]
path_patterns = ["/channels/*/messages"]
decision = "hold"
"#,
            sha256_hex(&key),
            up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let cfg = ap_core::config::load(&text).unwrap();
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));
        (app, audit, key, s, up)
    }

    async fn setup_app() -> (
        Arc<PtApp>,
        Arc<std::sync::Mutex<Vec<u8>>>,
        String,
        Scratch,
        crate::test_support::Upstream,
    ) {
        setup_app_with(&["alice@example.com"], &["tag:allowed"], None).await
    }

    fn audit_lines(buf: &Arc<std::sync::Mutex<Vec<u8>>>) -> Vec<String> {
        let bytes = buf.lock().unwrap().clone();
        String::from_utf8_lossy(&bytes)
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn base_self_id() -> SelfIdentity {
        SelfIdentity {
            ips: vec!["100.64.0.1".parse().unwrap()],
            node_id: Some("nSELF".into()),
        }
    }

    async fn run_one_direct(
        app: Arc<PtApp>,
        cfg: DirectListenerConfig,
        peer_addr: SocketAddr,
        client_tls: Arc<rustls::ClientConfig>,
        raw_req: &str,
    ) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_accepted_stream(stream, peer_addr, app, cfg, rx).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_tls);
        let name = ServerName::try_from("gate.example.test").unwrap();
        let resp = match connector.connect(name, tcp).await {
            Ok(mut tls) => {
                let _ = tls.write_all(raw_req.as_bytes()).await;
                let mut buf = vec![0u8; 4096];
                match tokio::time::timeout(Duration::from_secs(3), tls.read(&mut buf)).await {
                    Ok(Ok(n)) => String::from_utf8_lossy(&buf[..n]).into_owned(),
                    _ => String::new(),
                }
            }
            Err(_) => String::new(),
        };
        let _ = server.await;
        resp
    }

    #[tokio::test]
    async fn bind_tailnet_refuses_non_tailnet_addresses() {
        for addr in ["127.0.0.1:0", "0.0.0.0:0", "192.168.1.1:0", "[::1]:0"] {
            let err = bind_tailnet(addr.parse().unwrap())
                .await
                .expect_err("non-tailnet bind must fail");
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn parse_self_identity_requires_ips_and_stable_id() {
        let ok = parse_self_identity(
            r#"{"Self":{"ID":"nSELF123","TailscaleIPs":["100.64.0.1","fd7a::1"]}}"#,
        )
        .unwrap();
        assert_eq!(ok.node_id.as_deref(), Some("nSELF123"));
        assert_eq!(ok.ips.len(), 2);

        assert!(parse_self_identity(r#"{"Self":{"TailscaleIPs":["100.64.0.1"]}}"#).is_err());
        assert!(parse_self_identity(r#"{"Self":{"ID":"nSELF123","TailscaleIPs":[]}}"#).is_err());
    }

    #[tokio::test]
    async fn remote_node_with_valid_key_and_binding_is_allowed_and_audited_without_raw_key() {
        let (app, audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "laptop",
                    "nREMOTE1",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        let resp = run_one_direct(
            app,
            cfg,
            "100.64.0.42:54321".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");

        let lines = audit_lines(&audit);
        let raw = lines.join("\n");
        assert!(
            !raw.contains(&key),
            "audit must never contain raw caller key"
        );
        let rec: Value = lines
            .iter()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v.get("decision").is_some())
            .expect("audit record present");
        assert_eq!(rec["decision"], "allow");
        assert_eq!(rec["identity"], "muse-pilot");
        assert_eq!(rec["peer"]["ip"], "100.64.0.42");
        assert_eq!(rec["peer"]["port"], 54321);
        assert_eq!(rec["peer"]["node_id"], "nREMOTE1");
        assert_eq!(rec["peer"]["user"], "alice@example.com");
        assert_eq!(rec["peer"]["tags"], serde_json::json!([]));
    }

    #[tokio::test]
    async fn self_connect_by_stable_id_is_refused_before_hold() {
        let (app, audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "self-box",
                    "nSELF",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "POST /discord/channels/1/messages HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}"
        );
        let resp = run_one_direct(
            Arc::clone(&app),
            cfg,
            "100.64.0.99:44444".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert_eq!(resp, "", "self-connect must be refused before TLS/response");
        assert_eq!(app.hold.pending_len(), 0, "no hold may be created");
        let rec: Value = serde_json::from_str(&audit_lines(&audit)[0]).unwrap();
        assert_eq!(rec["decision"], "deny");
        assert_eq!(rec["code"], "self-peer");
        assert_eq!(rec["peer"]["node_id"], "nSELF");
    }

    #[tokio::test]
    async fn whois_failure_and_non_tailnet_ip_refused_before_hold() {
        let (app, audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(Err("lookup failed".into()), Duration::ZERO),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "POST /discord/channels/1/messages HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}"
        );

        let r1 = run_one_direct(
            Arc::clone(&app),
            cfg.clone(),
            "100.64.0.42:50001".parse().unwrap(),
            Arc::clone(&client_tls),
            &req,
        )
        .await;
        assert_eq!(r1, "");

        let r2 = run_one_direct(
            Arc::clone(&app),
            cfg,
            "192.168.1.50:50002".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert_eq!(r2, "");
        assert_eq!(app.hold.pending_len(), 0);
        let lines = audit_lines(&audit);
        assert_eq!(lines.len(), 2);
        let a1: Value = serde_json::from_str(&lines[0]).unwrap();
        let a2: Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(a1["code"], "whois_unavailable");
        assert_eq!(a2["code"], "non_tailnet_peer");
    }

    #[tokio::test]
    async fn valid_caller_key_from_non_allowlisted_node_is_refused() {
        let (app, audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "rogue",
                    "nROGUE",
                    Some("mallory@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        let resp = run_one_direct(
            Arc::clone(&app),
            cfg,
            "100.64.0.77:55555".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert_eq!(resp, "");
        assert_eq!(app.hold.pending_len(), 0);
        let rec: Value = serde_json::from_str(&audit_lines(&audit)[0]).unwrap();
        assert_eq!(rec["decision"], "deny");
        assert_eq!(rec["code"], "binding-not-matched");
        assert_eq!(rec["peer"]["user"], "mallory@example.com");
        assert!(!audit_lines(&audit)[0].contains(&key));
    }

    #[tokio::test]
    async fn tagged_node_uses_none_user_semantics_and_matches_tag() {
        let (app, audit, key, _s, _up) =
            setup_app_with(&["alice@example.com"], &["tag:agent"], None).await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "bot-node",
                    "nTAGGED1",
                    Some("alice@example.com"),
                    &["tag:agent"],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        let resp = run_one_direct(
            app,
            cfg,
            "100.64.0.88:55556".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
        let rec: Value = audit_lines(&audit)
            .iter()
            .filter_map(|l| serde_json::from_str::<Value>(l).ok())
            .find(|v| v.get("decision").is_some())
            .unwrap();
        assert!(rec["peer"]["user"].is_null());
        assert_eq!(rec["peer"]["tags"], serde_json::json!(["tag:agent"]));
    }

    #[tokio::test]
    async fn health_only_loopback_cannot_reach_passthrough_routes() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve_health_only_until(listener, rx));

        let mut c1 = TcpStream::connect(addr).await.unwrap();
        c1.write_all(b"GET /healthz HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 1024];
        let n = c1.read(&mut buf).await.unwrap();
        let r1 = String::from_utf8_lossy(&buf[..n]);
        assert!(r1.starts_with("HTTP/1.1 200"), "got: {r1}");

        let mut c2 = TcpStream::connect(addr).await.unwrap();
        c2.write_all(
            b"GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let n2 = c2.read(&mut buf).await.unwrap();
        let r2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(r2.starts_with("HTTP/1.1 404"), "got: {r2}");

        let _ = tx.send(true);
        let _ = task.await;
    }

    #[tokio::test]
    async fn dual_listener_shares_same_policy_and_hold_state() {
        let (app, _audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let direct_cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "laptop",
                    "nREMOTE2",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };

        // Start legacy loopback listener sharing the exact same Arc<PtApp>.
        let legacy_l = crate::listener::bind_loopback("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let legacy_addr = legacy_l.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let permits = Arc::new(Semaphore::new(16));
        let legacy_task = tokio::spawn(crate::listener::public::serve_public_until(
            legacy_l,
            Arc::clone(&app),
            PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            Arc::clone(&permits),
            shutdown_rx.clone(),
        ));

        // Submit a held request on the direct listener (in background because it blocks on hold).
        let direct_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_l.local_addr().unwrap();
        let app_for_direct = Arc::clone(&app);
        let direct_task = tokio::spawn(async move {
            let (stream, _) = direct_l.accept().await.unwrap();
            handle_accepted_stream(
                stream,
                "100.64.0.42:54321".parse().unwrap(),
                app_for_direct,
                direct_cfg,
                shutdown_rx,
            )
            .await;
        });

        let hold_req = format!(
            "POST /discord/channels/123/messages HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}"
        );
        let client_done = Arc::new(AtomicBool::new(false));
        let client_done_bg = Arc::clone(&client_done);
        let client_task = tokio::spawn(async move {
            let tcp = TcpStream::connect(direct_addr).await.unwrap();
            let connector = tokio_rustls::TlsConnector::from(client_tls);
            let name = ServerName::try_from("gate.example.test").unwrap();
            let mut tls = connector.connect(name, tcp).await.unwrap();
            tls.write_all(hold_req.as_bytes()).await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
                .await
                .unwrap()
                .unwrap();
            client_done_bg.store(true, Ordering::Release);
            String::from_utf8_lossy(&buf[..n]).into_owned()
        });

        // Wait until the hold created via the direct listener is visible in the shared HoldTable.
        let mut seen = false;
        for _ in 0..50 {
            if app.hold.pending_len() == 1 {
                seen = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            seen,
            "hold created on direct listener must be visible in shared app.hold; audit={:?}",
            audit_lines(&_audit)
        );

        // Legacy loopback listener still serves allowed requests concurrently using the same app.
        let mut leg = TcpStream::connect(legacy_addr).await.unwrap();
        let allow_req = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\nConnection: close\r\n\r\n"
        );
        leg.write_all(allow_req.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = leg.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));

        // Drain the shared hold table and confirm the direct request completes cleanly.
        assert!(!client_done.load(Ordering::Acquire));
        app.hold.drain_pending();
        let resp = client_task.await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 503"), "got: {resp}");

        let _ = shutdown_tx.send(true);
        let _ = legacy_task.await;
        let _ = direct_task.await;
    }
    #[tokio::test]
    async fn dual_mode_enforces_exact_per_listener_authority() {
        let (app, _audit, key, _s, _up) =
            setup_app_with(&["alice@example.com"], &[], Some("gate.example.test:8444")).await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let direct_cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "laptop",
                    "nREMOTE1",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };

        // Direct listener accepts exact :8444 authority and rejects portless legacy authority.
        let direct_ok = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test:8444\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        let direct_wrong = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        let r_d_ok = run_one_direct(
            Arc::clone(&app),
            direct_cfg.clone(),
            "100.64.0.42:54321".parse().unwrap(),
            Arc::clone(&client_tls),
            &direct_ok,
        )
        .await;
        assert!(
            r_d_ok.starts_with("HTTP/1.1 200"),
            "direct :8444 failed: {r_d_ok}"
        );
        let r_d_bad = run_one_direct(
            Arc::clone(&app),
            direct_cfg,
            "100.64.0.42:54322".parse().unwrap(),
            client_tls,
            &direct_wrong,
        )
        .await;
        assert!(
            r_d_bad.starts_with("HTTP/1.1 400"),
            "direct portless must fail: {r_d_bad}"
        );

        // Legacy loopback listener accepts portless authority and rejects :8444 authority.
        let legacy_l = crate::listener::bind_loopback("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let legacy_addr = legacy_l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let legacy_task = tokio::spawn(crate::listener::public::serve_public_until(
            legacy_l,
            Arc::clone(&app),
            PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            Arc::new(Semaphore::new(8)),
            rx,
        ));

        let mut c1 = TcpStream::connect(legacy_addr).await.unwrap();
        let leg_ok = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\nConnection: close\r\n\r\n"
        );
        c1.write_all(leg_ok.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n1 = c1.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n1]).starts_with("HTTP/1.1 200"),
            "legacy portless failed"
        );

        let mut c2 = TcpStream::connect(legacy_addr).await.unwrap();
        let leg_bad = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test:8444\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\nConnection: close\r\n\r\n"
        );
        c2.write_all(leg_bad.as_bytes()).await.unwrap();
        let n2 = c2.read(&mut buf).await.unwrap();
        assert!(
            String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 400"),
            "legacy :8444 must fail"
        );

        let _ = tx.send(true);
        let _ = legacy_task.await;
    }

    #[tokio::test]
    async fn direct_hold_transitions_carry_peer_in_best_effort_and_durable_modes() {
        use crate::durable::fault::MemFs;
        use crate::durable::{DurableSink, Params};

        async fn run_mode(durable_mode: bool) {
            let (mut app, best_effort_buf, key, _s, _up) = setup_app().await;
            let fs = if durable_mode {
                let fs = MemFs::new();
                let params = Params {
                    channel_capacity: 64,
                    write_timeout: Duration::from_millis(1500),
                    retry: Duration::from_millis(50),
                    max_record_bytes: 4096,
                    max_total_bytes: 1 << 30,
                    group_commit: false,
                    group_commit_max_ms: 5,
                    max_segment_bytes: 67_108_864,
                    shutdown_grace: Duration::from_millis(500),
                    ready_writes: 3,
                    ready_after: Duration::from_millis(200),
                };
                let sink = DurableSink::start(Box::new(fs.clone()), params, Arc::new(|_| {}))
                    .expect("durable sink starts");
                PtApp::set_durable(&mut app, Arc::clone(&sink));
                Some((fs, sink))
            } else {
                None
            };

            let (server_tls, client_tls) = make_self_signed_tls();
            let direct_cfg = DirectListenerConfig {
                limits: PublicLimits {
                    max_connections: 8,
                    header_read: Duration::from_secs(5),
                },
                tls_handshake_timeout: Duration::from_secs(5),
                self_id: base_self_id(),
                whois: mock_whois(
                    Ok(whois_json(
                        "laptop",
                        "nHOLD1",
                        Some("alice@example.com"),
                        &[],
                    )),
                    Duration::ZERO,
                ),
                tls: Arc::new(RwLock::new(Some(server_tls))),
                preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
            };

            let direct_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let direct_addr = direct_l.local_addr().unwrap();
            let (_tx, rx) = watch::channel(false);
            let app_for_direct = Arc::clone(&app);
            let server_task = tokio::spawn(async move {
                let (stream, _) = direct_l.accept().await.unwrap();
                handle_accepted_stream(
                    stream,
                    "100.64.0.42:54321".parse().unwrap(),
                    app_for_direct,
                    direct_cfg,
                    rx,
                )
                .await;
            });

            let hold_req = format!(
                "POST /discord/channels/123/messages HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\ncontent-type: application/json\r\ncontent-length: 2\r\n\r\n{{}}"
            );
            let client_task = tokio::spawn(async move {
                let tcp = TcpStream::connect(direct_addr).await.unwrap();
                let connector = tokio_rustls::TlsConnector::from(client_tls);
                let name = ServerName::try_from("gate.example.test").unwrap();
                let mut tls = connector.connect(name, tcp).await.unwrap();
                tls.write_all(hold_req.as_bytes()).await.unwrap();
                let mut buf = vec![0u8; 4096];
                let n = tokio::time::timeout(Duration::from_secs(5), tls.read(&mut buf))
                    .await
                    .unwrap()
                    .unwrap();
                String::from_utf8_lossy(&buf[..n]).into_owned()
            });

            let mut hold_id = None;
            for _ in 0..50 {
                if let Some(first) = app.hold.list().into_iter().next() {
                    hold_id = Some(first.id);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            let hold_id = hold_id.expect("hold must appear in shared table");
            assert_eq!(
                app.hold.approve(&hold_id, "alice").await,
                crate::hold::ApproveResult::Success
            );

            let resp = client_task.await.unwrap();
            assert!(resp.starts_with("HTTP/1.1 200"), "got: {resp}");
            let _ = server_task.await;

            if let Some((fs, sink)) = fs {
                assert!(sink.shutdown().await);
                let raw = fs.lines().join("\n");
                assert!(
                    !raw.contains(&key),
                    "durable audit must never contain raw key"
                );
                let recs = fs.records();
                for expected in ["held", "approved", "forward_started", "completed"] {
                    let rec = recs
                        .iter()
                        .find(|v| {
                            v.get("request_id").and_then(Value::as_str) == Some(hold_id.as_str())
                                && v.get("kind").and_then(Value::as_str) == Some(expected)
                        })
                        .unwrap_or_else(|| panic!("missing durable {expected} record: {recs:?}"));
                    assert_eq!(rec["peer"]["ip"], "100.64.0.42");
                    assert_eq!(rec["peer"]["port"], 54321);
                    assert_eq!(rec["peer"]["node_id"], "nHOLD1");
                    assert_eq!(rec["peer"]["user"], "alice@example.com");
                    assert_eq!(rec["peer"]["tags"], serde_json::json!([]));
                }
            } else {
                let lines = audit_lines(&best_effort_buf);
                let raw = lines.join("\n");
                assert!(
                    !raw.contains(&key),
                    "best-effort audit must never contain raw key"
                );
                let recs: Vec<Value> = lines
                    .iter()
                    .filter_map(|l| serde_json::from_str::<Value>(l).ok())
                    .filter(|v| {
                        v.get("request_id").and_then(Value::as_str) == Some(hold_id.as_str())
                    })
                    .collect();
                for expected in ["held", "approved", "forward_started", "completed"] {
                    let rec = recs
                        .iter()
                        .find(|v| v.get("transition").and_then(Value::as_str) == Some(expected))
                        .unwrap_or_else(|| {
                            panic!("missing best-effort {expected} record: {recs:?}")
                        });
                    assert_eq!(rec["peer"]["ip"], "100.64.0.42");
                    assert_eq!(rec["peer"]["port"], 54321);
                    assert_eq!(rec["peer"]["node_id"], "nHOLD1");
                    assert_eq!(rec["peer"]["user"], "alice@example.com");
                    assert_eq!(rec["peer"]["tags"], serde_json::json!([]));
                }
            }
        }

        run_mode(false).await;
        run_mode(true).await;
    }

    #[tokio::test]
    async fn dual_mode_permits_are_isolated_across_listeners() {
        let (app, _audit, key, _s, _up) = setup_app().await;
        let (server_tls, client_tls) = make_self_signed_tls();
        let legacy_permits = Arc::new(Semaphore::new(1));
        let direct_permits = Arc::new(Semaphore::new(1));

        let legacy_l = crate::listener::bind_loopback("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let legacy_addr = legacy_l.local_addr().unwrap();
        let direct_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let direct_addr = direct_l.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);

        let legacy_task = tokio::spawn(crate::listener::public::serve_public_until(
            legacy_l,
            Arc::clone(&app),
            PublicLimits {
                max_connections: 1,
                header_read: Duration::from_secs(5),
            },
            Arc::clone(&legacy_permits),
            rx.clone(),
        ));

        let direct_cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 1,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "laptop",
                    "nISO1",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };

        // 1. Exhaust direct_permits; legacy loopback still answers 200.
        let held_direct = Arc::clone(&direct_permits).acquire_owned().await.unwrap();
        assert!(Arc::clone(&direct_permits).try_acquire_owned().is_err());
        let mut leg = TcpStream::connect(legacy_addr).await.unwrap();
        let req_leg = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\nConnection: close\r\n\r\n"
        );
        leg.write_all(req_leg.as_bytes()).await.unwrap();
        let mut buf = vec![0u8; 4096];
        let n = leg.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"));
        drop(held_direct);

        // 2. Exhaust legacy_permits; direct listener still acquires its permit and answers 200.
        let held_legacy = Arc::clone(&legacy_permits).acquire_owned().await.unwrap();
        assert!(Arc::clone(&legacy_permits).try_acquire_owned().is_err());
        let direct_permit = Arc::clone(&direct_permits).try_acquire_owned().unwrap();
        let app_d = Arc::clone(&app);
        let direct_task = tokio::spawn(async move {
            let (stream, _) = direct_l.accept().await.unwrap();
            handle_accepted_stream(
                stream,
                "100.64.0.42:54321".parse().unwrap(),
                app_d,
                direct_cfg,
                rx,
            )
            .await;
            drop(direct_permit);
        });
        let tcp = TcpStream::connect(direct_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_tls);
        let name = ServerName::try_from("gate.example.test").unwrap();
        let mut tls = connector.connect(name, tcp).await.unwrap();
        let req_dir = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );
        tls.write_all(req_dir.as_bytes()).await.unwrap();
        let n2 = tls.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n2]).starts_with("HTTP/1.1 200"));
        drop(held_legacy);

        let _ = tx.send(true);
        let _ = legacy_task.await;
        let _ = direct_task.await;
    }
    #[tokio::test]
    async fn hot_reload_revokes_removed_user_and_disabled_direct_bind_without_restart() {
        let (app, audit, key, s, _up) = setup_app_with(&["alice@example.com"], &[], None).await;
        let policy_path = s.path().join("policy.toml");
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg_alice = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json(
                    "laptop",
                    "nALICE",
                    Some("alice@example.com"),
                    &[],
                )),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(Arc::clone(&server_tls)))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let req = format!(
            "GET /discord/api/x HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\n\r\n"
        );

        // 1. Initially allowed.
        let r1 = run_one_direct(
            Arc::clone(&app),
            cfg_alice.clone(),
            "100.64.0.42:54321".parse().unwrap(),
            Arc::clone(&client_tls),
            &req,
        )
        .await;
        assert!(r1.starts_with("HTTP/1.1 200"), "initial allow failed: {r1}");

        // 2. Rewrite policy removing alice@example.com; reload without restart.
        let orig = std::fs::read_to_string(&policy_path).unwrap();
        let revoked = orig.replace(
            "require_users = [\"alice@example.com\"]",
            "require_users = [\"bob@example.com\"]",
        );
        assert_ne!(orig, revoked);
        std::fs::write(&policy_path, &revoked).unwrap();
        app.reload_tick();

        let r2 = run_one_direct(
            Arc::clone(&app),
            cfg_alice,
            "100.64.0.42:54322".parse().unwrap(),
            Arc::clone(&client_tls),
            &req,
        )
        .await;
        assert_eq!(r2, "", "revoked user must be denied after hot reload");
        assert!(
            audit_lines(&audit)
                .iter()
                .any(|l| l.contains("\"code\":\"binding-not-matched\"")),
            "expected binding-not-matched deny in audit"
        );

        // 3. Rewrite policy setting enabled = false; reload without restart.
        let disabled = revoked.replace("enabled = true", "enabled = false");
        assert_ne!(revoked, disabled);
        std::fs::write(&policy_path, &disabled).unwrap();
        app.reload_tick();

        let cfg_bob = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Ok(whois_json("bob-box", "nBOB", Some("bob@example.com"), &[])),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let r3 = run_one_direct(
            Arc::clone(&app),
            cfg_bob,
            "100.64.0.43:54323".parse().unwrap(),
            client_tls,
            &req,
        )
        .await;
        assert_eq!(r3, "", "disabled direct_bind must deny new connections");
        assert!(
            audit_lines(&audit)
                .iter()
                .any(|l| l.contains("\"code\":\"direct_bind_disabled\"")),
            "expected direct_bind_disabled deny in audit"
        );
    }

    #[tokio::test]
    async fn non_tailnet_source_rejected_before_acquiring_permit() {
        let (app, audit, _key, _s, _up) = setup_app().await;
        let (server_tls, _client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 1,
                header_read: Duration::from_secs(5),
            },
            tls_handshake_timeout: Duration::from_secs(5),
            self_id: base_self_id(),
            whois: mock_whois(
                Err("must not be called for non-tailnet peer".into()),
                Duration::ZERO,
            ),
            tls: Arc::new(RwLock::new(Some(server_tls))),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };

        // Run the real accept loop on loopback with 0 available permits.
        // Loopback (127.0.0.1) is non-tailnet, so it must be rejected by the pre-permit filter
        // and emit a `non_tailnet_peer` audit record even though the semaphore is empty.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let permits = Arc::new(Semaphore::new(0));
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_direct_until(
            listener,
            Arc::clone(&app),
            cfg,
            permits,
            rx,
        ));

        let mut client = TcpStream::connect(addr).await.unwrap();
        let mut buf = [0u8; 64];
        let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
            .await
            .expect("connection should close promptly")
            .unwrap_or(0);
        assert_eq!(n, 0, "non-tailnet connection must be closed with EOF");

        // Wait briefly for the accept loop to finish flushing the audit line.
        let mut saw_deny = false;
        for _ in 0..50 {
            if audit_lines(&audit)
                .iter()
                .any(|l| l.contains("\"code\":\"non_tailnet_peer\""))
            {
                saw_deny = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            saw_deny,
            "expected non_tailnet_peer audit record under 0 permits; got {:?}",
            audit_lines(&audit)
        );

        let _ = tx.send(true);
        let _ = server.await;
    }
    #[tokio::test]
    async fn allow_source_or_audit_rejects_ipv6_and_allows_tailnet_ipv4() {
        let (app, audit, _key, _s, _up) = setup_app().await;
        let limiter = PreAuthAuditLimiter::new();

        assert!(!allow_source_or_audit(
            &app,
            &limiter,
            "[::1]:54321".parse().unwrap()
        ));
        assert!(!allow_source_or_audit(
            &app,
            &limiter,
            "[fd7a:115c:a1e0::1]:54322".parse().unwrap()
        ));
        assert!(allow_source_or_audit(
            &app,
            &limiter,
            "100.64.0.42:54323".parse().unwrap()
        ));

        let lines = audit_lines(&audit);
        assert_eq!(lines.len(), 2);
        let a1: Value = serde_json::from_str(&lines[0]).unwrap();
        let a2: Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(a1["code"], "non_tailnet_peer");
        assert_eq!(a1["peer"]["ip"], "::1");
        assert_eq!(a2["code"], "non_tailnet_peer");
        assert_eq!(a2["peer"]["ip"], "fd7a:115c:a1e0::1");
    }
    fn attach_disabled_apns(app: &mut Arc<PtApp>) {
        let store = sentinel_gate_core::GateStore::new(
            sentinel_gate_core::GateConfig::new("sentinel.local", "Sentinel Gate")
                .with_owner_identities([
                    "alice@example.com",
                    "alice@example.ts.net",
                    "owner@example.com",
                ]),
        );
        let state = Arc::new(crate::apns_wiring::ApnsDaemonState::disabled(store));
        PtApp::set_apns(app, state);
    }

    #[test]
    fn gate_route_allowlist_is_exact_and_rejects_traversal_and_encoding() {
        let allowed: &[(Method, &str)] = &[
            (Method::GET, "/.well-known/sentinel-gate"),
            (Method::GET, "/.well-known/apple-app-site-association"),
            (Method::POST, "/api/v1/pairing/options"),
            (Method::POST, "/api/v1/pairing/complete"),
            (Method::POST, "/api/v1/passkey/register/options"),
            (Method::POST, "/api/v1/passkey/register/complete"),
            (Method::POST, "/api/v1/passkey/auth/options"),
            (Method::POST, "/api/v1/passkey/auth/complete"),
            (Method::PATCH, "/api/v1/devices/dev-1_a.b/apns"),
            (Method::DELETE, "/api/v1/devices/dev-1/apns"),
            (Method::PATCH, "/api/v1/devices/dev-1_a.b/fcm"),
            (Method::DELETE, "/api/v1/devices/dev-1/fcm"),
            (Method::PATCH, "/api/v1/devices/dev-1_a.b/locale"),
            (Method::DELETE, "/api/v1/devices/dev-1"),
            (Method::GET, "/api/v1/events/stream"),
            (Method::GET, "/api/v1/events"),
            (Method::GET, "/api/v1/events/evt-123"),
            (Method::GET, "/api/v1/stats"),
            (Method::POST, "/api/v1/decisions"),
            (Method::GET, "/api/v1/autopilot"),
            (Method::POST, "/api/v1/autopilot"),
            (Method::GET, "/api/v1/tier-overrides"),
            (Method::POST, "/api/v1/tier-overrides/step-up/key/challenge"),
            (Method::POST, "/api/v1/tier-overrides/step-up/key"),
            (Method::POST, "/api/v1/tier-overrides/step-up/challenge"),
            (Method::PUT, "/api/v1/tier-overrides"),
        ];
        for (method, path) in allowed {
            assert!(
                is_gate_route(method, path),
                "expected {method} {path} to be allowlisted"
            );
        }

        let denied: &[(Method, &str)] = &[
            (Method::GET, "/"),
            (Method::GET, "/github/repos/o/r"),
            (Method::POST, "/aws/service"),
            (Method::GET, "/api/v1/unknown"),
            (Method::POST, "/api/v1/pairing/options/"),
            (Method::GET, "/api/v1/pairing/options"),
            (Method::POST, "/api/v1/events"),
            (Method::POST, "/api/v1/stats"),
            (Method::GET, "/api/v1/decisions"),
            (Method::DELETE, "/api/v1/autopilot"),
            (Method::GET, "/api/v1/pairing-evil"),
            (Method::POST, "/api/v1/pairing/../github/repos/o/r"),
            (Method::GET, "/api/v1/events/.."),
            (Method::GET, "/api/v1/events/a..b"),
            (Method::DELETE, "/api/v1/devices/.."),
            (Method::PATCH, "/api/v1/devices/../apns"),
            (Method::POST, "/api/v1/decisions%2f..%2fgithub/repos/o/r"),
            (Method::GET, "/api/v1/events/%2e%2e"),
            (Method::GET, "/api/v1//events"),
            (Method::GET, "/api/v1/events\\foo"),
            (Method::GET, "/api/v1/events/a/b"),
            (Method::PATCH, "/api/v1/devices/a/b/apns"),
            (Method::DELETE, "/api/v1/devices/a/b"),
            (Method::OPTIONS, "/api/v1/pairing/options"),
        ];
        for (method, path) in denied {
            assert!(
                !is_gate_route(method, path),
                "expected {method} {path} to be DENIED"
            );
        }
    }

    #[test]
    fn gate_route_policy_deny_wins_over_allow_for_overlapping_patterns() {
        let allow_then_deny = [
            (
                Method::GET,
                "/api/v1/events/{event_id}",
                GateRoutePolicy::Allow,
            ),
            (Method::GET, "/api/v1/events/stream", GateRoutePolicy::Deny),
        ];
        assert!(!is_gate_route_with(
            allow_then_deny.clone(),
            &Method::GET,
            "/api/v1/events/stream"
        ));
        assert!(is_gate_route_with(
            allow_then_deny,
            &Method::GET,
            "/api/v1/events/evt-123"
        ));

        let deny_then_allow = [
            (Method::GET, "/api/v1/events/stream", GateRoutePolicy::Deny),
            (
                Method::GET,
                "/api/v1/events/{event_id}",
                GateRoutePolicy::Allow,
            ),
        ];
        assert!(!is_gate_route_with(
            deny_then_allow.clone(),
            &Method::GET,
            "/api/v1/events/stream"
        ));
        assert!(is_gate_route_with(
            deny_then_allow,
            &Method::GET,
            "/api/v1/events/evt-123"
        ));
    }

    #[tokio::test]
    async fn direct_bind_serves_gate_routes_without_caller_key_when_whois_passes() {
        let (mut app, _buf, _key, _scratch, _up) = setup_app().await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55000".parse().unwrap();

        let wk_raw = format!(
            "GET /.well-known/sentinel-gate HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
        );
        let wk_resp = run_one_direct(
            Arc::clone(&app),
            cfg.clone(),
            peer_addr,
            Arc::clone(&client_cfg),
            &wk_raw,
        )
        .await;
        assert!(
            wk_resp.starts_with("HTTP/1.1 200"),
            "well-known must succeed without caller key: {wk_resp}"
        );
        assert!(
            wk_resp.contains("sentinel.local"),
            "expected GateStore well-known body: {wk_resp}"
        );

        let pair_raw = format!(
            "POST /api/v1/pairing/options HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let pair_resp = run_one_direct(app, cfg, peer_addr, client_cfg, &pair_raw).await;
        assert!(
            !pair_resp.contains("caller_rejected"),
            "pairing endpoint must bypass caller-key auth on direct_bind: {pair_resp}"
        );
        assert!(
            pair_resp.starts_with("HTTP/1.1 200") || pair_resp.starts_with("HTTP/1.1 400"),
            "expected GateStore handler response (200 or 400), got: {pair_resp}"
        );
    }

    #[tokio::test]
    async fn direct_bind_still_requires_caller_key_for_passthrough_and_traversal_paths() {
        let (mut app, _buf, _key, _scratch, _up) = setup_app().await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55001".parse().unwrap();

        let paths = [
            (
                "GET",
                "/github/repos/o/r",
                "HTTP/1.1 401",
                "caller_rejected",
            ),
            (
                "POST",
                "/api/v1/pairing/../github/repos/o/r",
                "HTTP/1.1 400",
                "path_ambiguous",
            ),
            (
                "GET",
                "/api/v1/pairing-evil",
                "HTTP/1.1 401",
                "caller_rejected",
            ),
            (
                "POST",
                "/api/v1/decisions%2f..%2fgithub/repos/o/r",
                "HTTP/1.1 400",
                "path_ambiguous",
            ),
        ];
        for (method, path, expected_status, expected_code) in paths {
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: gate.example.test\r\nConnection: close\r\n\r\n"
            );
            let resp = run_one_direct(
                Arc::clone(&app),
                cfg.clone(),
                peer_addr,
                Arc::clone(&client_cfg),
                &raw,
            )
            .await;
            assert!(
                resp.starts_with(expected_status) && resp.contains(expected_code),
                "expected {expected_status} {expected_code} for {method} {path}, got: {resp}"
            );
        }
    }

    /// Verifies the **pre-TLS** Tailscale WhoIs Enforce gate rejects an unallowlisted peer
    /// before TLS handshake or GateStore dispatch (it does not exercise the post-TLS secondary
    /// `verify_whois_enforce` defense-in-depth check).
    #[tokio::test]
    async fn direct_bind_pre_tls_binding_rejects_gate_routes_before_dispatch() {
        let (mut app, buf, _key, _scratch, _up) = setup_app().await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "stranger",
                "node-stranger",
                Some("mallory@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.99:55002".parse().unwrap();

        let wk_raw = format!(
            "GET /.well-known/sentinel-gate HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
        );
        let resp = run_one_direct(app, cfg, peer_addr, client_cfg, &wk_raw).await;
        assert_eq!(
            resp, "",
            "WhoIs rejection must close connection before serving GateStore routes"
        );
        assert!(
            audit_lines(&buf)
                .iter()
                .any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit record on WhoIs rejection"
        );
    }
    #[tokio::test]
    async fn direct_bind_events_stream_supports_websocket_upgrade_and_ping_pong() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut app, _buf, _key, _scratch, _up) = setup_app().await;
        let store = sentinel_gate_core::GateStore::new(
            sentinel_gate_core::GateConfig::new("sentinel.local", "Sentinel Gate")
                .with_owner_identities([
                    "alice@example.com",
                    "alice@example.ts.net",
                    "owner@example.com",
                ]),
        );
        // Enroll a valid device for alice@example.com so /api/v1/events/stream allows WS upgrade.
        let now = time::OffsetDateTime::now_utc();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let challenge = store
            .issue_pairing_challenge("alice@example.com", now)
            .unwrap();
        let preimage = sentinel_gate_core::canonical_pairing_preimage(
            "sentinel.local",
            "alice@example.com",
            "dev-ws-test",
            "key-ws-test",
            &challenge.challenge,
        )
        .unwrap();
        let sig = pair.sign(&rng, preimage.as_bytes()).unwrap();
        store
            .enroll_device(
                &sentinel_gate_core::PairingCompleteRequest {
                    device_id: "dev-ws-test".to_string(),
                    key_id: "key-ws-test".to_string(),
                    public_key_x963_b64: STANDARD.encode(pair.public_key().as_ref()),
                    challenge: challenge.challenge,
                    challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
                    passkey_credential_id: None,
                    apns_token: None,
                    apns_environment: None,
                    fcm_token: None,
                    locale: None,
                    simulated: false,
                },
                "alice@example.com",
                now,
            )
            .unwrap();
        let state = Arc::new(crate::apns_wiring::ApnsDaemonState::disabled(store));
        PtApp::set_apns(&mut app, state);

        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55010".parse().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_accepted_stream(stream, peer_addr, app, cfg, rx).await;
        });

        let tcp = TcpStream::connect(local_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let server_name = rustls::pki_types::ServerName::try_from("gate.example.test").unwrap();
        let mut tls_client = connector.connect(server_name, tcp).await.unwrap();

        let req = format!(
            "GET /api/v1/events/stream HTTP/1.1\r\n\
             Host: {HOST}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        tls_client.write_all(req.as_bytes()).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(3), tls_client.read(&mut byte))
                .await
                .expect("timed out waiting for WS 101 response")
                .unwrap();
            assert!(n > 0, "connection closed before WS 101 headers completed");
            head.push(byte[0]);
            if head.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let head_str = String::from_utf8_lossy(&head);
        assert!(
            head_str.starts_with("HTTP/1.1 101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {head_str}"
        );
        assert!(
            head_str.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="),
            "expected valid Sec-WebSocket-Accept header, got: {head_str}"
        );
        // RFC 6455 strict clients (e.g. OkHttp) reject `connection: upgrade, close`.
        let conn_headers: Vec<String> = head_str
            .lines()
            .filter_map(|line| {
                let (name, val) = line.split_once(':')?;
                if name.trim().eq_ignore_ascii_case("connection") {
                    Some(val.trim().to_ascii_lowercase())
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            conn_headers,
            vec!["upgrade"],
            "101 Switching Protocols must emit exact `connection: upgrade` without `close`, got: {head_str}"
        );

        // Send a real masked RFC 6455 Ping frame (empty payload) and expect a Pong (0x8A, 0x00).
        let ping_frame = [0x89u8, 0x80, 0x01, 0x02, 0x03, 0x04];
        tls_client.write_all(&ping_frame).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut pong = [0u8; 2];
        tokio::time::timeout(Duration::from_secs(3), tls_client.read_exact(&mut pong))
            .await
            .expect("timed out waiting for WS Pong frame")
            .unwrap();
        assert_eq!(pong, [0x8A, 0x00], "expected empty Pong frame");

        // Close cleanly so the server task finishes.
        let close_frame = [0x88u8, 0x80, 0x05, 0x06, 0x07, 0x08];
        let _ = tls_client.write_all(&close_frame).await;
        let _ = tls_client.shutdown().await;
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    }
    async fn setup_app_with_enrolled_alice() -> (
        Arc<PtApp>,
        Arc<std::sync::Mutex<Vec<u8>>>,
        String,
        Scratch,
        crate::test_support::Upstream,
    ) {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        use ring::rand::SystemRandom;
        use ring::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P256_SHA256_ASN1_SIGNING};

        let (mut app, buf, key, scratch, up) = setup_app().await;
        let store = sentinel_gate_core::GateStore::new(
            sentinel_gate_core::GateConfig::new("sentinel.local", "Sentinel Gate")
                .with_owner_identities([
                    "alice@example.com",
                    "alice@example.ts.net",
                    "owner@example.com",
                ]),
        );
        let now = time::OffsetDateTime::now_utc();
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let challenge = store
            .issue_pairing_challenge("alice@example.com", now)
            .unwrap();
        let preimage = sentinel_gate_core::canonical_pairing_preimage(
            "sentinel.local",
            "alice@example.com",
            "dev-ws-cap",
            "key-ws-cap",
            &challenge.challenge,
        )
        .unwrap();
        let sig = pair.sign(&rng, preimage.as_bytes()).unwrap();
        store
            .enroll_device(
                &sentinel_gate_core::PairingCompleteRequest {
                    device_id: "dev-ws-cap".to_string(),
                    key_id: "key-ws-cap".to_string(),
                    public_key_x963_b64: STANDARD.encode(pair.public_key().as_ref()),
                    challenge: challenge.challenge,
                    challenge_signature_der_b64: STANDARD.encode(sig.as_ref()),
                    passkey_credential_id: None,
                    apns_token: None,
                    apns_environment: None,
                    fcm_token: None,
                    locale: None,
                    simulated: false,
                },
                "alice@example.com",
                now,
            )
            .unwrap();
        let state = Arc::new(crate::apns_wiring::ApnsDaemonState::disabled(store));
        PtApp::set_apns(&mut app, state);
        (app, buf, key, scratch, up)
    }

    #[tokio::test]
    async fn direct_bind_empty_allowlist_fails_closed_for_gate_routes() {
        let (mut app, buf, _key, _scratch, _up) = setup_app_with(&[], &[], None).await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55020".parse().unwrap();

        let pair_raw = format!(
            "POST /api/v1/pairing/options HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let resp = run_one_direct(app, cfg, peer_addr, client_cfg, &pair_raw).await;
        assert_eq!(
            resp, "",
            "empty allowlist must fail closed before TLS/pairing dispatch"
        );
        assert!(
            audit_lines(&buf)
                .iter()
                .any(|l| l.contains("\"code\":\"direct_bind_allowlist_empty\"")),
            "expected direct_bind_allowlist_empty audit deny record"
        );
    }

    #[tokio::test]
    async fn direct_bind_upgraded_websockets_hold_permits_until_closed() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (app, _buf, _key, _scratch, _up) = setup_app_with_enrolled_alice().await;
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 2,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let permits = Arc::new(Semaphore::new(2));
        let peer_addr: SocketAddr = "100.64.0.42:55030".parse().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let srv_app = Arc::clone(&app);
        let srv_cfg = cfg.clone();
        let srv_permits = Arc::clone(&permits);
        let server = tokio::spawn(async move {
            for _ in 0..2 {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                let Ok(permit) = Arc::clone(&srv_permits).try_acquire_owned() else {
                    drop(stream);
                    continue;
                };
                let a = Arc::clone(&srv_app);
                let c = srv_cfg.clone();
                let r = shutdown_rx.clone();
                tokio::spawn(async move {
                    handle_accepted_stream_with_permit(stream, peer_addr, a, c, r, Some(permit))
                        .await;
                });
            }
        });

        let open_ws = || {
            let client_cfg = Arc::clone(&client_cfg);
            async move {
                let tcp = TcpStream::connect(local_addr).await.unwrap();
                let connector = tokio_rustls::TlsConnector::from(client_cfg);
                let server_name =
                    rustls::pki_types::ServerName::try_from("gate.example.test").unwrap();
                let mut tls_client = connector.connect(server_name, tcp).await.unwrap();
                let req = format!(
                    "GET /api/v1/events/stream HTTP/1.1\r\n\
                     Host: {HOST}\r\n\
                     Connection: Upgrade\r\n\
                     Upgrade: websocket\r\n\
                     Sec-WebSocket-Version: 13\r\n\
                     Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                     \r\n"
                );
                tls_client.write_all(req.as_bytes()).await.unwrap();
                tls_client.flush().await.unwrap();
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                loop {
                    let n =
                        tokio::time::timeout(Duration::from_secs(3), tls_client.read(&mut byte))
                            .await
                            .expect("timed out waiting for WS 101")
                            .unwrap();
                    assert!(n > 0, "unexpected EOF before WS 101");
                    head.push(byte[0]);
                    if head.ends_with(b"\r\n\r\n") {
                        break;
                    }
                }
                let s = String::from_utf8_lossy(&head);
                assert!(
                    s.starts_with("HTTP/1.1 101 Switching Protocols"),
                    "expected 101, got: {s}"
                );
                tls_client
            }
        };

        let mut ws1 = open_ws().await;
        let mut ws2 = open_ws().await;
        // Both permits MUST remain held after 101 Switching Protocols returned.
        assert_eq!(
            permits.available_permits(),
            0,
            "upgraded WebSockets must hold permits until closed"
        );
        assert!(
            Arc::clone(&permits).try_acquire_owned().is_err(),
            "3rd connection must be rejected while cap=2 WebSockets are open"
        );

        // Trigger shutdown: both idle WebSockets must wake up, close promptly, and release permits.
        let _ = shutdown_tx.send(true);
        let mut buf = [0u8; 64];
        let _ = tokio::time::timeout(Duration::from_secs(3), ws1.read(&mut buf)).await;
        let _ = tokio::time::timeout(Duration::from_secs(3), ws2.read(&mut buf)).await;
        drop(ws1);
        drop(ws2);
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        while permits.available_permits() < 2 && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            permits.available_permits(),
            2,
            "permits must be released after upgraded WebSockets exit on shutdown"
        );
    }

    #[tokio::test]
    async fn direct_bind_negative_upgrade_matrix() {
        let (mut app, buf, _key, _scratch, _up) = setup_app().await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let allow_whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois: allow_whois,
            tls: Arc::clone(&tls),
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55040".parse().unwrap();

        let leaked_marker = "secret-upgrade-token-never-log";
        // (a) Allowlisted non-stream route with Upgrade -> structured 501 websocket_unsupported.
        let pair_upgrade = format!(
            "POST /api/v1/pairing/options HTTP/1.1\r\n\
             Host: {HOST}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Authorization: Bearer {leaked_marker}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        let r_a = run_one_direct(
            Arc::clone(&app),
            cfg.clone(),
            peer_addr,
            Arc::clone(&client_cfg),
            &pair_upgrade,
        )
        .await;
        assert!(
            r_a.starts_with("HTTP/1.1 501"),
            "non-stream gate route with Upgrade must return 501, got: {r_a}"
        );
        assert!(
            r_a.contains("\"code\":\"websocket_unsupported\""),
            "non-stream gate route Upgrade must return structured websocket_unsupported body, got: {r_a}"
        );
        assert!(
            !r_a.contains(leaked_marker),
            "response must not echo sensitive Authorization header"
        );
        let lines_after_a = audit_lines(&buf);
        assert!(
            lines_after_a.iter().any(|l| {
                l.contains("\"decision\":\"deny\"")
                    && l.contains("\"code\":\"websocket_unsupported\"")
                    && l.contains("\"status\":501")
            }),
            "expected structured deny audit record for non-stream gate Upgrade, got: {lines_after_a:?}"
        );

        // (b) Passthrough path with Upgrade (and no caller key) -> structured 501 websocket_unsupported.
        let pt_upgrade = format!(
            "GET /github/repos/o/r HTTP/1.1\r\n\
             Host: gate.example.test\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Authorization: Bearer {leaked_marker}\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        let audit_count_before_b = audit_lines(&buf).len();
        let r_b = run_one_direct(
            Arc::clone(&app),
            cfg,
            peer_addr,
            Arc::clone(&client_cfg),
            &pt_upgrade,
        )
        .await;
        assert!(
            r_b.starts_with("HTTP/1.1 501"),
            "passthrough path with Upgrade must return 501 without upgrading, got: {r_b}"
        );
        assert!(
            r_b.contains("\"code\":\"websocket_unsupported\""),
            "passthrough Upgrade must return structured websocket_unsupported body, got: {r_b}"
        );
        assert!(
            !r_b.contains(leaked_marker),
            "response must not echo sensitive Authorization header"
        );
        let lines_b = audit_lines(&buf)[audit_count_before_b..].to_vec();
        assert!(
            lines_b.iter().any(|l| {
                l.contains("\"decision\":\"deny\"")
                    && l.contains("\"code\":\"websocket_unsupported\"")
                    && l.contains("\"status\":501")
            }),
            "expected structured deny audit record for passthrough Upgrade, got: {lines_b:?}"
        );
        assert!(
            lines_b.iter().all(|l| !l.contains(leaked_marker)),
            "audit records must not leak sensitive Authorization header: {lines_b:?}"
        );

        // (c) Binding/WhoIs failure with Upgrade headers on /api/v1/events/stream -> closed pre-TLS.
        let deny_whois = mock_whois(
            Ok(whois_json(
                "stranger",
                "node-stranger",
                Some("mallory@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let deny_cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois: deny_whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let ws_upgrade = format!(
            "GET /api/v1/events/stream HTTP/1.1\r\n\
             Host: {HOST}\r\n\
             Connection: Upgrade\r\n\
             Upgrade: websocket\r\n\
             Sec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
             \r\n"
        );
        let r_c = run_one_direct(
            app,
            deny_cfg,
            "100.64.0.99:55041".parse().unwrap(),
            client_cfg,
            &ws_upgrade,
        )
        .await;
        assert_eq!(
            r_c, "",
            "WhoIs/binding rejection with Upgrade headers must close pre-TLS"
        );
        assert!(
            audit_lines(&buf)
                .iter()
                .any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit record for rejected Upgrade peer"
        );
    }
    #[tokio::test]
    async fn direct_bind_non_101_response_closes_after_one_request_even_with_keep_alive() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut app, _buf, _key, _scratch, _up) = setup_app().await;
        attach_disabled_apns(&mut app);
        let (server_cfg, client_cfg) = make_self_signed_tls();
        let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
        let whois = mock_whois(
            Ok(whois_json(
                "phone",
                "node-phone",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let cfg = DirectListenerConfig {
            limits: PublicLimits {
                max_connections: 16,
                header_read: Duration::from_secs(2),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            self_id: base_self_id(),
            whois,
            tls,
            preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
        };
        let peer_addr: SocketAddr = "100.64.0.42:55050".parse().unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let local_addr = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_accepted_stream(stream, peer_addr, app, cfg, rx).await;
        });

        let tcp = TcpStream::connect(local_addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_cfg);
        let server_name = rustls::pki_types::ServerName::try_from("gate.example.test").unwrap();
        let mut tls_client = connector.connect(server_name, tcp).await.unwrap();

        // Request explicitly asks for HTTP/1.1 keep-alive; non-101 response must still force close.
        let req = format!(
            "GET /.well-known/sentinel-gate HTTP/1.1\r\n\
             Host: {HOST}\r\n\
             Connection: keep-alive\r\n\
             \r\n"
        );
        tls_client.write_all(req.as_bytes()).await.unwrap();
        tls_client.flush().await.unwrap();

        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), tls_client.read_to_end(&mut resp))
            .await
            .expect("server must close connection after single non-101 response")
            .unwrap();
        let resp_str = String::from_utf8_lossy(&resp);
        assert!(
            resp_str.starts_with("HTTP/1.1 200 OK"),
            "expected 200 OK, got: {resp_str}"
        );
        assert!(
            resp_str.to_ascii_lowercase().contains("connection: close"),
            "non-101 response must include `connection: close`, got: {resp_str}"
        );
        assert_eq!(
            resp_str.matches("HTTP/1.1 ").count(),
            1,
            "connection must serve at most one non-101 response"
        );
        let _ = tokio::time::timeout(Duration::from_secs(3), server).await;
    }

    #[tokio::test]
    async fn permit_io_poll_read_does_not_repoll_completed_stop_future() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::AsyncReadExt;

        struct CountingStop<F> {
            inner: F,
            polls: Arc<AtomicUsize>,
        }

        impl<F: Future<Output = bool> + Unpin> Future for CountingStop<F> {
            type Output = bool;

            fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<bool> {
                self.polls.fetch_add(1, Ordering::SeqCst);
                Pin::new(&mut self.inner).poll(cx)
            }
        }

        let (_peer, inner) = tokio::io::duplex(64);
        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let polls = Arc::new(AtomicUsize::new(0));
        let stop_fut = Box::pin(async move {
            let _ = stop_rx.await;
            true
        });
        let mut io = PermitIo {
            inner,
            _permit: None,
            stop: StopState::Pending(Box::pin(CountingStop {
                inner: stop_fut,
                polls: Arc::clone(&polls),
            })),
        };

        let _ = stop_tx.send(());
        let mut buf = [0u8; 16];

        // First read after stop resolves returns synthetic EOF and drops the stop future.
        let n1 = io.read(&mut buf).await.unwrap();
        assert_eq!(n1, 0);
        let polls_after_stop = polls.load(Ordering::SeqCst);
        assert_eq!(polls_after_stop, 1);

        // Subsequent reads must keep returning Ok(0) without panicking or re-polling.
        let n2 = io.read(&mut buf).await.unwrap();
        let n3 = io.read(&mut buf).await.unwrap();
        assert_eq!(n2, 0);
        assert_eq!(n3, 0);
        assert_eq!(polls.load(Ordering::SeqCst), polls_after_stop);
    }

    #[tokio::test]
    async fn permit_io_disarmed_does_not_interrupt_read_or_write() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut peer, inner) = tokio::io::duplex(64);
        let (arm_tx, arm_rx) = tokio::sync::oneshot::channel::<()>();
        let stop_fut = Box::pin(async move { arm_rx.await.is_ok() });
        let mut io = PermitIo {
            inner,
            _permit: None,
            stop: StopState::Pending(stop_fut),
        };

        // Dropping arm_tx without sending simulates a non-upgrade HTTP request.
        drop(arm_tx);

        // Both writes and reads must succeed without EOF or BrokenPipe.
        io.write_all(b"hello").await.unwrap();
        io.flush().await.unwrap();
        let mut recv = [0u8; 5];
        peer.read_exact(&mut recv).await.unwrap();
        assert_eq!(&recv, b"hello");

        peer.write_all(b"world").await.unwrap();
        let mut buf = [0u8; 5];
        io.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"world");
    }

    #[tokio::test]
    async fn permit_io_armed_interrupts_backpressured_write_on_stop() {
        use tokio::io::AsyncWriteExt;

        struct AlwaysPendingWrite;
        impl AsyncWrite for AlwaysPendingWrite {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
        let stop_fut = Box::pin(async move {
            let _ = stop_rx.await;
            true
        });
        let mut io = PermitIo {
            inner: AlwaysPendingWrite,
            _permit: None,
            stop: StopState::Pending(stop_fut),
        };

        let writer = tokio::spawn(async move { io.write(b"frame").await });
        tokio::task::yield_now().await;
        let _ = stop_tx.send(());

        let err = tokio::time::timeout(Duration::from_secs(2), writer)
            .await
            .expect("write-backpressured WebSocket must wake on stop")
            .unwrap()
            .expect_err("stopped write must return BrokenPipe");
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }

    async fn setup_app_with_tag_nodes(
        require_users: &[&str],
        require_tags: &[&str],
        tag_nodes_toml: &str,
    ) -> (
        Arc<PtApp>,
        Arc<std::sync::Mutex<Vec<u8>>>,
        String,
        Scratch,
        crate::test_support::Upstream,
    ) {
        let up = start_upstream().await;
        let s = Scratch::new("direct-tag-nodes");
        let key = caller_key();
        let users_toml = serde_json::to_string(require_users).unwrap();
        let tags_toml = serde_json::to_string(require_tags).unwrap();
        let text = format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = {users_toml}
require_tags = {tags_toml}
{tag_nodes_toml}[[identity]]
name = "example-caller"
caller_key_sha256 = "{}"
[[route]]
name = "api"
host = "{HOST}"
port = {}
mode = "passthrough"
[[grant]]
identity = "example-caller"
route = "api"
methods = ["GET"]
paths = ["/api/"]
"#,
            sha256_hex(&key),
            up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let cfg = ap_core::config::load(&text).unwrap();
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));
        (app, audit, key, s, up)
    }

    async fn send_direct_get(
        app: Arc<PtApp>,
        whois: Arc<WhoIs>,
        peer_addr: SocketAddr,
        key: &str,
    ) -> String {
        let (server_tls, client_tls) = make_self_signed_tls();
        let cfg = DirectListenerConfig {
            whois,
            tls: Arc::new(RwLock::new(Some(server_tls))),
            self_id: SelfIdentity {
                ips: vec!["100.64.0.1".parse().unwrap()],
                node_id: Some("nSelfNode000".into()),
            },
            tls_handshake_timeout: Duration::from_secs(2),
            limits: PublicLimits {
                max_connections: 8,
                header_read: Duration::from_secs(5),
            },
            preauth_audit: Arc::new(PreAuthAuditLimiter::default()),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_tx, rx) = watch::channel(false);
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            handle_accepted_stream(stream, peer_addr, app, cfg, rx).await;
        });

        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector = tokio_rustls::TlsConnector::from(client_tls);
        let server_name = ServerName::try_from("gate.example.test").unwrap();
        let tls_res = connector.connect(server_name, tcp).await;
        let Ok(mut tls) = tls_res else {
            server.await.unwrap();
            return String::new();
        };
        let req = format!(
            "GET /api/api/ping HTTP/1.1\r\nHost: gate.example.test\r\nx-ap-caller-key: {key}\r\nauthorization: Bot t\r\nConnection: close\r\n\r\n"
        );
        let _ = tls.write_all(req.as_bytes()).await;
        let mut resp = Vec::new();
        let _ = tls.read_to_end(&mut resp).await;
        server.await.unwrap();
        String::from_utf8_lossy(&resp).into_owned()
    }

    #[tokio::test]
    async fn require_tag_nodes_allows_matching_tag_and_node_and_emits_audit() {
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:example-bot"
node_id = "nExampleNode123"
ip = "100.64.0.42"
"#;
        let (app, audit, key, _s, _up) = setup_app_with_tag_nodes(&[], &[], tag_nodes).await;
        let whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let resp = send_direct_get(app, whois, "100.64.0.42:55123".parse().unwrap(), &key).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "matching tag+node+ip must be allowed: {resp}"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| {
                l.contains("\"code\":\"tag_node_matched\"")
                    && l.contains("\"decision\":\"allow\"")
                    && l.contains("\"node_id\":\"nExampleNode123\"")
                    && l.contains("\"tag:example-bot\"")
            }),
            "expected tag_node_matched allow audit with node_id and tag, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn require_tag_nodes_denies_right_tag_wrong_node() {
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:example-bot"
node_id = "nExampleNode123"
"#;
        let (app, audit, key, _s, _up) = setup_app_with_tag_nodes(&[], &[], tag_nodes).await;
        let whois = mock_whois(
            Ok(whois_json(
                "impostor-bot",
                "nOtherNode999",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let resp = send_direct_get(app, whois, "100.64.0.42:55124".parse().unwrap(), &key).await;
        assert_eq!(resp, "", "right tag + wrong node must be denied pre-TLS");
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn require_tag_nodes_denies_wrong_tag_right_node() {
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:example-bot"
node_id = "nExampleNode123"
"#;
        let (app, audit, key, _s, _up) = setup_app_with_tag_nodes(&[], &[], tag_nodes).await;
        let whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:other-role"],
            )),
            Duration::ZERO,
        );
        let resp = send_direct_get(app, whois, "100.64.0.42:55125".parse().unwrap(), &key).await;
        assert_eq!(resp, "", "wrong tag + right node must be denied pre-TLS");
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn require_tag_nodes_denies_right_tag_right_node_wrong_ip() {
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:example-bot"
node_id = "nExampleNode123"
ip = "100.64.0.42"
"#;
        let (app, audit, key, _s, _up) = setup_app_with_tag_nodes(&[], &[], tag_nodes).await;
        let whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let resp = send_direct_get(app, whois, "100.64.0.99:55126".parse().unwrap(), &key).await;
        assert_eq!(
            resp, "",
            "right tag + right node + wrong ip must be denied pre-TLS"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn require_users_path_is_unaffected_by_require_tag_nodes() {
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:example-bot"
node_id = "nExampleNode123"
"#;
        let (app, audit, key, _s, _up) =
            setup_app_with_tag_nodes(&["alice@example.com"], &[], tag_nodes).await;
        let whois = mock_whois(
            Ok(whois_json(
                "alice-laptop",
                "nAliceNode456",
                Some("alice@example.com"),
                &[],
            )),
            Duration::ZERO,
        );
        let resp = send_direct_get(app, whois, "100.64.0.77:55127".parse().unwrap(), &key).await;
        assert!(
            resp.starts_with("HTTP/1.1 200"),
            "require_users peer must remain allowed: {resp}"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            !lines.contains("tag_node_matched"),
            "user-matched peer must not emit tag_node_matched: {lines}"
        );
    }

    #[tokio::test]
    async fn require_tag_nodes_takes_precedence_over_overlapping_require_tags_at_runtime() {
        // Bypass config validation by injecting the overlapping tag into the loaded `Config`
        // directly, exercising the `bound_tags` / `effective_tags` runtime filter.
        let up = start_upstream().await;
        let s = Scratch::new("direct-tag-nodes-overlap");
        let key = caller_key();
        let text = format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = []
require_tags = ["tag:example-bot"]
[[identity]]
name = "example-caller"
caller_key_sha256 = "{}"
[[route]]
name = "api"
host = "{HOST}"
port = {}
mode = "passthrough"
[[grant]]
identity = "example-caller"
route = "api"
methods = ["GET"]
paths = ["/api/"]
"#,
            sha256_hex(&key),
            up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let mut cfg = ap_core::config::load(&text).unwrap();
        cfg.direct_bind
            .as_mut()
            .unwrap()
            .require_tag_nodes
            .push(ap_core::config::TagNodeBinding {
                tag: "TAG:Example-Bot".to_string(),
                node_id: "nExampleNode123".to_string(),
                ip: None,
            });
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));

        // 1. Right tag + wrong node MUST be denied pre-TLS even with overlapping require_tags.
        let wrong_node_whois = mock_whois(
            Ok(whois_json(
                "impostor-bot",
                "nOtherNode999",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let denied_resp = send_direct_get(
            Arc::clone(&app),
            wrong_node_whois,
            "100.64.0.42:55128".parse().unwrap(),
            &key,
        )
        .await;
        assert_eq!(
            denied_resp, "",
            "overlapping require_tags must not allow right tag + wrong node"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| l.contains("\"decision\":\"deny\"")),
            "expected deny audit for wrong node, got:\n{lines}"
        );

        // 2. Control case: right tag + right node MUST be allowed via require_tag_nodes.
        let right_node_whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let allowed_resp = send_direct_get(
            app,
            right_node_whois,
            "100.64.0.42:55129".parse().unwrap(),
            &key,
        )
        .await;
        assert!(
            allowed_resp.starts_with("HTTP/1.1 200"),
            "control case (right tag + right node) must be allowed: {allowed_resp}"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| {
                l.contains("\"code\":\"tag_node_matched\"")
                    && l.contains("\"decision\":\"allow\"")
                    && l.contains("\"node_id\":\"nExampleNode123\"")
            }),
            "expected tag_node_matched audit for control case, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn require_tag_nodes_ascii_only_folding_never_matches_unicode_confusables() {
        // Bypass config validation by injecting non-ASCII / confusable tags directly so we
        // verify runtime `match_tag_node_binding` never folds Unicode characters onto ASCII tags.
        let up = start_upstream().await;
        let s = Scratch::new("direct-tag-nodes-ascii-only");
        let key = caller_key();
        let text = format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8443"
[passthrough]
public_authority = "gate.example.test"
body_read_secs = 1
[direct_bind]
enabled = true
mode = "dual"
listen = "100.64.0.1:8444"
cert_dir = "/tmp/direct-bind-test-certs"
whois_mode = "enforce"
require_users = []
require_tags = []
[[identity]]
name = "example-caller"
caller_key_sha256 = "{}"
[[route]]
name = "api"
host = "{HOST}"
port = {}
mode = "passthrough"
[[grant]]
identity = "example-caller"
route = "api"
methods = ["GET"]
paths = ["/api/"]
"#,
            sha256_hex(&key),
            up.addr.port()
        );
        let path = s.path().join("policy.toml");
        std::fs::write(&path, &text).unwrap();
        let mut cfg = ap_core::config::load(&text).unwrap();
        let bindings = &mut cfg.direct_bind.as_mut().unwrap().require_tag_nodes;
        bindings.push(ap_core::config::TagNodeBinding {
            tag: "  TAG:CAFÉ  ".to_string(),
            node_id: "nExampleNode123".to_string(),
            ip: None,
        });
        bindings.push(ap_core::config::TagNodeBinding {
            tag: "tag:\u{212a}".to_string(),
            node_id: "nExampleNode123".to_string(),
            ip: None,
        });
        bindings.push(ap_core::config::TagNodeBinding {
            tag: "  TAG:Example-Bot  ".to_string(),
            node_id: "nExampleNode123".to_string(),
            ip: None,
        });
        let (sink, audit) = buffer_sink();
        let app = PtApp::new(path, cfg, &text, sink, client_for(&up));

        // 1. Non-ASCII `tag:café` MUST NOT match `TAG:CAFÉ` under ASCII-only normalization.
        let cafe_whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:café"],
            )),
            Duration::ZERO,
        );
        let denied_cafe = send_direct_get(
            Arc::clone(&app),
            cafe_whois,
            "100.64.0.42:55130".parse().unwrap(),
            &key,
        )
        .await;
        assert_eq!(
            denied_cafe, "",
            "non-ASCII tag:café must never match TAG:CAFÉ"
        );

        // 2. Kelvin sign `tag:K` (U+212A) MUST NOT match ASCII `tag:k`.
        let kelvin_whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:k"],
            )),
            Duration::ZERO,
        );
        let denied_kelvin = send_direct_get(
            Arc::clone(&app),
            kelvin_whois,
            "100.64.0.42:55131".parse().unwrap(),
            &key,
        )
        .await;
        assert_eq!(
            denied_kelvin, "",
            "Kelvin sign tag:\u{212a} must never match ASCII tag:k"
        );

        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert_eq!(
            lines
                .lines()
                .filter(|l| l.contains("\"decision\":\"deny\""))
                .count(),
            2,
            "expected two deny audit lines for non-ASCII/confusable tags, got:\n{lines}"
        );

        // 3. Control case: ASCII mixed-case `TAG:Example-Bot` MUST match `tag:example-bot`.
        let ascii_whois = mock_whois(
            Ok(whois_json(
                "example-bot",
                "nExampleNode123",
                None,
                &["tag:example-bot"],
            )),
            Duration::ZERO,
        );
        let allowed_resp =
            send_direct_get(app, ascii_whois, "100.64.0.42:55132".parse().unwrap(), &key).await;
        assert!(
            allowed_resp.starts_with("HTTP/1.1 200"),
            "ASCII mixed-case matching tag + node must be allowed: {allowed_resp}"
        );
        let lines = String::from_utf8(audit.lock().unwrap().clone()).unwrap();
        assert!(
            lines.lines().any(|l| {
                l.contains("\"code\":\"tag_node_matched\"")
                    && l.contains("\"decision\":\"allow\"")
                    && l.contains("\"node_id\":\"nExampleNode123\"")
            }),
            "expected tag_node_matched allow audit with node_id, got:\n{lines}"
        );
    }

    #[tokio::test]
    async fn direct_bind_require_tag_nodes_machine_colliding_with_owner_rejected_on_owner_routes() {
        // R4 regression test: a tagged machine allowed via `direct_bind.require_tag_nodes` whose
        // `node_name` ("alice") collides with `GateConfig.owner_identities` MUST receive
        // `PeerPrincipalKind::Machine` (via `PeerIdentity::new_machine`) and be rejected with
        // `403 owner_authorization_required` on pairing, GET tier-overrides, and PUT tier-overrides.
        let tag_nodes = r#"[[direct_bind.require_tag_nodes]]
tag = "tag:agent-caller"
node_id = "nAgentCollide1"
"#;
        let (mut app, _audit, _key, _scratch, _up) =
            setup_app_with_tag_nodes(&[], &[], tag_nodes).await;
        let store = sentinel_gate_core::GateStore::new(
            sentinel_gate_core::GateConfig::new("sentinel.local", "Sentinel Gate")
                .with_owner_identities(["alice"]),
        );
        let state = Arc::new(crate::apns_wiring::ApnsDaemonState::disabled(store));
        PtApp::set_apns(&mut app, state);

        let peer_addr: SocketAddr = "100.64.0.77:55201".parse().unwrap();

        let run_req = |raw_req: String| {
            let app = Arc::clone(&app);
            async move {
                let (server_cfg, client_cfg) = make_self_signed_tls();
                let tls = Arc::new(std::sync::RwLock::new(Some(server_cfg)));
                let whois = mock_whois(
                    Ok(whois_json(
                        "alice",
                        "nAgentCollide1",
                        None,
                        &["tag:agent-caller"],
                    )),
                    Duration::ZERO,
                );
                let cfg = DirectListenerConfig {
                    limits: PublicLimits {
                        max_connections: 16,
                        header_read: Duration::from_secs(2),
                    },
                    tls_handshake_timeout: Duration::from_secs(2),
                    self_id: base_self_id(),
                    whois,
                    tls,
                    preauth_audit: Arc::new(PreAuthAuditLimiter::new()),
                };
                run_one_direct(app, cfg, peer_addr, client_cfg, &raw_req).await
            }
        };

        // 1. POST /api/v1/pairing/options -> 403 owner_authorization_required
        let pair_req = format!(
            "POST /api/v1/pairing/options HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
        );
        let pair_resp = run_req(pair_req).await;
        assert!(
            pair_resp.starts_with("HTTP/1.1 403")
                && pair_resp.contains("owner_authorization_required"),
            "tagged machine colliding with owner must be rejected on pairing: {pair_resp}"
        );

        // 2. GET /api/v1/tier-overrides -> 403 owner_authorization_required
        let get_req = format!(
            "GET /api/v1/tier-overrides HTTP/1.1\r\nHost: {HOST}\r\nConnection: close\r\n\r\n"
        );
        let get_resp = run_req(get_req).await;
        assert!(
            get_resp.starts_with("HTTP/1.1 403")
                && get_resp.contains("owner_authorization_required"),
            "tagged machine colliding with owner must be rejected on GET /api/v1/tier-overrides: {get_resp}"
        );

        // 3. PUT /api/v1/tier-overrides -> 403 owner_authorization_required
        let put_body = r#"{"rp_id":"sentinel.local","device_id":"dev-1","key_id":"pk_1","change_id":"chg-1","category":"comment","tier":"orange","signed_at":"2026-12-28T00:00:00Z","signature_der_b64":"AAAA"}"#;
        let put_req = format!(
            "PUT /api/v1/tier-overrides HTTP/1.1\r\nHost: {HOST}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{put_body}",
            put_body.len()
        );
        let put_resp = run_req(put_req).await;
        assert!(
            put_resp.starts_with("HTTP/1.1 403")
                && put_resp.contains("owner_authorization_required"),
            "tagged machine colliding with owner must be rejected on PUT /api/v1/tier-overrides: {put_resp}"
        );
    }
}
