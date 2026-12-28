//! The hold path under `audit.mode = "fail_closed"` (`docs/design/durable-audit.md` 3.2, 4.2).
//!
//! Admission is reserve, persist, commit: the table lock is held only for the in-memory steps, and
//! the durable `held` write waits with no lock held. The forward is claimed the same way (see
//! `claim`): `approved` and `forward_started` are one durable pair, acknowledged before the request
//! is handed to the HTTP client, so no connection is opened and no byte is sent unless both are on
//! stable storage.

use super::*;
use crate::durable::record::Record;
use crate::durable::DurableSink;

/// Admit a request in `fail_closed`. `async_mode` picks the reserve step of the async path (caps
/// before `held`, no dedupe). A failed `held` write is `audit_unavailable`: no entry, no
/// notification, no cooldown, no supersede. A commit that finds the table closed or the policy
/// changed rolls back and writes a terminal non-waiting `abandoned`, because `held` is already
/// durable.
pub(super) async fn admit(
    app: &Arc<PtApp>,
    sink: &Arc<DurableSink>,
    ctx: &Ctx,
    identity: &str,
    req: &Arc<HeldRequest>,
    async_mode: bool,
) -> Admission {
    let reserved = if async_mode {
        app.hold.reserve_async(identity, Arc::clone(req))
    } else {
        app.hold.reserve(identity, Arc::clone(req))
    };
    let reservation = match reserved {
        Ok(r) => r,
        Err(code) => return Admission::Refused(code),
    };
    let mut rec = ctx.rec(
        reservation.id(),
        reservation.digest(),
        "held",
        None,
        None,
        None,
    );
    rec.upstream = Some(req.upstream.authority());
    rec.policy_generation = Some(req.generation);
    let Ok(record) = Record::from_hold(&rec) else {
        return Admission::Refused(Code::AuditUnavailable);
    };
    // The reservation guard releases the slot if this future is dropped while it waits.
    if sink.append_gating(record).await.is_err() {
        return Admission::Refused(Code::AuditUnavailable);
    }
    let (id, digest) = (
        reservation.id().to_string(),
        reservation.digest().to_string(),
    );
    match app
        .hold
        .commit(reservation, |identity, req| app.still_holds(identity, req))
    {
        Ok(held) => Admission::Held(held),
        Err(code) => {
            app.hold_record(&ctx.rec(
                &id,
                &digest,
                "abandoned",
                None,
                Some(code.code_str()),
                Some(503),
            ));
            Admission::Refused(code)
        }
    }
}

/// Why the forward claim of `fail_closed` refused. Nothing was connected or sent in any case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// `approved` or `forward_started` is not durable, or could not be queued.
    Audit,
    /// The table was closed. `after_persist`: `forward_started` is already durable, so the
    /// reader needs a terminal `claim_aborted`.
    Shutdown { after_persist: bool },
    /// The policy no longer holds the request (same meaning of `after_persist`).
    Policy { after_persist: bool },
}

/// Policy predicate checked at both `claim_begin` and `commit`.
///
/// For human approvals this is identical to `app.still_holds(identity, req)`.
/// For Autopilot approvals (`approver == "autopilot"`), it additionally enforces
/// that the live policy generation still matches `req.generation`, `max_tier` is
/// not `Off`, and live Autopilot evaluation still yields `AutoApprove`.
fn claim_policy_ok(
    app: &PtApp,
    identity: &str,
    req: &HeldRequest,
    autopilot_approved: bool,
) -> bool {
    if !autopilot_approved {
        return app.still_holds(identity, req);
    }
    let Some(live) = app.policy.current() else {
        return false;
    };
    if live.generation != req.generation {
        return false;
    }
    let max_tier = live.snap.autopilot_max_tier();
    if max_tier == ap_core::config::AutopilotMaxTier::Off {
        return false;
    }
    if !super::super::still_held(&live.snap, identity, req) {
        return false;
    }
    let Ok((ap_core::policy::Verdict::Hold, Some(g))) = live.snap.evaluate_verdict_with_hold_grant(
        identity,
        &req.route,
        &req.method,
        &req.path,
        Some(&req.body),
    ) else {
        return false;
    };
    let risk = crate::autopilot::classify_tier_decision(
        live.snap.tier_overrides(),
        &req.method,
        &req.path,
        Some(&req.body),
    )
    .final_tier;
    crate::autopilot::evaluate_autopilot(risk, max_tier, g.allows_green, g.allows_orange)
        == crate::autopilot::AutopilotOutcome::AutoApprove
}

/// The forward claim (design 4.2). In order: mark the claim under the table lock (closed check and
/// the policy look), enqueue `approved` and `forward_started` as one pair and wait for the ack of
/// the second with no lock held, then close the claim under the lock (closed and policy again).
/// Only `Ok` allows the caller to build the request and hand it to the HTTP client, so no
/// connection is opened and no request byte is sent before both records are durable.
pub(super) async fn claim(
    app: &Arc<PtApp>,
    sink: &Arc<DurableSink>,
    guard: &Guard,
    req: &Arc<HeldRequest>,
    approver: &str,
) -> Result<(), Refusal> {
    let identity = guard.ctx.identity.as_str();
    let autopilot_approved = approver == crate::autopilot::APPROVER_AUTOPILOT;
    let claim = app
        .hold
        .claim_begin(|| claim_policy_ok(app, identity, req, autopilot_approved))
        .map_err(|r| match r {
            crate::hold::ClaimRefusal::Closed => Refusal::Shutdown {
                after_persist: false,
            },
            crate::hold::ClaimRefusal::Policy => Refusal::Policy {
                after_persist: false,
            },
        })?;
    #[cfg(any(test, feature = "matrix-upstream"))]
    app.pause.claiming().await;
    let approved = guard.ctx.rec(
        &guard.id,
        &guard.digest,
        "approved",
        Some(approver),
        None,
        None,
    );
    let started = guard.ctx.rec(
        &guard.id,
        &guard.digest,
        "forward_started",
        None,
        None,
        None,
    );
    let (Ok(approved), Ok(started)) = (Record::from_hold(&approved), Record::from_hold(&started))
    else {
        return Err(Refusal::Audit);
    };
    // Test-only kill point: before D (the `forward_started` of this held write) is written.
    crate::durable::failpoints::hit(crate::durable::failpoints::BEFORE_D);
    // The claim guard releases the claim if this future is dropped while it waits.
    sink.append_gating_pair(approved, started)
        .await
        .map_err(|_| Refusal::Audit)?;
    // Test-only kill point: D is durable and A has not run.
    crate::durable::failpoints::hit(crate::durable::failpoints::D_DURABLE_BEFORE_A);
    claim
        .commit(|| claim_policy_ok(app, identity, req, autopilot_approved))
        .map_err(|r| match r {
            crate::hold::ClaimRefusal::Closed => Refusal::Shutdown {
                after_persist: true,
            },
            crate::hold::ClaimRefusal::Policy => Refusal::Policy {
                after_persist: true,
            },
        })
}

/// Answer the approver, write the terminal record and return the refusal code for the caller to
/// render. The entry's guard has nothing left to record afterwards.
///
/// Known omission: `approved` is part of the gating pair, so when the pair never becomes durable
/// the file holds `held` and a terminal record but no record naming the approver. Writing a
/// non-waiting `approved` here would show an authorization the forward claim did not complete.
pub(super) fn refused(guard: &mut Guard, confirm: &SharedConfirm, r: Refusal) -> Code {
    guard.phase = Phase::Done;
    match r {
        Refusal::Audit => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::AuditUnavailable);
            }
            guard.write(
                "audit_unavailable",
                None,
                Some("audit_unavailable"),
                Some(503),
            );
            Code::AuditUnavailable
        }
        Refusal::Shutdown { after_persist } => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::Abandoned);
            }
            let transition = if after_persist {
                "claim_aborted"
            } else {
                "abandoned_after_approve"
            };
            guard.write(transition, None, Some("shutdown"), Some(503));
            Code::Shutdown
        }
        Refusal::Policy { after_persist } => {
            if let Some(c) = take_confirm(confirm) {
                c.send(Confirm::PolicyChanged);
            }
            let transition = if after_persist {
                "claim_aborted"
            } else {
                "dropped_on_reload"
            };
            guard.write(transition, None, Some("dropped_on_reload"), Some(503));
            Code::DroppedOnReload
        }
    }
}

#[cfg(test)]
mod autopilot_durable_claim_tests {
    use super::*;
    use crate::audit_sink::AuditSink;
    use crate::durable::fault::MemFs;
    use crate::durable::Params;
    use crate::hold::Limits;
    use ap_core::config;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn temp_dir() -> TempDir {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let p =
            std::env::temp_dir().join(format!("ap-durable-autopilot-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        TempDir(p)
    }

    fn policy_toml(max_tier: &str, async_mode: bool) -> String {
        let mode_line = if async_mode {
            "hold_mode = \"async\"\n"
        } else {
            ""
        };
        format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agent-a"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
{mode_line}[[grant]]
identity = "agent-a"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues/*/comments"]
autopilot_tiers = ["green"]
[autopilot]
max_tier = "{max_tier}"
pending_window_secs = 10
"#
        )
    }

    fn durable_params() -> Params {
        Params {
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
        }
    }

    async fn setup(
        async_mode: bool,
    ) -> (
        Arc<PtApp>,
        Arc<DurableSink>,
        MemFs,
        PathBuf,
        TempDir,
        Arc<HeldRequest>,
        Guard,
    ) {
        let dir = temp_dir();
        let policy_path = dir.0.join("policy.toml");
        let text = policy_toml("green", async_mode);
        std::fs::write(&policy_path, &text).unwrap();
        let cfg = config::load(&text).unwrap();
        let fs = MemFs::new();
        let sink =
            DurableSink::start(Box::new(fs.clone()), durable_params(), Arc::new(|_| {})).unwrap();
        let limits = Limits {
            hold: Duration::from_secs(30),
            max_total: 16,
            max_per_identity: 8,
            cooldown: Duration::from_secs(0),
        };
        let mut app_val = PtApp::build(
            policy_path.clone(),
            cfg,
            &text,
            AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
            reqwest::Client::new(),
            limits,
        );
        Arc::get_mut(&mut app_val).unwrap().durable = Some(Arc::clone(&sink));
        let app = app_val;
        let req = Arc::new(HeldRequest {
            method: "POST".into(),
            route: "github".into(),
            upstream: Upstream {
                scheme: "https".into(),
                host: "api.github.com".into(),
                port: 443,
                keep_auth: vec![],
            },
            generation: 1,
            path: "/repos/org/repo/issues/1/comments".into(),
            query: None,
            headers: vec![],
            body: Bytes::from_static(br#"{"body":"hello"}"#),
            token_admitted: false,
            risk: sentinel_gate_core::RiskLevel::None,
        });
        let ctx = Ctx {
            identity: "agent-a".into(),
            route: Some("github".into()),
            method: "POST".into(),
            path: "/repos/org/repo/issues/1/comments".into(),
            auth_present: true,
            started: Instant::now(),
            peer: None,
            caller_reason: None,
        };
        let guard = Guard {
            app: Arc::clone(&app),
            ctx,
            id: "0123456789abcdef0123456789abcdef".into(),
            digest: "deadbeef".into(),
            phase: Phase::Done,
            rx: None,
            started: Arc::new(Started::new()),
        };
        (app, sink, fs, policy_path, dir, req, guard)
    }

    #[tokio::test]
    async fn durable_claim_refuses_autopilot_after_kill_switch_before_claim_begin() {
        for async_mode in [false, true] {
            let (app, sink, fs, policy_path, _dir, req, guard) = setup(async_mode).await;

            // Reload policy to max_tier = "off" (generation bump 1 -> 2) before claim_begin.
            std::fs::write(&policy_path, policy_toml("off", async_mode)).unwrap();
            let res = claim(
                &app,
                &sink,
                &guard,
                &req,
                crate::autopilot::APPROVER_AUTOPILOT,
            )
            .await;
            assert_eq!(
                res,
                Err(Refusal::Policy {
                    after_persist: false
                }),
                "async_mode={async_mode}: kill switch before claim_begin must refuse"
            );
            // Nothing persisted for forward_started, zero bytes forwarded.
            assert!(
                !fs.records().iter().any(|r| {
                    matches!(
                        r.get("kind").and_then(|v| v.as_str()),
                        Some("approved" | "forward_started")
                    )
                }),
                "async_mode={async_mode}: no approved/forward_started record may be persisted, got {:?}",
                fs.records()
            );
            let _ = sink.shutdown().await;
        }
    }

    #[tokio::test]
    async fn durable_claim_refuses_autopilot_after_kill_switch_between_begin_and_commit() {
        for async_mode in [false, true] {
            let (app, sink, fs, policy_path, _dir, req, guard) = setup(async_mode).await;

            // Hold claim between claim_begin and commit using the existing pause hook.
            let gate = crate::passthrough::pause::Gate::new();
            app.pause.set_claiming(Arc::clone(&gate));
            let task = tokio::spawn({
                let app = Arc::clone(&app);
                let sink = Arc::clone(&sink);
                let req = Arc::clone(&req);
                let guard_ctx = guard.ctx.clone();
                let guard_id = guard.id.clone();
                let guard_digest = guard.digest.clone();
                async move {
                    let g = Guard {
                        app: Arc::clone(&app),
                        ctx: guard_ctx,
                        id: guard_id,
                        digest: guard_digest,
                        phase: Phase::Done,
                        rx: None,
                        started: Arc::new(Started::new()),
                    };
                    claim(&app, &sink, &g, &req, crate::autopilot::APPROVER_AUTOPILOT).await
                }
            });

            // Wait until claim_begin succeeded and task is paused before commit.
            gate.arrived().await;

            // Flip kill switch (max_tier = "off", generation 1 -> 2) before commit.
            std::fs::write(&policy_path, policy_toml("off", async_mode)).unwrap();
            gate.release();

            let res = task.await.unwrap();
            assert_eq!(
                res,
                Err(Refusal::Policy {
                    after_persist: true
                }),
                "async_mode={async_mode}: kill switch between claim_begin and commit must refuse"
            );
            let _ = sink.shutdown().await;
            let _ = fs;
        }
    }

    async fn setup_for_caller(
        identity: &str,
        path: &str,
        async_mode: bool,
    ) -> (
        Arc<PtApp>,
        Arc<DurableSink>,
        MemFs,
        PathBuf,
        TempDir,
        Arc<HeldRequest>,
        Guard,
    ) {
        let dir = temp_dir();
        let policy_path = dir.0.join("policy.toml");
        let mode_line = if async_mode {
            "hold_mode = \"async\"\n"
        } else {
            ""
        };
        let text = format!(
            r#"version = 1
[listen]
proxy = "127.0.0.1:8080"
[passthrough]
public_authority = "gate.example.test"
[[identity]]
name = "agy"
caller_key_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"
[[identity]]
name = "agent-a"
caller_key_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
{mode_line}[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
autopilot_tiers = ["green"]
[[grant]]
identity = "agent-a"
route = "github"
methods = ["POST"]
decision = "hold"
path_patterns = ["/repos/*/*/issues"]
autopilot_tiers = ["green"]
[autopilot]
max_tier = "green"
pending_window_secs = 10
"#
        );
        std::fs::write(&policy_path, &text).unwrap();
        let cfg = config::load(&text).unwrap();
        let fs = MemFs::new();
        let sink =
            DurableSink::start(Box::new(fs.clone()), durable_params(), Arc::new(|_| {})).unwrap();
        let limits = Limits {
            hold: Duration::from_secs(30),
            max_total: 16,
            max_per_identity: 8,
            cooldown: Duration::from_secs(0),
        };
        let mut app_val = PtApp::build(
            policy_path.clone(),
            cfg,
            &text,
            AuditSink::new(Box::new(std::io::sink())),
            reqwest::Client::new(),
            reqwest::Client::new(),
            limits,
        );
        Arc::get_mut(&mut app_val).unwrap().durable = Some(Arc::clone(&sink));
        let app = app_val;
        let risk = crate::autopilot::classify_autopilot_risk_for_caller(
            identity,
            "POST",
            path,
            Some(br#"{"title":"hi"}"#),
        );
        let req = Arc::new(HeldRequest {
            method: "POST".into(),
            route: "github".into(),
            upstream: Upstream {
                scheme: "https".into(),
                host: "api.github.com".into(),
                port: 443,
                keep_auth: vec![],
            },
            generation: 1,
            path: path.into(),
            query: None,
            headers: vec![],
            body: Bytes::from_static(br#"{"title":"hi"}"#),
            token_admitted: false,
            risk,
        });
        let ctx = Ctx {
            identity: identity.into(),
            route: Some("github".into()),
            method: "POST".into(),
            path: path.into(),
            auth_present: true,
            started: Instant::now(),
            peer: None,
            caller_reason: None,
        };
        let guard = Guard {
            app: Arc::clone(&app),
            ctx,
            id: "0123456789abcdef0123456789abcdef".into(),
            digest: "deadbeef".into(),
            phase: Phase::Done,
            rx: None,
            started: Arc::new(Started::new()),
        };
        (app, sink, fs, policy_path, dir, req, guard)
    }

    #[tokio::test]
    async fn durable_claim_allows_agy_daily_action_under_green() {
        for async_mode in [false, true] {
            let (app, sink, fs, _policy_path, _dir, req, guard) =
                setup_for_caller("agy", "/repos/org/repo/issues", async_mode).await;
            let res = claim(
                &app,
                &sink,
                &guard,
                &req,
                crate::autopilot::APPROVER_AUTOPILOT,
            )
            .await;
            assert_eq!(
                res,
                Ok(()),
                "async_mode={async_mode}: agy daily issue create must pass durable claim under green"
            );
            assert!(
                fs.records()
                    .iter()
                    .any(|r| { r.get("kind").and_then(|v| v.as_str()) == Some("forward_started") }),
                "async_mode={async_mode}: forward_started must be persisted"
            );
            let _ = sink.shutdown().await;
        }
    }

    #[tokio::test]
    async fn durable_claim_refuses_unclassified_action_under_green() {
        // Under #460, the #377 per-caller `agy` predicate is superseded by the 3-layer Override
        // Preference pipeline, while unclassified writes (`other = "red"`) fail closed in durable
        // claim under a `green` grant.
        for async_mode in [false, true] {
            let (app, sink, fs, _policy_path, _dir, req, guard) =
                setup_for_caller("agent-a", "/repos/org/repo/releases", async_mode).await;
            let res = claim(
                &app,
                &sink,
                &guard,
                &req,
                crate::autopilot::APPROVER_AUTOPILOT,
            )
            .await;
            assert_eq!(
                res,
                Err(Refusal::Policy {
                    after_persist: false
                }),
                "async_mode={async_mode}: unclassified release write must be refused in durable claim under green"
            );
            assert!(
                !fs.records().iter().any(|r| {
                    matches!(
                        r.get("kind").and_then(|v| v.as_str()),
                        Some("approved" | "forward_started")
                    )
                }),
                "async_mode={async_mode}: no approved/forward_started record may be persisted"
            );
            let _ = sink.shutdown().await;
        }
    }
}
