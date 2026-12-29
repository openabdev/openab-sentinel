//! Optional FCM HTTP v1 daemon wiring for `ap-proxy` (`openabdev/openab-sentinel#224`).
//!
//! Responsibilities:
//! - Load optional FCM configuration from environment (`SENTINEL_FCM_SERVICE_ACCOUNT_PATH`,
//!   optional `SENTINEL_FCM_PROJECT_ID`) via `sentinel_gate_core::FcmConfig::from_env`. Missing
//!   configuration logs once and degrades cleanly to disabled mode without affecting startup
//!   or the gate/approval path.
//! - Dispatch data-only FCM wake-up pushes asynchronously (`tokio::spawn`) wrapped in an
//!   overall timeout so holding/publishing never blocks on FCM network I/O.
//! - Never log raw FCM registration tokens, private keys, access tokens, or sensitive
//!   approval details.

use std::sync::Arc;
use std::time::Duration;

use sentinel_gate_core::{
    EventStatus, FcmConfig, FcmDispatcher, FcmSendOutcome, GateError, GateStore, PublishedEvent,
};
use time::OffsetDateTime;
use tokio::task::JoinHandle;

/// Join handle returned for an asynchronously spawned FCM wake-up dispatch.
pub type FcmDispatchHandle = JoinHandle<()>;

/// Constructs an optional [`FcmDispatcher`] from environment variables.
///
/// When `SENTINEL_FCM_SERVICE_ACCOUNT_PATH` is unset or empty, returns a disabled dispatcher
/// (which logs `"sentinel-gate-core: FCM push disabled ..."` once) without failing startup.
pub fn dispatcher_from_env(store: GateStore) -> Result<FcmDispatcher, GateError> {
    let cfg = FcmConfig::from_env()?;
    FcmDispatcher::new(store, cfg)
}

/// Spawns a non-blocking FCM wake-up dispatch for `published` when FCM is enabled,
/// the event is `Pending`, and at least one active device is eligible (`should_send_fcm`).
///
/// Returns `None` immediately when disabled or when no device requires a wake-up push.
pub fn spawn_fcm_dispatch(
    dispatcher: &Arc<FcmDispatcher>,
    published: &PublishedEvent,
    now: OffsetDateTime,
    timeout: Duration,
) -> Option<FcmDispatchHandle> {
    if !dispatcher.is_enabled()
        || published.event.status != EventStatus::Pending
        || !published.should_send_fcm.iter().any(|(_, send)| *send)
    {
        return None;
    }

    let dispatcher = Arc::clone(dispatcher);
    let published_for_task = published.clone();

    Some(tokio::spawn(async move {
        let res = tokio::time::timeout(
            timeout,
            dispatcher.notify_published(&published_for_task, now),
        )
        .await;

        match &res {
            Ok(outcomes) => {
                for (_device_id, outcome) in outcomes {
                    match outcome {
                        FcmSendOutcome::Sent { status, .. } => {
                            eprintln!(
                                "auth-proxy: fcm wakeup sent event_id={} status={status}",
                                published_for_task.event.id
                            );
                        }
                        FcmSendOutcome::InvalidToken { status, .. } => {
                            eprintln!(
                                "auth-proxy: fcm wakeup invalid_token event_id={} status={status}",
                                published_for_task.event.id
                            );
                        }
                        FcmSendOutcome::FailedPermanent { status, .. } => {
                            eprintln!(
                                "auth-proxy: fcm wakeup failed_permanent event_id={} status={status}",
                                published_for_task.event.id
                            );
                        }
                        FcmSendOutcome::FailedTransient { last_status, .. } => {
                            eprintln!(
                                "auth-proxy: fcm wakeup failed_transient event_id={} status={last_status:?}",
                                published_for_task.event.id
                            );
                        }
                    }
                }
            }
            Err(_) => {
                eprintln!(
                    "auth-proxy: fcm wakeup dispatch timed out event_id={} timeout_ms={}",
                    published_for_task.event.id,
                    timeout.as_millis()
                );
            }
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentinel_gate_core::{GateConfig, PublishEventInput, RiskLevel, ScanSummary};

    fn make_event(id: &str) -> PublishEventInput {
        PublishEventInput {
            id: id.to_string(),
            caller: "agent".to_string(),
            target: "github".to_string(),
            action: "github.pull_request.merge".to_string(),
            title: "Merge PR".to_string(),
            payload_ref: "ref-1".to_string(),
            reason: "requires approval".to_string(),
            risk: RiskLevel::Red,
            scan: ScanSummary::default(),
            expiry: "2099-01-01T00:00:00Z".to_string(),
            visibility: None,
            raw_action: None,
            github_login: None,
            payload: None,
            action_en: None,
            autopilot_deadline_at: None,
            tier_source: None,
        }
    }

    #[tokio::test]
    async fn disabled_dispatcher_returns_none_without_spawning() {
        let store = GateStore::new(GateConfig::new("sentinel.local", "Sentinel Gate"));
        let dispatcher = Arc::new(FcmDispatcher::disabled(store.clone()));
        assert!(!dispatcher.is_enabled());

        let now = OffsetDateTime::now_utc();
        let published = store
            .publish_event_atomic(make_event("evt-fcm-disabled-1"), now)
            .expect("publish");
        let handle = spawn_fcm_dispatch(&dispatcher, &published, now, Duration::from_secs(2));
        assert!(handle.is_none());
    }
}
