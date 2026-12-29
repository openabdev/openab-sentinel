//! Credential proxy: library half.
//!
//! `run` starts the process: it loads and validates the config, binds the agent listener and the
//! two Unix sockets, and serves until one of them stops. Startup failures return exit code 2.

// The audit-failpoints feature adds environment-controlled SIGKILL and pause points and turns off the
// filesystem check of the audit sink. It exists for tests and must not reach a release build, whether
// by `--features` or `--all-features`.
#[cfg(all(feature = "audit-failpoints", not(debug_assertions)))]
compile_error!("the audit-failpoints feature is test-only and cannot be built without debug assertions (release profile)");

pub mod admin_http;
pub mod apns_wiring;
pub mod approval;
pub mod async_poll;
pub mod audit_sink;
pub mod autopilot;
pub mod card_display;
pub mod durable;
pub mod evidence;
pub mod fcm_wiring;
pub mod forward;
pub mod github_app;
pub mod hold;
pub mod listener;
#[cfg(feature = "matrix-upstream")]
pub mod matrix_hooks;
pub mod netguard;
pub mod notify;
pub mod passthrough;
pub mod pipeline;
mod policy_store;
#[cfg(feature = "stage1-probe")]
mod probe;
pub mod raw_head;
pub mod secret_patterns;
pub mod session_http;
pub mod vend;

use std::future::IntoFuture;
use std::path::PathBuf;
use std::sync::Arc;

use ap_broker::broker::Broker;
use ap_broker::expiry::file_in;
use ap_broker::store::FileStore;
use axum::extract::Request;
use axum::response::Response;
use axum::serve::ListenerExt;
use axum::Router;
use tokio::signal::unix::{signal, SignalKind};

use audit_sink::AuditSink;
use netguard::NetfilterOpts;
use pipeline::App;

#[cfg(test)]
mod audit_startup_tests;
#[cfg(test)]
mod canon_diff_tests;
#[cfg(test)]
mod golden_tests;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

/// Command-line usage, printed with every argument error.
pub const USAGE: &str = "usage: auth-proxy --config <path> [--session-socket <path>] \
[--admin-socket <path>] [--secret-root <dir>] [--token-dir <dir>] [--expiry-store <file>] \
[--netfilter-rules-status <file> --netfilter-probe-status <file> [--netfilter-interval-secs <n>] \
[--netfilter-rules-uid <uid>] [--netfilter-probe-uid <uid>]]\n\
       auth-proxy --check-ready [--admin-socket <path>]";

/// Where the process reads its config, binds its sockets, and finds its secrets and tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Options {
    pub config: PathBuf,
    pub session_socket: PathBuf,
    pub admin_socket: PathBuf,
    pub secret_root: PathBuf,
    pub token_dir: PathBuf,
    /// Session expiry store file. `None` means `<token_dir>/session-expiry.v1`, the default
    /// location. The pod puts it on its own durable volume.
    pub expiry_store: Option<PathBuf>,
    /// The per-UID netfilter self-check (sidecar profile only). `None` leaves the proxy as it
    /// was: no gate, and the readiness endpoint always reports ready.
    pub netfilter: Option<NetfilterOpts>,
}

/// Parse the arguments after the program name. `--config` is required. The other paths default
/// to the pod layout in the design.
pub fn parse_args<I>(args: I) -> Result<Options, String>
where
    I: IntoIterator<Item = String>,
{
    let mut config = None;
    let mut session_socket = PathBuf::from("/run/auth-proxy/session.sock");
    let mut admin_socket = PathBuf::from("/run/auth-proxy-private/admin.sock");
    let mut secret_root = PathBuf::from("/var/run/auth-proxy/secrets");
    let mut token_dir = PathBuf::from("/run/auth-proxy-private/tokens");
    let mut expiry_store = None;
    let mut rules_status = None;
    let mut probe_status = None;
    let mut interval = None;
    let mut rules_uid = netguard::DEFAULT_RULES_UID;
    let mut probe_uid = netguard::DEFAULT_PROBE_UID;
    let mut args = args.into_iter();
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n{USAGE}"))?;
        match flag.as_str() {
            "--config" => config = Some(PathBuf::from(value)),
            "--session-socket" => session_socket = PathBuf::from(value),
            "--admin-socket" => admin_socket = PathBuf::from(value),
            "--secret-root" => secret_root = PathBuf::from(value),
            "--token-dir" => token_dir = PathBuf::from(value),
            "--expiry-store" => expiry_store = Some(PathBuf::from(value)),
            "--netfilter-rules-status" => rules_status = Some(PathBuf::from(value)),
            "--netfilter-probe-status" => probe_status = Some(PathBuf::from(value)),
            "--netfilter-interval-secs" => match value.parse::<u64>() {
                Ok(n) if (1..=3600).contains(&n) => interval = Some(n),
                _ => {
                    return Err(format!(
                        "--netfilter-interval-secs must be 1 to 3600\n{USAGE}"
                    ))
                }
            },
            "--netfilter-rules-uid" => {
                rules_uid = value
                    .parse::<u32>()
                    .map_err(|_| format!("--netfilter-rules-uid must be a number\n{USAGE}"))?
            }
            "--netfilter-probe-uid" => {
                probe_uid = value
                    .parse::<u32>()
                    .map_err(|_| format!("--netfilter-probe-uid must be a number\n{USAGE}"))?
            }
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    let config = config.ok_or_else(|| format!("--config is required\n{USAGE}"))?;
    let netfilter = match (rules_status, probe_status) {
        (Some(rules_status), Some(probe_status)) => Some(NetfilterOpts {
            rules_status,
            probe_status,
            interval: std::time::Duration::from_secs(
                interval.unwrap_or(netguard::DEFAULT_INTERVAL_SECS),
            ),
            rules_uid,
            probe_uid,
        }),
        (None, None) if interval.is_none() => None,
        _ => {
            return Err(format!(
                "the netfilter self-check needs both --netfilter-rules-status and \
--netfilter-probe-status\n{USAGE}"
            ))
        }
    };
    Ok(Options {
        config,
        session_socket,
        admin_socket,
        secret_root,
        token_dir,
        expiry_store,
        netfilter,
    })
}

/// Start the proxy and serve until a listener stops. Returns the process exit code: 2 for an
/// invalid config or a socket that cannot be bound, 1 for a listener that stops while serving. A
/// passthrough process that stops on SIGTERM or SIGINT after draining returns 0.
pub async fn run(opts: Options) -> i32 {
    #[cfg(feature = "matrix-upstream")]
    eprintln!("{}", matrix_hooks::WARNING);
    let text = match std::fs::read_to_string(&opts.config) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("auth-proxy: cannot read config: {e}");
            return 2;
        }
    };
    let cfg = match ap_core::config::load(&text) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth-proxy: {e}");
            return 2;
        }
    };
    // The durable audit sink comes first: nothing listens unless its startup checks pass and its
    // first record is durable (design 4.8). The sidecar profile starts it too and uses it for
    // nothing else in stage 1; its records stay on stdout (design 3.3).
    let durable = match durable::start_from_config(
        &cfg.audit,
        opts.netfilter.as_ref().map(|n| n.probe_uid),
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("auth-proxy: audit: {e}");
            return 2;
        }
    };
    if durable.is_some() {
        eprintln!("auth-proxy: audit mode=fail_closed fsync=per_record sink=file ready");
    }
    if cfg.is_passthrough_only() {
        return run_passthrough(&opts, cfg, &text, durable).await;
    }
    let listen = cfg.listen.proxy;
    // The store is never created here. A missing file means it was lost or never provisioned,
    // and the proxy must not start over it.
    let expiry_store = opts
        .expiry_store
        .clone()
        .unwrap_or_else(|| file_in(&opts.token_dir));
    match expiry_store.try_exists() {
        Ok(true) => {}
        _ => {
            eprintln!(
                "auth-proxy: session expiry store is missing: {}",
                expiry_store.display()
            );
            return 2;
        }
    }
    let broker: Arc<dyn Broker> = Arc::new(FileStore::new(&opts.secret_root));
    let client = match forward::client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth-proxy: cannot build the upstream client: {e}");
            return 1;
        }
    };
    let mut app = match App::new(
        opts.config.clone(),
        cfg,
        &text,
        opts.token_dir.clone(),
        expiry_store,
        broker,
        AuditSink::stdout(),
        client,
    ) {
        Ok(app) => app,
        Err(e) => {
            eprintln!("auth-proxy: {e}");
            return 2;
        }
    };
    if let Some(sink) = durable {
        let Some(inner) = Arc::get_mut(&mut app) else {
            eprintln!("auth-proxy: audit: cannot attach durable sink to shared App");
            return 2;
        };
        inner.durable = Some(sink);
    }

    let agent_listener = match listener::bind_loopback(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("auth-proxy: cannot bind the agent listener: {e}");
            return 2;
        }
    };
    let session_listener = match listener::bind_session_socket(&opts.session_socket) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("auth-proxy: cannot bind the session socket: {e}");
            return 2;
        }
    };
    let admin_listener = match listener::bind_unix_socket(&opts.admin_socket, 0o600) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("auth-proxy: cannot bind the admin socket: {e}");
            return 2;
        }
    };

    // The gate starts closed. The agent listener answers 503 until both checkers report healthy.
    let gate = opts.netfilter.clone().map(|nf| {
        let gate = netguard::Gate::new();
        netguard::spawn_monitor(nf, Arc::clone(&gate), Arc::clone(&app));
        gate
    });
    let agent_app = Arc::clone(&app);
    let agent_gate = gate.clone();
    let agent_router = Router::new().fallback(move |req: Request| {
        let app = Arc::clone(&agent_app);
        let gate = agent_gate.clone();
        async move {
            if let Some(refused) = gate
                .as_deref()
                .and_then(|g| netguard::refusal(g, &app.audit))
            {
                return refused;
            }
            agent_response(app, req).await
        }
    });
    // axum does not set TCP_NODELAY on accepted sockets. Without it a streamed response
    // (head, then body) waits on the client's delayed ACK.
    let agent = axum::serve(
        agent_listener.tap_io(|t| {
            let _ = t.set_nodelay(true);
        }),
        agent_router,
    )
    .into_future();
    let session =
        session_http::serve_unix(session_listener, session_http::router(Arc::clone(&app)));
    let admin_router = admin_http::router(Arc::clone(&app)).merge(netguard::ready_router(gate));
    let admin = session_http::serve_unix(admin_listener, admin_router);

    eprintln!("auth-proxy: listening");
    tokio::select! {
        r = agent => {
            eprintln!("auth-proxy: agent listener stopped: {r:?}");
            1
        }
        () = session => 1,
        () = admin => 1,
    }
}

async fn agent_response(app: Arc<App>, req: Request) -> Response {
    pipeline::handle(app, req).await
}

/// A passthrough-only deployment (the Muse gate). It needs no expiry store, broker, session
/// socket or admin socket, so none is read or bound, and the sidecar flags are ignored.
async fn run_passthrough(
    opts: &Options,
    cfg: ap_core::config::Config,
    text: &str,
    durable: Option<Arc<durable::DurableSink>>,
) -> i32 {
    if opts.netfilter.is_some() {
        eprintln!(
            "auth-proxy: the netfilter self-check applies to the sidecar profile; \
a passthrough-only config has no per-UID rules"
        );
        return 2;
    }
    if cfg.probe.enabled && !cfg!(feature = "stage1-probe") {
        eprintln!("auth-proxy: [probe] is enabled but this build lacks the stage1-probe feature");
        return 2;
    }
    let Some(pt) = cfg.passthrough.clone() else {
        eprintln!("auth-proxy: passthrough settings are missing");
        return 2;
    };
    let client = match forward::client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth-proxy: cannot build the upstream client: {e}");
            return 1;
        }
    };
    let held_client = match forward::held_client() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("auth-proxy: cannot build the upstream client: {e}");
            return 1;
        }
    };
    let direct_cfg = cfg.direct_bind.clone().filter(|d| d.enabled);
    let direct_only = direct_cfg
        .as_ref()
        .is_some_and(|d| d.mode == Some(ap_core::config::DirectBindMode::DirectOnly));
    let listen = cfg.listen.proxy;
    let listener = match listener::bind_loopback(listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("auth-proxy: cannot bind the public listener: {e}");
            return 2;
        }
    };
    let direct_setup = if let Some(d) = &direct_cfg {
        let Some(listen_addr) = d.listen else {
            eprintln!("auth-proxy: direct-bind listen address is missing");
            return 2;
        };
        let Some(cert_dir) = d.cert_dir.as_deref() else {
            eprintln!("auth-proxy: direct-bind cert_dir is missing");
            return 2;
        };
        // WhoIs transport (#107 condition 2): currently uses `oab_tailnet_identity::tailscale_cli`
        // (subprocess invocation with bounded timeout, coalescing, and positive/negative caching)
        // rather than talking directly to tailscaled's LocalAPI Unix socket. That keeps crate
        // reuse exact and simple at the cost of fork/exec overhead on cache misses and requiring
        // `tailscale` in PATH. LocalAPI transport can be swapped in behind `CliFn`/trait later
        // if profiling shows subprocess latency matters.
        let cli: Arc<oab_tailnet_identity::CliFn> = Arc::new(oab_tailnet_identity::tailscale_cli);
        let tailnet_ip = match oab_tailnet_identity::tailnet_ipv4(cli.as_ref()) {
            Ok(ip) => ip,
            Err(e) => {
                eprintln!("auth-proxy: direct-bind tailnet address not ready: {e}");
                return 2;
            }
        };
        if listen_addr.ip() != std::net::IpAddr::V4(tailnet_ip) {
            eprintln!(
                "auth-proxy: direct-bind listen IP {} does not match node tailnet IPv4 {tailnet_ip}",
                listen_addr.ip()
            );
            return 2;
        }
        let status_json = match cli(&["status", "--json"], oab_tailnet_identity::CLI_TIMEOUT) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("auth-proxy: direct-bind tailscale status failed: {e}");
                return 2;
            }
        };
        let self_id = match listener::direct::parse_self_identity(&status_json) {
            Ok(id) => id,
            Err(e) => {
                eprintln!("auth-proxy: direct-bind self identity not ready: {e}");
                return 2;
            }
        };
        let tls_holder: oab_tailnet_identity::tls_cert::TlsHolder =
            Arc::new(std::sync::RwLock::new(None));
        let cert_cfg = oab_tailnet_identity::tls_cert::CertConfig::new(cert_dir);
        let mut cached_fqdn: Option<String> = None;
        if let Err(e) = oab_tailnet_identity::tls_cert::renew_once_with_config(
            cli.as_ref(),
            &cert_cfg,
            &mut cached_fqdn,
            &tls_holder,
        ) {
            eprintln!("auth-proxy: direct-bind TLS certificate not ready: {e}");
            return 2;
        }
        if tls_holder.read().ok().and_then(|g| g.clone()).is_none() {
            eprintln!("auth-proxy: direct-bind TLS holder empty after initial load");
            return 2;
        }
        let direct_listener = match listener::direct::bind_tailnet(listen_addr).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("auth-proxy: cannot bind the direct-bind listener: {e}");
                return 2;
            }
        };
        let _renewal = oab_tailnet_identity::tls_cert::spawn_renewal_with_config(
            Arc::clone(&tls_holder),
            Arc::clone(&cli),
            cert_cfg,
        );
        let whois = Arc::new(oab_tailnet_identity::WhoIs::new(Arc::clone(&cli)));
        // F5 (#110): fail closed at startup if the WhoIs path itself is not ready.
        let whois_smoke = Arc::clone(&whois);
        let smoke_ip = std::net::IpAddr::V4(tailnet_ip);
        let smoke_res = tokio::time::timeout(
            oab_tailnet_identity::WHOIS_TIMEOUT
                .saturating_add(std::time::Duration::from_millis(500)),
            tokio::task::spawn_blocking(move || whois_smoke.lookup(smoke_ip)),
        )
        .await;
        match smoke_res {
            Ok(Ok(Some(peer)))
                if peer
                    .node_id
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .is_some() => {}
            _ => {
                eprintln!("auth-proxy: direct-bind WhoIs smoke check failed; refusing to start");
                return 2;
            }
        }
        Some((
            direct_listener,
            listener::direct::DirectListenerConfig {
                limits: listener::public::PublicLimits {
                    max_connections: pt.max_connections,
                    header_read: std::time::Duration::from_secs(pt.header_read_secs),
                },
                tls_handshake_timeout: std::time::Duration::from_secs(d.tls_handshake_secs),
                self_id,
                whois,
                tls: tls_holder,
                preauth_audit: Arc::new(oab_tailnet_identity::PreAuthAuditLimiter::new()),
            },
        ))
    } else {
        None
    };
    // The approval listener is a second socket (design 3.6). Without an `[approval]` block there
    // is none, and holds simply expire.
    let approval_listener = match &cfg.approval {
        Some(a) => match listener::bind_loopback(a.listen).await {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("auth-proxy: cannot bind the approval listener: {e}");
                return 2;
            }
        },
        None => None,
    };
    let approval_cfg = cfg.approval.clone();
    let notify_cfg = cfg.notify.clone();
    let buttons_on = notify_cfg.as_ref().is_some_and(|n| n.buttons);
    let enrichment_tokens = match passthrough::load_enrichment_tokens(&cfg.routes) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("auth-proxy: {e}");
            return 2;
        }
    };
    // A panic line carries the source location only, never the payload, which could hold a
    // header value.
    std::panic::set_hook(Box::new(|info| match info.location() {
        Some(l) => eprintln!("auth-proxy: panic at {}:{}", l.file(), l.line()),
        None => eprintln!("auth-proxy: panic"),
    }));
    let mut app = passthrough::PtApp::with_held_client(
        opts.config.clone(),
        cfg,
        text,
        AuditSink::stdout(),
        client,
        held_client,
    );
    if let Some(d) = durable {
        passthrough::PtApp::set_durable(&mut app, d);
    }
    // Every `Arc::get_mut(&mut app)` mutation (`set_durable`, `set_enrichment_tokens`,
    // `set_notifier`, `set_apns`) must complete before any handle to `app` is cloned into
    // `policy_source()`, `direct_bind_policy_source()`, or spawned tasks.
    if !enrichment_tokens.is_empty() {
        passthrough::PtApp::set_enrichment_tokens(&mut app, enrichment_tokens);
    }
    // Buttons mode polls Telegram for the owner's presses. The poller is built here and its task
    // starts below, once the app is shared. Config validation has already required the owner id
    // and the view base when buttons are on.
    let mut poller: Option<notify::poll::TelegramPoller> = None;
    if let Some(n) = notify_cfg {
        if approval_cfg.is_none() {
            eprintln!("auth-proxy: [notify] needs an [approval] block to link to");
            return 2;
        }
        let token = match notify::read_secret_file(std::path::Path::new(&n.token_file)) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("auth-proxy: notify token file: {e}");
                return 2;
            }
        };
        let view_base = if n.buttons {
            n.view_base_url.as_deref()
        } else {
            None
        };
        match notify::TelegramNotifier::new(&token, &n.chat_id) {
            Ok(nt) => passthrough::PtApp::set_notifier(
                &mut app,
                Arc::new(nt),
                &n.approval_url_base,
                view_base,
            ),
            Err(e) => {
                eprintln!("auth-proxy: cannot build the notifier: {e}");
                return 2;
            }
        }
        if let Some(owner) = n.owner_chat_id.filter(|_| n.buttons) {
            match notify::poll::TelegramPoller::new(&token, owner) {
                Ok(p) => poller = Some(p),
                Err(e) => {
                    eprintln!("auth-proxy: cannot build the telegram poller: {e}");
                    return 2;
                }
            }
        }
    }
    let gate_config = sentinel_gate_core::GateConfig::new("sentinel.local", "Sentinel Gate");
    let apns_store = match apns_wiring::device_store_path_from_env() {
        Some(path) => match sentinel_gate_core::GateStore::open(gate_config, &path) {
            Ok(store) => {
                eprintln!(
                    "auth-proxy: loaded persistent device store from {}",
                    path.display()
                );
                store
            }
            Err(e) => {
                eprintln!(
                    "auth-proxy: failed to open device store at {}: {e}",
                    path.display()
                );
                return 2;
            }
        },
        None => {
            eprintln!(
                "auth-proxy: {} unset; device/pairing registrations are in-memory only and will be lost on restart",
                apns_wiring::DEVICE_STORE_PATH_ENV
            );
            sentinel_gate_core::GateStore::new(gate_config)
        }
    };
    let apns_listen_env = match apns_wiring::ApnsListenEnv::from_env() {
        Ok(v) => v,
        Err(e) => {
            eprintln!("auth-proxy: {e}");
            return 2;
        }
    };
    let apns_state = match apns_wiring::ApnsDaemonState::wire_from_env_with_listen(
        &mut app,
        apns_store,
        apns_listen_env.as_ref(),
    ) {
        Ok(state) => state,
        Err(e) => {
            eprintln!("auth-proxy: APNs configuration error: {e}");
            return 2;
        }
    };
    let payload_sweep_task = apns_state
        .store()
        .spawn_expiry_sweep(sentinel_gate_core::DEFAULT_EXPIRY_SWEEP_INTERVAL);
    let gate_bridge_task =
        Some(apns_state.spawn_decision_bridge(Arc::clone(&app.hold), app.policy_source()));
    let apns_setup = if let Some(apns_listen) = apns_listen_env {
        // NOTE (#175): When inheriting from [direct_bind], the APNs listener tracks live policy
        // reloads via `app.direct_bind_policy_source()`. Explicit SENTINEL_APNS_REQUIRE_USERS /
        // SENTINEL_APNS_REQUIRE_TAGS env overrides stay static for the process lifetime.
        let enforce_policy_source = {
            let has_explicit_env =
                !apns_listen.require_users.is_empty() || !apns_listen.require_tags.is_empty();
            let policy_src = (!has_explicit_env).then(|| app.direct_bind_policy_result_source());
            let has_inheritable_policy = policy_src.as_ref().is_some_and(|src| (src)().is_ok());
            match resolve_apns_policy_mode(
                &apns_listen,
                direct_cfg.as_ref(),
                has_inheritable_policy,
            ) {
                ApnsPolicyResolution::InheritLive { warning, message } => {
                    if let Some(w) = warning {
                        eprintln!("{w}");
                    }
                    eprintln!("{message}");
                    policy_src
                }
                ApnsPolicyResolution::StaticOverride { warning, message } => {
                    if let Some(w) = warning {
                        eprintln!("{w}");
                    }
                    eprintln!("{message}");
                    None
                }
                ApnsPolicyResolution::Reject { error, exit_code } => {
                    eprintln!("{error}");
                    return exit_code;
                }
            }
        };
        let (whois, self_id) = match direct_setup.as_ref() {
            Some((_, dcfg)) => (Arc::clone(&dcfg.whois), Some(dcfg.self_id.clone())),
            None => {
                let cli: Arc<oab_tailnet_identity::CliFn> =
                    Arc::new(oab_tailnet_identity::tailscale_cli);
                let status_json =
                    match cli(&["status", "--json"], oab_tailnet_identity::CLI_TIMEOUT) {
                        Ok(s) => s,
                        Err(e) => {
                            eprintln!("auth-proxy: APNs listener tailscale status failed: {e}");
                            return 2;
                        }
                    };
                let self_id = match listener::direct::parse_self_identity(&status_json) {
                    Ok(id) => id,
                    Err(e) => {
                        eprintln!("auth-proxy: APNs listener self identity not ready: {e}");
                        return 2;
                    }
                };
                (
                    Arc::new(oab_tailnet_identity::WhoIs::new(cli)),
                    Some(self_id),
                )
            }
        };
        let apns_listener = match listener::direct::bind_tailnet(apns_listen.listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("auth-proxy: cannot bind the APNs tailnet listener: {e}");
                return 2;
            }
        };
        let audit_app = Arc::clone(&app);
        let apns_audit: apns_wiring::ApnsEnforceAuditSink = Arc::new(move |line: &str| {
            if let Some(total) = apns_wiring::write_apns_audit_line(&audit_app.audit, line) {
                if apns_wiring::should_warn_audit_failure(total) {
                    eprintln!("auth-proxy: apns audit write failed (total_failures={total})");
                }
            }
        });
        let enforce = match enforce_policy_source {
            Some(policy_source) => apns_wiring::ApnsWhoIsEnforce::with_policy_result_source(
                whois,
                policy_source,
                self_id,
            ),
            None => {
                if !apns_listen.require_tags.is_empty() {
                    app.watch_apns_bound_tag_overrides(
                        &apns_listen.require_tags,
                        Some(Arc::clone(&apns_audit)),
                        None,
                    );
                }
                let mut e = apns_wiring::ApnsWhoIsEnforce::new(
                    whois,
                    oab_tailnet_identity::BindingPolicy::new(
                        oab_tailnet_identity::WhoIsMode::Enforce,
                        true,
                        apns_listen.require_users,
                        apns_listen.require_tags.clone(),
                    ),
                    self_id,
                );
                if !apns_listen.require_tags.is_empty() {
                    e = e.with_env_override_bound_tags(app.bound_tag_bindings_source());
                }
                e
            }
        }
        .with_audit_sink(apns_audit);
        let apns_router = apns_state.router_with_whois_enforce(enforce);
        Some((apns_listener, apns_router))
    } else {
        None
    };
    let poll_task =
        poller.map(|p| approval::telegram::spawn(Arc::clone(&app.hold), app.policy_source(), p));
    let limits = listener::public::PublicLimits {
        max_connections: pt.max_connections,
        header_read: std::time::Duration::from_secs(pt.header_read_secs),
    };
    let (mut sigterm, mut sigint) = match (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) {
        (Ok(a), Ok(b)) => (a, b),
        _ => {
            eprintln!("auth-proxy: cannot install the signal handlers");
            return 1;
        }
    };
    let approval = async {
        match (approval_listener, approval_cfg) {
            (Some(l), Some(cfg)) => {
                let state = approval::ApprovalApp::new_with_view_links(
                    Arc::clone(&app.hold),
                    &cfg,
                    app.policy_source(),
                    buttons_on,
                );
                listener::approval::serve_approval(l, state, Default::default()).await;
            }
            _ => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(approval);
    let permits = Arc::new(tokio::sync::Semaphore::new(pt.max_connections));
    // Give the direct-bind listener its own connection semaphore so unverified/slow tailnet
    // connections cannot starve the legacy loopback listener (or vice versa) in `dual` mode.
    let direct_permits = Arc::new(tokio::sync::Semaphore::new(pt.max_connections));
    let has_direct = direct_setup.is_some();
    let (shutdown, down) = tokio::sync::watch::channel(false);
    let public = async {
        if direct_only {
            listener::direct::serve_health_only_until(listener, down.clone()).await;
        } else {
            listener::public::serve_public_until(
                listener,
                Arc::clone(&app),
                limits,
                Arc::clone(&permits),
                down.clone(),
            )
            .await;
        }
    };
    tokio::pin!(public);
    let direct = async {
        match direct_setup {
            Some((dl, dcfg)) => {
                listener::direct::serve_direct_until(
                    dl,
                    Arc::clone(&app),
                    dcfg,
                    Arc::clone(&direct_permits),
                    down.clone(),
                )
                .await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(direct);
    let apns_http = async {
        match apns_setup {
            Some((l, router)) => {
                let apns_limits = apns_wiring::ApnsListenerLimits {
                    max_connections: pt.max_connections,
                    header_read: std::time::Duration::from_secs(pt.header_read_secs),
                };
                apns_wiring::serve_until(l, router, apns_limits, down.clone()).await;
            }
            None => std::future::pending::<()>().await,
        }
    };
    tokio::pin!(apns_http);
    // Held requests notice a reload within a second (design 3.9).
    let mut reload = tokio::time::interval(std::time::Duration::from_secs(1));
    reload.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    eprintln!("auth-proxy: listening");
    loop {
        tokio::select! {
            () = &mut public => {
                eprintln!("auth-proxy: public listener stopped");
                return 1;
            }
            () = &mut direct => {
                eprintln!("auth-proxy: direct-bind listener stopped");
                return 1;
            }
            () = &mut approval => {
                eprintln!("auth-proxy: approval listener stopped");
                return 1;
            }
            () = &mut apns_http => {
                eprintln!("auth-proxy: APNs listener stopped");
                return 1;
            }
            _ = reload.tick() => {
                app.reload_tick();
            }
            _ = sigterm.recv() => break,
            _ = sigint.recv() => break,
        }
    }
    // Shutdown (design 3.7): stop accepting, answer every pending hold 503 `shutdown`, and let
    // requests already approved run to their end or to `request_deadline_secs`. A second signal
    // ends the wait.
    eprintln!("auth-proxy: shutting down");
    // No more button presses are read. A press already running meets the closed table.
    if let Some(task) = &poll_task {
        task.abort();
    }
    if let Some(task) = &gate_bridge_task {
        task.abort();
    }
    payload_sweep_task.abort();
    // The approval future is not polled again, so it accepts nothing more; an approval already
    // accepted meets the closed table at `claim_start`.
    let _ = shutdown.send(true);
    app.hold.drain_pending();
    // `fail_closed`: a forward that is claiming (`approved` and `forward_started` on their way to
    // disk) either finishes its claim or is not sent; wait for open claims for at most the grace
    // (design 4.2).
    if let Some(d) = &app.durable {
        let _ = app.hold.wait_claims(d.shutdown_grace()).await;
    }
    let wait = std::time::Duration::from_secs(pt.request_deadline_secs)
        .saturating_add(std::time::Duration::from_secs(2));
    // Detached async forwards count too: the 202 released their connection permit already.
    let ended = async {
        let _ = permits.acquire_many(pt.max_connections as u32).await;
        if has_direct {
            let _ = direct_permits.acquire_many(pt.max_connections as u32).await;
        }
        app.async_tasks.idle().await;
    };
    tokio::select! {
        () = ended => {}
        () = tokio::time::sleep(wait) => {
            eprintln!("auth-proxy: shutdown wait reached the request deadline");
        }
        _ = sigterm.recv() => {}
        _ = sigint.recv() => {}
    }
    // Whatever still runs is cut; a forward past `forward_started` ends as `send_unknown`.
    app.async_tasks.cut();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), app.async_tasks.idle()).await;
    // Drain the durable writer, bounded by `shutdown_grace_ms`. A blocked sync cannot hold up the
    // exit: the writer thread is never joined (design 4.3).
    if let Some(d) = &app.durable {
        if !d.shutdown().await {
            eprintln!("auth-proxy: audit writer did not drain within shutdown_grace_ms");
        }
    }
    0
}

#[derive(Debug, PartialEq, Eq)]
enum ApnsPolicyResolution {
    InheritLive {
        warning: Option<&'static str>,
        message: &'static str,
    },
    StaticOverride {
        warning: Option<String>,
        message: &'static str,
    },
    Reject {
        error: &'static str,
        exit_code: i32,
    },
}

fn resolve_apns_policy_mode(
    apns_listen: &apns_wiring::ApnsListenEnv,
    direct_cfg: Option<&ap_core::config::DirectBind>,
    has_inheritable_policy: bool,
) -> ApnsPolicyResolution {
    if !apns_listen.require_users.is_empty() || !apns_listen.require_tags.is_empty() {
        let overrides =
            apns_wiring::find_bound_tag_overrides(&apns_listen.require_tags, direct_cfg);
        let warning = (!overrides.is_empty())
            .then(|| apns_wiring::format_bound_tag_override_startup_banner(&overrides));
        return ApnsPolicyResolution::StaticOverride {
            warning,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        };
    }
    let direct_cfg = direct_cfg.filter(|d| d.enabled);
    let has_tag_nodes = direct_cfg.is_some_and(|d| !d.require_tag_nodes.is_empty());
    if direct_cfg.is_some() && has_inheritable_policy {
        let warning = has_tag_nodes.then_some(
            "auth-proxy: warning: direct_bind.require_tag_nodes is enforced on [direct_bind] only and is not inherited by the APNs listener",
        );
        ApnsPolicyResolution::InheritLive {
            warning,
            message: "auth-proxy: APNs listener inheriting live [direct_bind] allowlist (reloads without restart)",
        }
    } else if has_tag_nodes {
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener does not inherit direct_bind.require_tag_nodes; set SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS explicitly",
            exit_code: 2,
        }
    } else {
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener requires SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS (or non-empty enabled [direct_bind] allowlist)",
            exit_code: 2,
        }
    }
}

#[cfg(test)]
mod tier_override_tests;
