//! Startup tests: argument parsing and the exit status of `run`.

use super::*;
use crate::test_support::Scratch;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

#[test]
fn parse_args_requires_config_and_rejects_unknown_flags() {
    assert!(parse_args(args(&[])).is_err());
    assert!(parse_args(args(&["--config", "p.toml", "--bogus", "x"])).is_err());
    assert!(parse_args(args(&["--config"])).is_err());
}

#[test]
fn parse_args_reads_every_flag() {
    let opts = parse_args(args(&[
        "--config",
        "p.toml",
        "--session-socket",
        "s.sock",
        "--admin-socket",
        "a.sock",
        "--secret-root",
        "/secrets",
        "--token-dir",
        "/tokens",
    ]))
    .expect("valid args");
    assert_eq!(opts.config, PathBuf::from("p.toml"));
    assert_eq!(opts.session_socket, PathBuf::from("s.sock"));
    assert_eq!(opts.admin_socket, PathBuf::from("a.sock"));
    assert_eq!(opts.secret_root, PathBuf::from("/secrets"));
    assert_eq!(opts.token_dir, PathBuf::from("/tokens"));
}

#[tokio::test]
async fn invalid_config_exits_with_status_2_and_binds_nothing() {
    let scratch = Scratch::new("badcfg");
    let config = scratch.path().join("policy.toml");
    std::fs::write(&config, "version = 2\n").expect("write");
    let session = scratch.path().join("session.sock");
    let code = run(Options {
        config,
        session_socket: session.clone(),
        admin_socket: scratch.path().join("admin.sock"),
        secret_root: scratch.path().join("secrets"),
        token_dir: scratch.path().join("tokens"),
        expiry_store: None,
        netfilter: None,
    })
    .await;
    assert_eq!(code, 2);
    assert!(!session.exists(), "no socket may be bound on a bad config");
}

#[tokio::test]
async fn missing_config_exits_with_status_2() {
    let scratch = Scratch::new("nocfg");
    let code = run(Options {
        config: scratch.path().join("absent.toml"),
        session_socket: scratch.path().join("s.sock"),
        admin_socket: scratch.path().join("a.sock"),
        secret_root: scratch.path().join("secrets"),
        token_dir: scratch.path().join("tokens"),
        expiry_store: None,
        netfilter: None,
    })
    .await;
    assert_eq!(code, 2);
}

#[tokio::test]
async fn missing_expiry_store_exits_with_status_2_and_binds_nothing() {
    let scratch = Scratch::new("nostore");
    let config = scratch.path().join("policy.toml");
    let text = crate::test_support::policy_text(&"a".repeat(64), 8443);
    std::fs::write(&config, text).expect("write");
    let tokens = scratch.path().join("tokens");
    std::fs::create_dir_all(&tokens).expect("token dir");
    let session = scratch.path().join("session.sock");
    let code = run(Options {
        config,
        session_socket: session.clone(),
        admin_socket: scratch.path().join("admin.sock"),
        secret_root: scratch.path().join("secrets"),
        token_dir: tokens.clone(),
        expiry_store: None,
        netfilter: None,
    })
    .await;
    assert_eq!(code, 2, "a missing store must stop the start");
    assert!(
        !session.exists(),
        "no socket may be bound without the store"
    );
    assert!(
        !tokens.join(ap_broker::expiry::FILE_NAME).exists(),
        "a refused start must not create the store"
    );
}

#[test]
fn netfilter_flags_are_all_or_nothing() {
    let base = ["--config", "p.toml"];
    let with = |extra: &[&str]| {
        let mut v: Vec<&str> = base.to_vec();
        v.extend_from_slice(extra);
        parse_args(args(&v))
    };
    assert_eq!(with(&[]).expect("none").netfilter, None);
    let nf = with(&[
        "--netfilter-rules-status",
        "/r/status",
        "--netfilter-probe-status",
        "/p/status",
    ])
    .expect("both")
    .netfilter
    .expect("enabled");
    assert_eq!(nf.rules_status, PathBuf::from("/r/status"));
    assert_eq!(nf.probe_status, PathBuf::from("/p/status"));
    assert_eq!(
        nf.interval,
        std::time::Duration::from_secs(netguard::DEFAULT_INTERVAL_SECS)
    );
    let nf = with(&[
        "--netfilter-rules-status",
        "/r",
        "--netfilter-probe-status",
        "/p",
        "--netfilter-interval-secs",
        "7",
    ])
    .expect("interval")
    .netfilter
    .expect("enabled");
    assert_eq!(nf.interval, std::time::Duration::from_secs(7));
    assert_eq!(nf.max_age(), std::time::Duration::from_secs(19));
    // One file alone, or an interval alone, would leave the check half set up.
    assert!(with(&["--netfilter-rules-status", "/r"]).is_err());
    assert!(with(&["--netfilter-probe-status", "/p"]).is_err());
    assert!(with(&["--netfilter-interval-secs", "5"]).is_err());
    for bad in ["0", "3601", "x", "-1"] {
        assert!(
            with(&[
                "--netfilter-rules-status",
                "/r",
                "--netfilter-probe-status",
                "/p",
                "--netfilter-interval-secs",
                bad,
            ])
            .is_err(),
            "{bad}"
        );
    }
}

#[tokio::test]
async fn passthrough_config_with_the_netfilter_check_exits_with_status_2() {
    let scratch = Scratch::new("ptnf");
    let config = scratch.path().join("policy.toml");
    let key = "a".repeat(64);
    std::fs::write(
        &config,
        format!(
            r#"version = 1

[listen]
proxy = "127.0.0.1:18299"

[passthrough]
public_authority = "gate.example.test"

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{key}"

[[route]]
name = "discord"
host = "api.up.test"
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/v1/"]
"#
        ),
    )
    .expect("write");
    let code = run(Options {
        config,
        session_socket: scratch.path().join("s.sock"),
        admin_socket: scratch.path().join("a.sock"),
        secret_root: scratch.path().join("secrets"),
        token_dir: scratch.path().join("tokens"),
        expiry_store: None,
        netfilter: Some(NetfilterOpts {
            rules_status: scratch.path().join("r"),
            probe_status: scratch.path().join("p"),
            interval: std::time::Duration::from_secs(30),
            rules_uid: 0,
            probe_uid: 1000,
        }),
    })
    .await;
    assert_eq!(
        code, 2,
        "a passthrough config has no per-UID rules to check"
    );
}

fn apns_listen_env(
    require_users: Vec<&str>,
    require_tags: Vec<&str>,
) -> apns_wiring::ApnsListenEnv {
    apns_wiring::ApnsListenEnv {
        listen: "127.0.0.1:18445".parse().expect("valid loopback addr"),
        require_users: require_users.into_iter().map(str::to_string).collect(),
        require_tags: require_tags.into_iter().map(str::to_string).collect(),
    }
}

fn direct_bind_with_tag_nodes(
    require_users: Vec<&str>,
    require_tags: Vec<&str>,
    tag_nodes: Vec<(&str, &str)>,
) -> ap_core::config::DirectBind {
    ap_core::config::DirectBind {
        enabled: true,
        mode: Some(ap_core::config::DirectBindMode::Dual),
        listen: Some("100.64.0.1:8444".parse().expect("valid tailnet addr")),
        cert_dir: Some("/nonexistent/certs".to_string()),
        whois_mode: Some(ap_core::config::DirectWhoIsMode::Enforce),
        require_users: require_users.into_iter().map(str::to_string).collect(),
        require_tags: require_tags.into_iter().map(str::to_string).collect(),
        require_tag_nodes: tag_nodes
            .into_iter()
            .map(|(tag, node_id)| ap_core::config::TagNodeBinding {
                tag: tag.to_string(),
                node_id: node_id.to_string(),
                ip: None,
            })
            .collect(),
        public_authority: None,
        tls_handshake_secs: 5,
    }
}

#[test]
fn apns_policy_warns_and_inherits_when_tag_nodes_and_legacy_allowlist_set() {
    let apns_listen = apns_listen_env(vec![], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(
        vec!["user@example.test"],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), true);
    assert_eq!(
        decision,
        ApnsPolicyResolution::InheritLive {
            warning: Some(
                "auth-proxy: warning: direct_bind.require_tag_nodes is enforced on [direct_bind] only and is not inherited by the APNs listener"
            ),
            message: "auth-proxy: APNs listener inheriting live [direct_bind] allowlist (reloads without restart)",
        }
    );
}

#[test]
fn apns_policy_rejects_tag_nodes_only_config_with_exit_code_2() {
    let apns_listen = apns_listen_env(vec![], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(
        vec![],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener does not inherit direct_bind.require_tag_nodes; set SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS explicitly",
            exit_code: 2,
        }
    );
}

#[test]
fn apns_policy_inherits_without_warning_when_no_tag_nodes() {
    let apns_listen = apns_listen_env(vec![], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(vec!["user@example.test"], vec![], vec![]);

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), true);
    assert_eq!(
        decision,
        ApnsPolicyResolution::InheritLive {
            warning: None,
            message: "auth-proxy: APNs listener inheriting live [direct_bind] allowlist (reloads without restart)",
        }
    );
}

#[test]
fn apns_policy_static_override_when_explicit_env_set() {
    let apns_listen = apns_listen_env(vec!["user@example.test"], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(
        vec![],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );
}

#[test]
fn apns_policy_rejects_missing_allowlist_with_exit_code_2() {
    let apns_listen = apns_listen_env(vec![], vec![]);

    let decision = resolve_apns_policy_mode(&apns_listen, None, false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener requires SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS (or non-empty enabled [direct_bind] allowlist)",
            exit_code: 2,
        }
    );
}

#[test]
fn apns_policy_static_override_when_only_require_tags_env_set() {
    let apns_listen = apns_listen_env(vec![], vec!["tag:example-apns"]);
    let direct_cfg = direct_bind_with_tag_nodes(
        vec![],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );
}

#[test]
fn apns_policy_override_suppresses_warning_with_legacy_allowlist_and_tag_nodes() {
    let apns_listen = apns_listen_env(vec!["user@example.test"], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(
        vec!["user@example.test"],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), true);
    assert_eq!(
        decision,
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );
}

#[test]
fn apns_policy_override_without_direct_bind_does_not_reject() {
    let apns_listen = apns_listen_env(vec![], vec!["tag:example-apns"]);

    let decision = resolve_apns_policy_mode(&apns_listen, None, false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );
}

#[test]
fn apns_policy_rejects_empty_direct_bind_as_missing_allowlist() {
    let apns_listen = apns_listen_env(vec![], vec![]);
    let direct_cfg = direct_bind_with_tag_nodes(vec![], vec![], vec![]);

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), false);
    assert_eq!(
        decision,
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener requires SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS (or non-empty enabled [direct_bind] allowlist)",
            exit_code: 2,
        }
    );
}

#[test]
fn apns_policy_ignores_disabled_direct_bind_with_tag_nodes() {
    let apns_listen = apns_listen_env(vec![], vec![]);
    let mut direct_cfg = direct_bind_with_tag_nodes(
        vec![],
        vec![],
        vec![("tag:example-device", "node-example-1")],
    );
    direct_cfg.enabled = false;

    let decision = resolve_apns_policy_mode(&apns_listen, Some(&direct_cfg), true);
    assert_eq!(
        decision,
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener requires SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS (or non-empty enabled [direct_bind] allowlist)",
            exit_code: 2,
        }
    );
}

#[tokio::test]
async fn apns_policy_composition_rejects_tag_nodes_only_policy_with_exit_code_2() {
    let scratch = Scratch::new("apns-tag-nodes-only");
    let policy_path = scratch.path().join("policy.toml");
    let key = "0".repeat(64);
    let policy_text = format!(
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
cert_dir = "/nonexistent/certs"
whois_mode = "enforce"
require_users = []
require_tags = []

[[direct_bind.require_tag_nodes]]
tag = "tag:example-device"
node_id = "node-example-1"

[[identity]]
name = "muse-pilot"
caller_key_sha256 = "{key}"

[[route]]
name = "discord"
host = "discord.example.test"
port = 443
mode = "passthrough"

[[grant]]
identity = "muse-pilot"
route = "discord"
methods = ["GET"]
paths = ["/api/"]
"#
    );
    std::fs::write(&policy_path, &policy_text).expect("write policy");
    let cfg = ap_core::config::load(&policy_text).expect("load policy");
    let direct_cfg = cfg.direct_bind.clone();
    let app = crate::passthrough::PtApp::new(
        policy_path,
        cfg,
        &policy_text,
        crate::audit_sink::AuditSink::new(Box::new(std::io::sink())),
        reqwest::Client::new(),
    );
    let policy_src = app.direct_bind_policy_source();
    let inherited = policy_src();
    assert!(
        inherited.is_none(),
        "tag-nodes-only [direct_bind] must not produce an inheritable APNs policy"
    );

    let apns_listen = apns_listen_env(vec![], vec![]);
    let decision = resolve_apns_policy_mode(&apns_listen, direct_cfg.as_ref(), inherited.is_some());
    assert_eq!(
        decision,
        ApnsPolicyResolution::Reject {
            error: "auth-proxy: APNs listener does not inherit direct_bind.require_tag_nodes; set SENTINEL_APNS_REQUIRE_USERS or SENTINEL_APNS_REQUIRE_TAGS explicitly",
            exit_code: 2,
        }
    );
}

#[test]
fn apns_policy_static_override_emits_loud_banner_only_on_bound_tag_overlap() {
    // Non-overlapping SENTINEL_APNS_REQUIRE_TAGS -> no warning banner.
    let apns_disjoint = apns_listen_env(vec![], vec!["tag:example-apns"]);
    let mut direct_cfg = direct_bind_with_tag_nodes(
        vec![],
        vec![],
        vec![
            ("tag:example-device", "node-example-1"),
            ("tag:example-device", "node-example-2"),
        ],
    );
    direct_cfg.require_tag_nodes[0].ip = Some("100.64.0.10".parse().unwrap());

    let disjoint = resolve_apns_policy_mode(&apns_disjoint, Some(&direct_cfg), false);
    assert_eq!(
        disjoint,
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );

    // Overlapping tag with mixed case & whitespace -> loud WARN banner listing tag & bound nodes,
    // and startup is NOT blocked (still StaticOverride, never Reject).
    let apns_overlap = apns_listen_env(vec![], vec!["  TAG:Example-Device  ", "tag:other"]);
    let overlap = resolve_apns_policy_mode(&apns_overlap, Some(&direct_cfg), false);
    match overlap {
        ApnsPolicyResolution::StaticOverride { warning, message } => {
            assert_eq!(
                message,
                "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)"
            );
            let banner = warning.expect("overlapping bound tag must emit loud startup banner");
            assert!(
                banner.contains("WARNING"),
                "banner must be loud WARN: {banner}"
            );
            assert!(
                banner.contains("tag:example-device"),
                "banner must list tag: {banner}"
            );
            assert!(
                banner.contains("node-example-1 (100.64.0.10)"),
                "banner must list bound node + ip: {banner}"
            );
            assert!(
                banner.contains("node-example-2"),
                "banner must list second bound node: {banner}"
            );
            assert!(
                banner.contains("source=env"),
                "banner must note source=env: {banner}"
            );
            assert!(
                !banner.contains("tag:other"),
                "banner must not list non-bound tag: {banner}"
            );
        }
        other => panic!("expected StaticOverride with banner, got {other:?}"),
    }

    // Missing `tag:` prefix does NOT match `tag:example-device` (same normalization as BindingPolicy).
    let apns_no_prefix = apns_listen_env(vec![], vec!["example-device"]);
    assert_eq!(
        resolve_apns_policy_mode(&apns_no_prefix, Some(&direct_cfg), false),
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );

    // Disabled [direct_bind] with overlapping require_tag_nodes -> inert, no warning.
    direct_cfg.enabled = false;
    assert_eq!(
        resolve_apns_policy_mode(&apns_overlap, Some(&direct_cfg), false),
        ApnsPolicyResolution::StaticOverride {
            warning: None,
            message: "auth-proxy: APNs listener using static SENTINEL_APNS_REQUIRE_USERS / SENTINEL_APNS_REQUIRE_TAGS allowlist snapshot (restart required after allowlist changes)",
        }
    );
}
