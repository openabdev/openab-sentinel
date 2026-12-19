# `oab-tailnet-identity`

Shared, minimal-dependency crate for first-hand Tailscale peer identity resolution, bounded
coalesced WhoIs caching, self-peer denial, binding decisions, and untrusted proxy/identity
header stripping.

Default features depend only on `serde_json` — **zero** TLS/`rustls` dependencies and **zero**
coupling to Sentinel internals (`ap-core`, `ap-proxy`).

## Cross-Repo Consumption Model

This crate lives in `openabdev/openab-sentinel` initially under `crates/oab-tailnet-identity/`
so it can be validated alongside Sentinel's existing CI and workspace.

- **Initial reuse**: external consumers (such as `openabdev/openab-computer`) depend on this
  crate via a Cargo `git` dependency pinned to a specific commit SHA:
  ```toml
  oab-tailnet-identity = { git = "https://github.com/openabdev/openab-sentinel.git", rev = "<commit-sha>" }
  ```
- **Future extraction**: the crate is kept self-contained (no workspace-internal deps) so it can
  be split cleanly into its own repository later using `git subtree` while preserving history.

## Ownership Split

The following stay in each **consumer** (`ap-core`/`ap-proxy` or `oab-computer`) and are
intentionally **not** part of `oab-tailnet-identity`:

- Environment/config parsing (`Config::from_env`)
- Audit log record formatting and emission (`audit_record`)
- TLS certificate loading/renewal is opt-in behind `--features tls-cert` (see `tls_cert` module below)
- Request-path wiring and enforcement hooks (tracked separately in PR 3)

## Policy Semantics

- `WhoIsMode::Enforce` rejects callers (`(false, reason)`) on any denied condition:
  `"self-peer"`, `"self-identity-unavailable"`, `"invalid-binding"`, `"no-whois"`,
  `"tagged-node-no-user"`, or `"binding-not-matched"`.
- `WhoIsMode::Audit` **never rejects**: it always returns `(true, reason)` where `reason` is
  the exact reason `Enforce` would have produced, allowing callers to log/audit decisions
  without blocking traffic.
- `require_users` and `require_tags` are trimmed, lowercased, and stripped of blank entries in
  both `BindingPolicy::new` and `binding_decision`. Raw struct literals containing only blank
  entries fail closed with `"invalid-binding"` instead of falling through to open
  `"no-binding"`.
- When `deny_self` is `true` and `self_id` is `None` or has neither any IP in `ips` nor a
  non-empty `node_id`, `binding_decision` fails closed with `"self-identity-unavailable"`.
- `IDENTITY_HEADERS_TO_STRIP` and `is_identity_header_to_strip` are aligned with `ap-core`'s
  `default_front_strip_headers()` (`forwarded`, `x-forwarded-*`, `x-real-ip`, `via`, `cf-*`,
  `tailscale-*`).
- `SelfIdentity.ips` holds one or more local node IPs (dual-stack IPv4 + IPv6); `node_id`
  (StableID) matches when peer IPs differ.

## Optional `tls-cert` Feature

Enable TLS certificate lifecycle and renewal explicitly with `--features tls-cert`:

```toml
oab-tailnet-identity = { git = "https://github.com/openabdev/openab-sentinel.git", rev = "<commit-sha>", features = ["tls-cert"] }
```

This adds optional `rustls`, `tokio-rustls`, `rustls-pemfile`, and `libc` dependencies and
exposes `oab_tailnet_identity::tls_cert`:

- `CertConfig`, `CertPaths`, `CertError`, `TlsHolder`
- `fqdn`, `fqdn_from_status`, `valid_fqdn`, `cert_paths`
- `load_pem`, `build_server_config`, `load_server_config`
- `publish_generation`, `issue_or_renew`, `issue_or_renew_with_min_validity` (atomic symlink swap,
  ordered fsync durability chain, `.publish.pending` marker, and exclusive `flock`)
- `renew_once`, `renew_once_with_config`, `spawn_renewal`, `spawn_renewal_with_config`
  (12-hour `RENEW_EVERY`, `MIN_VALIDITY = "720h"`, keeps the live certificate on failure)

Default features (`default = []`) remain strictly zero-`rustls` and depend only on `serde_json`.
