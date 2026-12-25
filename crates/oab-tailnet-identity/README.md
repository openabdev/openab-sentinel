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
  both `BindingPolicy::new` and `binding_decision`. `has_invalid_binding` is private
  (construction-only via `BindingPolicy::new`, readable via
  `BindingPolicy::has_invalid_binding()`) so external callers cannot construct inconsistent
  flag/vector combinations. Inputs (or post-construction mutations) containing only blank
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

This adds optional `rustls`, `rustls-pemfile`, and `libc` dependencies (Unix-only: uses
`std::os::unix` mode bits, symlinks, and `libc::flock`) and
exposes `oab_tailnet_identity::tls_cert`:

- `CertConfig`, `CertPaths`, `CertError`, `TlsHolder`
- `fqdn`, `fqdn_from_status`, `valid_fqdn`, `cert_paths`
- `load_pem`, `build_server_config`, `load_server_config`
- `publish_generation`, `issue_or_renew`, `issue_or_renew_with_min_validity` (atomic symlink swap,
  ordered fsync durability chain, `.publish.pending` marker, and exclusive `flock`)
- `renew_once`, `renew_once_with_config`, `spawn_renewal`, `spawn_renewal_with_config`
  (12-hour `RENEW_EVERY`, `MIN_VALIDITY = "720h"`, `DEFAULT_RENEW_BEFORE = 30 days`, re-resolves
  `Self.DNSName` on each renewal so Tailscale machine renames take effect automatically, skips
  invoking `tailscale cert` when a valid matching on-disk pair has more than `DEFAULT_RENEW_BEFORE`
  (or configured `min_validity`) remaining, and fails closed without loading an expired or invalid
  certificate into an empty `TlsHolder` if renewal fails)

Default features (`default = []`) remain strictly zero-`rustls` and depend only on `serde_json`.

**Design notes (`tls-cert`)**:
- `tls-cert` is **Unix-only** because generation staging relies on `std::os::unix` permissions,
  symlinks, and `libc::flock`.
- `spawn_renewal` / `spawn_renewal_with_config` are kept as a small `std::thread` loop so
  `ap-proxy` (#110) and `oab-computer` can share the renewal loop without pulling any async
  runtime (`tokio`) into `oab-tailnet-identity`. Callers that prefer their own scheduler/logging
  can call `renew_once_with_config` directly.

### Certificate Lifecycle (Unprivileged Daemon + Host-Side Timer)

Before invoking `tailscale cert`, `renew_once_with_config` inspects the existing certificate pair
in `cert_dir` for the resolved hostname:

- **Valid beyond safety margin** (`not_before <= now < not_after` and remaining validity strictly
  greater than `min_validity`, defaulting to `DEFAULT_RENEW_BEFORE` = 30 days to match
  `MIN_VALIDITY = "720h"`): installs the verified pair into `TlsHolder` (overwriting any prior
  entry so timer-rotated certificates take effect without restarting), **skips** invoking
  `tailscale cert`, and returns `Ok(false)`. Only integer `h`/`m`/`s` durations are supported for
  `min_validity` (e.g., `"720h"`, `"1h30m"`, `"60s"`); unrecognized values log a warning to stderr
  and fall back to `DEFAULT_RENEW_BEFORE`.
- **Expiring soon** (not expired, remaining validity `<=` safety margin): refreshes `TlsHolder`
  with the verified on-disk pair (keeping it available without an empty gap) and invokes
  `tailscale cert`.
- **Missing, unparseable, not yet valid, or expired**: invokes `tailscale cert` without loading
  the invalid/expired pair into an empty `TlsHolder`; if renewal fails, returns `Err` (fail-closed).

Because valid pre-populated certificates bypass `tailscale cert`, the service daemon no longer
needs Tailscale operator privileges at startup. Host-side certificate issuance and rotation belong
to a periodic operator-privileged `systemd` timer that writes fresh certificates into `cert_dir`
(with service-readable permissions) well before the 30-day safety margin is reached.

**Failure mode if the host-side renewal timer stops**: the daemon continues serving the valid
on-disk certificate with zero `tailscale cert` calls until remaining validity drops to or below
the safety margin (30 days by default). Once inside the margin, each renewal cycle calls
`tailscale cert`, which fails without operator privileges and logs the error clearly via
`spawn_renewal_with_config` while keeping the still-valid certificate loaded. After the
certificate expires, renewal continues failing closed and a restart refuses to load the expired
certificate into an empty `TlsHolder`.
