# Direct-Bind Migration Runbook

- **Issues:** `Refs #111`, `Refs #107`
- **Prerequisite:** PR `#115` (`#110`, passthrough `[direct_bind]` mode) must be merged and deployed before executing the dual-listener steps below.
- **Canonical policy example:** [`deploy/muse/pilot-policy.example.toml`](../../deploy/muse/pilot-policy.example.toml) (single source of truth for the `[direct_bind]` TOML block).
- **Approval plane decision:** See [`docs/design/direct-bind-approval-plane.md`](../design/direct-bind-approval-plane.md) (explicit, time-bounded exception keeping `[approval]` on loopback + `tailscale serve` during migration, with sunset rule; self-connect permitted on approval plane only with an approval-specific allowlist once Option (a) lands).

All host names, IP addresses, and allowlist entries below are placeholders. Do not commit real tailnet names, addresses, or key hashes.

## 1. Prerequisites

Before enabling `[direct_bind]`:

1. Confirm the binary includes direct-bind support from PR `#115` (`#110`).
2. Confirm the gate host's tailnet IPv4 address (`100.64.0.0/10`) and `SelfIdentity` (`StableID`) via Tailscale.
3. Create `cert_dir` owned by the `auth-proxy` service user (mode `0700`) so `oab-tailnet-identity` (`tls-cert`) can store and renew TLS certificates for the gate's MagicDNS hostname.
4. Determine the exact caller peer allowlist (`require_users` and/or `require_tags`; no blank entries). Tagged nodes resolve with `user = None`, so match tagged caller nodes via `require_tags`.
5. **Tailscale ACL pre-flight (L3/L4 only):** Confirm Tailscale ACLs allow the caller host(s) to reach the gate host's direct-bind **IP and port** (e.g., `:8444`), and confirm caller hosts **cannot** reach the approval listener's host/port. (Tailscale ACLs enforce host/port boundaries, **not** HTTP paths.)
6. **Pre-`dual` blocker — `public_authority` exact-match constraint:** `canon::check_origin_form` compares the incoming `Host` header for an **exact match** against the single-value `[passthrough].public_authority` string. Under current `main` / PR `#115`, `:443` (legacy `tailscale serve`, `Host: <public-host>`) and `:8444` (direct-bind, `Host: <public-host>:8444`) **cannot both succeed simultaneously** with a single `public_authority` value — requests to the non-matching authority fail with `400 host_rejected`. Before running `mode = "dual"` across `:443` and `:8444`:
   - **Required blocker:** land multi-value or port-aware `public_authority` support (allowing both `<public-host>` and `<public-host>:8444`), **or**
   - **Alternative (coordinated port cutover):** bind direct-bind on `:443` after `tailscale serve` releases `:443` so `Host: <public-host>` stays unchanged. Note: if the approval plane is still on Option (b) (`tailscale serve` on the same MagicDNS host's `:443`), releasing `:443` for direct-bind requires moving the approval/view `tailscale serve` front to a separate port or hostname first.
7. **Pending-hold drain rule:** Restarting `auth-proxy` clears the in-memory `HoldTable` (callers receive `503 shutdown` and pending holds are lost). Before any config restart, verify there are zero active pending holds (`GET /pending` or Telegram notifications).

## 2. Dual-Listener Transition

PR `#115` supports running the legacy loopback listener and the direct-bind tailnet TLS listener **in the same process**, sharing the same `Arc<PtApp>`, `HoldTable`, policy snapshot, audit sink, and shutdown permits.

> **Blocker for `:443` + `:8444` simultaneously:** Because `canon::check_origin_form` enforces an exact match against single-value `[passthrough].public_authority`, running legacy `tailscale serve` on `:443` (`Host: <public-host>`) and direct-bind on `:8444` (`Host: <public-host>:8444`) at the same time is **blocked** until multi-value / port-aware `public_authority` support lands (otherwise `:8444` requests return `400 host_rejected`). The steps below assume either that prerequisite is in place or that direct-bind takes `:443` in a coordinated cutover (see Prerequisite 6).

### Step 1: Enable `mode = "dual"`

Keep the legacy `[listen] proxy = "127.0.0.1:8443"` and its `tailscale serve` mapping intact. Copy the `[direct_bind]` block from [`deploy/muse/pilot-policy.example.toml`](../../deploy/muse/pilot-policy.example.toml) and set:

- `mode = "dual"` (instead of `"direct_only"`)

Startup validation rules (fail-closed):
- Passthrough profile only (sidecar profile is rejected).
- `whois_mode` must be `"enforce"` when enabled.
- `listen` must be a tailnet IPv4 address (`100.64.0.0/10`), never wildcard, loopback, LAN, or IPv6.
- `cert_dir` must be non-empty and NUL-free; `tls_handshake_secs` must be in `1..=30`.
- Initial certificate acquisition must succeed and `SelfIdentity` must match `listen.ip()` with a non-empty `StableID`.

Confirm zero active pending holds, restart `auth-proxy`, and verify both listeners are healthy:
- Legacy `tailscale serve` front still answers requests via `127.0.0.1:8443`.
- Direct-bind TLS listener answers on `https://<public-host>:8444` (with valid caller key **and** allowlisted remote tailnet peer).
- Self-connect from the gate host itself to `https://<public-host>:8444` is refused (`StableID == Self`) before reaching policy/classification/hold.

### Step 2: Cut over connectors one host at a time

For each caller host:

1. Point the connector's base URL from the legacy `tailscale serve` URL (`https://<public-host>/...`) to the direct-bind listener (`https://<public-host>:8444/...`), keeping the same caller key (`X-AP-Caller-Key` header or `/ap/<key>/` prefix).
2. Confirm requests succeed and audit records include the `peer` object (`ip`, `port`, `node_id`, `tags`, `user` — `null` for tagged nodes) and caller-key identity, **never** the raw key.
3. Confirm a non-allowlisted tailnet node presenting a valid caller key is refused before reaching policy/hold.

### Step 3: Drain legacy traffic, remove legacy `tailscale serve` mapping, and switch to `mode = "direct_only"`

Once all caller hosts are cut over and verified:

1. Confirm zero requests are still arriving via the legacy loopback front (no new passthrough audit records missing the `peer` object).
2. Remove **only** the `tailscale serve` mapping forwarding to `127.0.0.1:8443`. Do **not** run a global reset (`tailscale serve reset`) if the approval/view listener still depends on its own `tailscale serve` mapping under the Option (b) exception.
3. Wait for any in-flight legacy requests to finish and verify zero active pending holds.
4. Change `mode = "direct_only"` in `[direct_bind]` (matching [`deploy/muse/pilot-policy.example.toml`](../../deploy/muse/pilot-policy.example.toml)).
5. Restart `auth-proxy`. In `direct_only` mode, the loopback listener serves `/healthz` **only** and holds no reference to `PtApp`, policy, classifier, credentials, or the hold table.

## 3. Telegram Notification URL Continuity

Approval links already sent to Telegram **must remain decidable** after cutover so no pending hold is stranded.

How URLs are constructed (`crates/ap-proxy/src/passthrough/hold_path.rs`):
- With `buttons = false`: `{approval_url_base}/pending/{id}`
- With `buttons = true`: `{view_base_url}/view/{token}`

Continuity rules during cutover:
1. **Keep the same MagicDNS hostname, TLS scheme, and port** in `[approval].public_base_url`, `[notify].approval_url_base`, and (when `buttons = true`) `[notify].view_base_url`. Do not change these URLs during a passthrough cutover.
2. **During `mode = "dual"`**, both the legacy and direct-bind passthrough listeners share the exact same `HoldTable` and approval listener, so a hold created via the legacy front remains decidable via its existing Telegram link after the caller host cuts over to direct-bind (with no `auth-proxy` restart).
3. **Do not remove or re-point the approval/view `tailscale serve` mapping** while any hold created before the change is still `Pending` (maximum hold window: `hold_secs` / `async_hold_secs`, up to 600 s).
4. **Rehearsal check (acceptance criterion):** On a test deployment running `mode = "dual"`, create a hold via the legacy front, cut over the caller connector to the direct-bind listener (without restarting `auth-proxy`), and verify the pre-cutover Telegram link (or button) still loads and decides that exact hold.

## 4. Rollback

1. **Connector-only rollback (no restart, preserves pending holds):** While in `mode = "dual"`, re-point the affected caller connector(s) back to the legacy `tailscale serve` URL (`https://<public-host>/...`). In-memory pending holds are unaffected.
2. **Listener rollback (from `direct_only`):**
   - Set `[direct_bind] mode = "dual"` (or `enabled = false` to revert fully to legacy loopback).
   - Restore the passthrough `tailscale serve` mapping:
     ```
     tailscale serve --bg --https=443 http://127.0.0.1:8443
     ```
   - Restart `auth-proxy`. **Note:** restarting `auth-proxy` **clears** any in-memory pending holds.
3. **Approval/view rollback:** If the approval/view `tailscale serve` mapping was modified, restore its mapping to `[approval].listen` (including `/view/` when `buttons = true`) and keep `approval_url_base` / `view_base_url` unchanged.

## 5. Residual Risks (from `#107` Owner Ruling)

These residual risks apply to direct-bind deployments and are explicitly accepted rather than left implicit:

1. **Node-granularity of WhoIs:** Remote-node process granularity — WhoIs identifies the tailnet node, user, or tag, **not** an individual process on that remote node. Any process on an allowlisted remote node can satisfy the transport-layer identity check (though the application-layer caller key is still required).
2. **root / `tailscaled` / control-plane TCB:** Root on the gate host, the local `tailscaled` daemon, and the Tailscale control plane are all inside the trusted computing base. Compromise of any of them can forge or tamper with peer identity, certificates, or ACLs.
3. **WhoIs cache staleness:** Cached WhoIs lookups introduce a staleness window during which a revoked node, reassigned IP, or changed tag/user may remain accepted until the cache entry expires or is invalidated.
4. **Linux weak-host ingress note:** Under Linux's default weak-host networking model, packets addressed to the gate's tailnet IPv4 address may be accepted if routed onto another interface unless host firewall / `rp_filter` / interface binding rules prevent non-tailnet ingress. Operators must verify that the direct-bind port is reachable only via the tailnet interface and never exposed on LAN or public interfaces.
