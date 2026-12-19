# Direct-Bind Migration Runbook

- **Issues:** `Refs #111`, `Refs #107`
- **Prerequisite:** PR `#115` (`#110`, passthrough `[direct_bind]` mode) must be merged and deployed before executing the dual-listener steps below.
- **Approval plane decision:** See [`docs/design/direct-bind-approval-plane.md`](../design/direct-bind-approval-plane.md) (explicit, bounded exception keeping `[approval]` on loopback + `tailscale serve` during migration; self-connect allowed on approval plane only).

All host names, IP addresses, and allowlist entries below are placeholders. Do not commit real tailnet names, addresses, or key hashes.

## 1. Prerequisites

Before enabling `[direct_bind]`:

1. Confirm the binary includes direct-bind support from PR `#115` (`#110`).
2. Confirm the gate host's tailnet IPv4 address (`100.64.0.0/10`) and `SelfIdentity` (`StableID`) via Tailscale.
3. Create `cert_dir` owned by the `auth-proxy` service user (mode `0700`) so `oab-tailnet-identity` (`tls-cert`) can store and renew TLS certificates for the gate's MagicDNS hostname.
4. Determine the exact caller peer allowlist (`require_users` and/or `require_tags`; no blank entries). Tagged nodes resolve with `user = None`, so match tagged caller nodes via `require_tags`.
5. Keep `public_authority` aligned with the `Host` header clients send (keep the same MagicDNS hostname where possible for continuity).
6. Note that restarting `auth-proxy` clears the in-memory `HoldTable`. Schedule each config restart when no pending holds require preservation, or resolve pending holds first.

## 2. Dual-Listener Transition (No Flag Day)

PR `#115` supports running the legacy loopback listener and the direct-bind tailnet TLS listener **in the same process**, sharing the same `Arc<PtApp>`, `HoldTable`, policy snapshot, audit sink, and shutdown permits.

### Step 1: Enable `mode = "dual"`

Keep the legacy `[listen] proxy = "127.0.0.1:8443"` and its `tailscale serve` mapping intact, and add `[direct_bind]`:

```toml
[listen]
# Legacy loopback listener (kept active during dual-listener migration).
proxy = "127.0.0.1:8443"

[direct_bind]
enabled = true
mode = "dual"
# Must be the gate host's tailnet IPv4 address (100.64.0.0/10).
listen = "100.x.y.z:8444"
cert_dir = "/var/lib/auth-proxy/certs"
whois_mode = "enforce"
# At least one allowlist constraint (users and/or tags).
require_users = ["<caller-user@example.com>"]
# require_tags = ["tag:muse-caller"]
tls_handshake_secs = 5
```

Validation rules enforced at startup (fail-closed):
- Passthrough profile only (sidecar profile is rejected).
- `whois_mode` must be `"enforce"` when enabled.
- `listen` must be a tailnet IPv4 address (`100.64.0.0/10`), never wildcard, loopback, LAN, or IPv6.
- `cert_dir` must be non-empty and NUL-free; `tls_handshake_secs` must be in `1..=30`.
- Initial certificate acquisition must succeed and `SelfIdentity` must match `listen.ip()` with a non-empty `StableID`.

Restart `auth-proxy` and verify both listeners are healthy:
- Legacy `tailscale serve` front still answers requests via `127.0.0.1:8443`.
- Direct-bind TLS listener answers on `https://<public-host>:8444` (with valid caller key **and** allowlisted remote tailnet peer).
- Self-connect from the gate host itself to `https://<public-host>:8444` is refused (`StableID == Self`) before reaching policy/classification/hold.

### Step 2: Cut over connectors one host at a time

For each caller host:

1. Point the connector's base URL from the legacy `tailscale serve` URL (`https://<public-host>/...`) to the direct-bind listener (`https://<public-host>:8444/...`), keeping the same caller key (`X-AP-Caller-Key` header or `/ap/<key>/` prefix).
2. Confirm requests succeed and audit records include the `peer` object (`ip`, `port`, `node_id`, `tags`, `user` — `null` for tagged nodes) and caller-key identity, **never** the raw key.
3. Confirm a non-allowlisted tailnet node presenting a valid caller key is refused before reaching policy/hold.

### Step 3: Remove legacy `tailscale serve` and switch to `mode = "direct_only"`

Once all caller hosts are cut over and verified:

1. Remove the `tailscale serve` mapping that forwards to `127.0.0.1:8443` (do **not** remove the approval/view `tailscale serve` mapping if the approval plane is still under the Stage 1 exception).
2. Wait for any in-flight legacy requests to drain.
3. Update `[direct_bind]`:

```toml
[direct_bind]
enabled = true
mode = "direct_only"
listen = "100.x.y.z:8444"
cert_dir = "/var/lib/auth-proxy/certs"
whois_mode = "enforce"
require_users = ["<caller-user@example.com>"]
tls_handshake_secs = 5
```

4. Restart `auth-proxy`. In `direct_only` mode, the loopback listener serves `/healthz` **only** and holds no reference to `PtApp`, policy, classifier, credentials, or the hold table.

## 3. Telegram Notification URL Continuity

Approval links already sent to Telegram **must remain decidable** after cutover so no pending hold is stranded.

How URLs are constructed (`crates/ap-proxy/src/passthrough/hold_path.rs`):
- With `buttons = false`: `{approval_url_base}/pending/{id}`
- With `buttons = true`: `{view_base_url}/view/{token}`

Continuity rules during cutover:
1. **Keep the same MagicDNS hostname, TLS scheme, and port** for `approval_url_base` (and `view_base_url` when `buttons = true`). Do not rename or move the approval URL during a passthrough cutover.
2. **During `mode = "dual"`**, both the legacy and direct-bind passthrough listeners share the exact same `HoldTable` and approval listener, so a hold created via the legacy front can be decided via its existing Telegram link after the caller host cuts over to direct-bind.
3. **Do not remove or re-point the approval/view `tailscale serve` mapping** while any hold created before the change is still `Pending` (maximum hold window: `hold_secs` / `async_hold_secs`, up to 600 s).
4. **Rehearsal check (acceptance criterion):** On a test deployment, create a hold before cutover (while on `mode = "dual"`), cut over the caller connector to the direct-bind listener, and verify the pre-cutover Telegram link (or button) still loads and decides that exact hold.

## 4. Rollback

If direct-bind fails during or after cutover:

1. **Connector rollback:** Re-point the affected caller connector(s) back to the legacy `tailscale serve` URL (`https://<public-host>/...`).
2. **Listener rollback (if already in `direct_only`):**
   - Set `[direct_bind] mode = "dual"` (or `enabled = false` to revert fully to legacy loopback).
   - Restore the `tailscale serve` mapping for the passthrough listener:
     ```
     tailscale serve --bg --https=443 http://127.0.0.1:8443
     ```
   - Restart `auth-proxy` (note: restart clears in-memory pending holds).
3. **Approval/view rollback:** If the approval/view `tailscale serve` mapping was modified, restore its mapping to `[approval].listen` (and `/view/` path when `buttons = true`) and keep `approval_url_base` / `view_base_url` unchanged.

## 5. Residual Risks (from `#107` Owner Ruling)

These residual risks apply to direct-bind deployments and are explicitly accepted rather than left implicit:

1. **Node-granularity of WhoIs:** Remote-node process granularity — WhoIs identifies the tailnet node, user, or tag, **not** an individual process on that remote node. Any process on an allowlisted remote node can satisfy the transport-layer identity check (though the application-layer caller key is still required).
2. **root / `tailscaled` / control-plane TCB:** Root on the gate host, the local `tailscaled` daemon, and the Tailscale control plane are all inside the trusted computing base. Compromise of any of them can forge or tamper with peer identity, certificates, or ACLs.
3. **WhoIs cache staleness:** Cached WhoIs lookups introduce a staleness window during which a revoked node, reassigned IP, or changed tag/user may remain accepted until the cache entry expires or is invalidated.
4. **Linux weak-host ingress note:** Under Linux's default weak-host networking model, packets addressed to the gate's tailnet IPv4 address may be accepted if routed onto another interface unless host firewall / `rp_filter` / interface binding rules prevent non-tailnet ingress. Operators must verify that the direct-bind port is reachable only via the tailnet interface and never exposed on LAN or public interfaces.
