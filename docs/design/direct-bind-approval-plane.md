# Approval Plane Under Direct-Bind: Decision Record

- **Issues:** `Refs #111`, `Refs #107`
- **Prerequisite for code changes:** PR `#115` (`#110`, passthrough `[direct_bind]` tailnet TLS listener) must merge before any approval-plane listener code changes are implemented.
- **Status:** Decided (documentation only; no listener code changed in this PR)

## 1. Context

In the `#107` owner ruling (2026-12-19), `openab-sentinel` adopted direct-bind TLS termination with first-hand `oab-tailnet-identity` WhoIs verification for the **passthrough data plane** (implemented in PR `#115`). Condition 5 of that ruling states:

> The approval plane gets the same treatment or an explicit, argued exception recorded in its own issue — it is not silently left on the old shape.

Today, the approval/view listener (`crates/ap-proxy/src/listener/approval.rs`) is a separate plain HTTP/1 accept loop bound to loopback (`[approval].listen`), typically exposed to the tailnet through a `tailscale serve` front. It shares only the `HoldTable` and policy snapshot source with the passthrough listener; it accepts no caller key.

PR `#115` intentionally leaves the approval listener unchanged and scopes `[direct_bind]` to the passthrough data plane only. This document records the evaluation of the two options, the decision for Stage 1 / migration, the self-connect policy for the approval plane, and the exit criteria to reach full direct-bind parity.

## 2. Code Reality (Routes & Controls Today)

| Surface | Route(s) | Auth & Integrity Controls | Code Reference |
|---|---|---|---|
| Standard approval UI/API (`buttons = false`) | `GET /pending`, `GET /pending/<id>`, `POST /pending/<id>/approve`, `POST /pending/<id>/deny` | HTTP Basic auth (single configured user, SHA-256 constant-time compare, fixed 250 ms failure delay); single-use, entry-bound CSRF token on `POST` (1 KiB body cap, 10 s body timeout) | `crates/ap-proxy/src/approval/mod.rs`, `auth.rs`, `csrf.rs` |
| Telegram buttons read-only view (`buttons = true`) | `GET /view/<token>` | **No Basic auth.** The one-time bearer token in the URL path is the only credential while the hold is `Pending` (uniform `404` otherwise). Read-only; approve/deny decisions occur via Telegram long-polling gated by `owner_chat_id`. | `crates/ap-proxy/src/approval/mod.rs:224-230` |
| Listener caps & response hardening | All routes | Max 16 concurrent connections, 10 s header-read timeout, 16 KiB header buffer; six fixed headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`) | `crates/ap-proxy/src/listener/approval.rs`, `approval::harden` |

## 3. Options Evaluated

### Option (a): Direct-bind approval/view plane (TLS + WhoIs + existing Basic auth/CSRF layered)

Move the approval/view listener onto a tailnet IPv4 socket (`100.64.0.0/10`) using the same `oab-tailnet-identity` TLS certificate lifecycle and WhoIs enforcement pipeline as PR `#115`, keeping Basic auth + CSRF (and the existing listener caps and response headers) layered underneath.

- **Pros:** Removes the `tailscale serve` intermediary and loopback exposure completely; eliminates delegated front trust; enables per-peer audit attribution on `/pending*` and `/view/*`; restricts bearer-token `/view/<token>` access to allowlisted tailnet users/tags instead of any node able to reach the front.
- **Cons:** Cannot land until PR `#115` merges and is proven in a live migration; requires a separate certificate/port or multiplexed listener design plus coordinating Telegram URL continuity for already-sent approval links.

### Option (b): Explicit, argued exception (loopback + `tailscale serve` during Stage 1 / migration)

Keep the approval/view listener on loopback behind `tailscale serve` temporarily while the passthrough data plane migrates onto direct-bind via PR `#115`.

- **Threat model:**
  - *Remote tailnet attacker:* Must traverse `tailscale serve` (governed by tailnet ACLs). For `/pending*`, must also defeat HTTP Basic auth (constant-time SHA-256, 250 ms delay per attempt) and obtain a per-page, single-use CSRF token bound to a live `Pending` entry.
  - *Same-host unprivileged process:* Can reach loopback `[approval].listen` directly. It cannot obtain grants (no caller key is accepted) and cannot approve/deny holds without Basic auth credentials and a CSRF token, though it can exercise the HTTP/1 parser and trigger the 250 ms auth-delay path (capped at 16 connections).
  - *Buttons-mode `/view/<token>` (explicit exception sentence):* When `[notify] buttons = true`, `GET /view/<token>` has **no Basic auth** (`crates/ap-proxy/src/approval/mod.rs:224-230`): its bearer token is the sole application-layer credential while the hold is `Pending`, so under Option (b) any tailnet node (or local process) that obtains the token and can reach the approval listener/front can read the decoded request content until the hold ends.
- **Compensating controls (during the exception window):**
  - Tailnet ACLs restrict the `tailscale serve` approval host/path strictly to approver devices (separate hostname/port from the Muse passthrough caller path). Never use Funnel.
  - Strong random approver password stored as `password_sha256` (constant-time comparison + 250 ms failure delay).
  - Single-use, entry-bound CSRF tokens on every `POST /pending/<id>/approve|deny`.
  - Read-only `/view/<token>` returns the same generic `404` for unknown or ended holds and exposes no approve/deny action.
  - Hardened response headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`).
  - Strict listener limits (16 connections, 10 s header-read, 16 KiB header buffer, 1 KiB POST body).
- **Residual risk during the exception window:**
  - Same-host processes can reach the loopback approval socket without WhoIs checks.
  - Delegated front trust persists on the approval plane (no first-hand tailnet peer identity recorded in approval audit logs).
  - In `buttons = true` mode, `/view/<token>` relies solely on the bearer token and tailnet ACLs (not gate-enforced WhoIs).

## 4. Recommendation

**Adopt Option (b) as a bounded, explicit exception for Stage 1 / initial direct-bind migration, with Option (a) as the target state after PR `#115` merges.**

Rationale:
1. It aligns cleanly with PR `#115`'s Scope OUT without blocking passthrough direct-bind rollout.
2. It explicitly records the threat model, compensating controls, and residual risk rather than silently leaving the approval plane on loopback.
3. Because buttons-mode `GET /view/<token>` has **no Basic auth**, Option (b) is **not** a permanent end state for buttons-mode deployments; moving to Option (a) is required to enforce gate-level WhoIs allowlisting on `/view/<token>` and remove the loopback intermediary.

### Exit criteria to move from Option (b) to Option (a)
1. PR `#115` (`#110`) is merged to `main`.
2. Direct-bind migration runbook (`docs/runbooks/direct-bind-migration.md`) is rehearsed on a test deployment.
3. A follow-up implementation PR adds direct-bind TLS + WhoIs listener support for `[approval]` (preserving Basic auth, CSRF, and hardened headers, and reusing `oab-tailnet-identity` + `RawHeadGate`).

## 5. Self-Connect Policy for the Approval Plane

The `#107` mandatory `deny_self = true` rule (`Node.StableID == Self` refused) was explicitly scoped to the **passthrough data plane**, where preventing a compromised local process from impersonating a remote caller node to reach upstream APIs is critical.

**Decision for the approval plane: Permit same-node self-connect (`deny_self = false` on the approval/view listener).**

Justification:
- **Operational necessity:** An operator or recovery CLI running directly on the gate host (e.g., via SSH during an incident or when a remote approver device is unavailable) needs to reach `/pending` and decide holds without bouncing through a second tailnet host.
- **Bounded risk:** The approval host is already inside the gate's TCB (root / `tailscaled`). Unlike the passthrough data plane, the approval listener does not forward caller-supplied payloads to upstream APIs with caller keys.
- **Layered controls remain mandatory:** State-changing `POST /pending/<id>/approve|deny` requests from the gate host still require valid HTTP Basic auth and a single-use, entry-bound CSRF token. In `buttons = true` mode, `/view/<token>` is read-only and requires a live bearer token; approve/deny actions still go through Telegram long-polling gated by `owner_chat_id`.
- **Implementation note (post-`#115`):** When Option (a) is implemented, the approval listener must use an explicit approval-specific self-connect setting (`deny_self = false`) and must **never** weaken the passthrough data plane's mandatory `deny_self = true`.

## 6. Related Documents

- Migration runbook (dual-listener, URL continuity, rollback, `#107` residual risks): [`docs/runbooks/direct-bind-migration.md`](../runbooks/direct-bind-migration.md)
- Stage 1 runbook: [`docs/runbooks/muse-stage1.md`](../runbooks/muse-stage1.md)
- Raw-head gate prerequisite: [`docs/design/direct-bind-raw-head-gate.md`](direct-bind-raw-head-gate.md)
- Parent design record: `openabdev/openab-sentinel#107`
