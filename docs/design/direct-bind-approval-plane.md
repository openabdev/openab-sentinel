# Approval Plane Under Direct-Bind: Decision Record

- **Issues:** `Refs #111`, `Refs #107`
- **Prerequisite for code changes:** PR `#115` (`#110`, passthrough `[direct_bind]` tailnet TLS listener) must merge before any approval-plane listener code changes are implemented.
- **Status:** Decided (documentation only; no listener code changed in this PR)

## 1. Context

In the `#107` owner ruling (2026-12-19), `openab-sentinel` adopted direct-bind TLS termination with first-hand `oab-tailnet-identity` WhoIs verification for the **passthrough data plane** (implemented in PR `#115`). Condition 5 of that ruling states:

> The approval plane gets the same treatment or an explicit, argued exception recorded in its own issue — it is not silently left on the old shape.

Today, the approval/view listener (`crates/ap-proxy/src/listener/approval.rs`) is a separate plain HTTP/1 accept loop bound to loopback (`[approval].listen`), typically exposed to the tailnet through a `tailscale serve` front. It shares only the `HoldTable` and policy snapshot source with the passthrough listener; it accepts no caller key.

PR `#115` intentionally leaves the approval listener unchanged and scopes `[direct_bind]` to the passthrough data plane only. This document records the evaluation of both options, the bounded exception for Stage 1 / migration with an explicit sunset rule, the buttons-mode bearer-link risk analysis, the approval-plane self-connect policy, and the open design choices for Option (a).

## 2. Code Reality (Routes & Controls Today)

| Surface | Route(s) | Auth & Integrity Controls | Code Reference |
|---|---|---|---|
| Standard approval UI/API (`buttons = false`) | `GET /pending`, `GET /pending/<id>`, `POST /pending/<id>/approve`, `POST /pending/<id>/deny` | HTTP Basic auth (single configured user, SHA-256 constant-time compare, fixed 250 ms failure delay); single-use, entry-bound CSRF token on `POST` (defends against cross-site browser requests only, 1 KiB body cap, 10 s body timeout) | `crates/ap-proxy/src/approval/mod.rs`, `auth.rs`, `csrf.rs` |
| Telegram buttons read-only view (`buttons = true`) | `GET /view/<token>` | **No Basic auth.** The one-time bearer token in the URL path is the only credential while the hold is `Pending` (uniform `404` otherwise). Read-only; approve/deny decisions occur via Telegram long-polling gated by `owner_chat_id`. | `crates/ap-proxy/src/approval/mod.rs:224-230` |
| Listener caps & response hardening | All routes | Max 16 concurrent connections, 10 s header-read timeout, 16 KiB header buffer; six fixed headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`) | `crates/ap-proxy/src/listener/approval.rs`, `approval::harden` |

## 3. Options Evaluated

### Option (a): Direct-bind approval/view plane (TLS + WhoIs + existing Basic auth/CSRF layered)

Move the approval/view listener onto a tailnet IPv4 socket (`100.64.0.0/10`) using the same `oab-tailnet-identity` TLS certificate lifecycle and WhoIs enforcement pipeline as PR `#115`, keeping Basic auth + CSRF (and the existing listener caps and response headers) layered underneath and enforcing an **approval-specific peer allowlist**.

- **Pros:** Removes the `tailscale serve` intermediary and loopback exposure completely; eliminates delegated front trust; enables per-peer audit attribution on `/pending*` and `/view/*`; enforces gate-level WhoIs allowlisting on bearer-token `/view/<token>` requests instead of relying on tailnet host/port ACLs alone.
- **Cons:** Cannot land until PR `#115` merges and is proven in a live migration; several design choices remain open (see Section 7).

### Option (b): Explicit, argued exception (loopback + `tailscale serve` during Stage 1 / migration)

Keep the approval/view listener on loopback behind `tailscale serve` temporarily while the passthrough data plane migrates onto direct-bind via PR `#115`.

- **Threat model:**
  - *Remote tailnet attacker:* Must be permitted by Tailscale ACLs to reach the approval listener's **host/IP and port** (Tailscale ACLs enforce L3/L4 host/port boundaries, **not** HTTP paths). For `/pending*`, the attacker must also defeat HTTP Basic auth (constant-time SHA-256, 250 ms delay per attempt) and obtain a per-page, single-use CSRF token bound to a live `Pending` entry.
  - *Same-host unprivileged process:* Can reach loopback `[approval].listen` directly. It cannot obtain grants (no caller key is accepted) and cannot approve/deny holds without HTTP Basic auth credentials, though it can exercise the HTTP/1 parser and trigger the 250 ms auth-delay path (capped at 16 connections). Note: CSRF is **not** a barrier against a direct local HTTP client that already has Basic auth credentials.
  - *Buttons-mode `/view/<token>`:* Has **no Basic auth**; see Section 4 for the full bearer-link risk analysis.
- **Compensating controls (during the exception window):**
  - Tailscale ACLs restrict which tailnet peers can reach the approval listener's **host/IP and port**, keeping it on a **separate port/listener** from the Muse passthrough caller listener. (Tailscale ACLs do **not** filter HTTP paths; URL path mapping such as `/view/` vs `/pending/` is performed solely by the HTTP front or router.) Never use Funnel.
  - Strong random approver password stored as `password_sha256` (constant-time comparison + 250 ms failure delay).
  - Single-use, entry-bound CSRF tokens on every `POST /pending/<id>/approve|deny` (protects browser approvers against cross-site request forgery).
  - Read-only `/view/<token>` returns the same generic `404` for unknown or ended holds and exposes no approve/deny action.
  - Hardened response headers (`CSP`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, `Pragma: no-cache`, `X-Content-Type-Options: nosniff`).
  - Strict listener limits (16 connections, 10 s header-read, 16 KiB header buffer, 1 KiB POST body).
- **Residual risk during the exception window:**
  - Same-host processes can reach the loopback approval socket without WhoIs checks.
  - Delegated front trust persists on the approval plane (no first-hand tailnet peer identity recorded in approval audit logs).
  - In `buttons = true` mode, `/view/<token>` relies solely on the bearer token and L3/L4 tailnet ACLs (not gate-enforced WhoIs).

## 4. Buttons-Mode `/view/<token>` Bearer-Link Risk

When `[notify] buttons = true`, `GET /view/<token>` is served **without HTTP Basic auth** (`crates/ap-proxy/src/approval/mod.rs:224-230`). The one-time token in the URL path is the **only** application-layer credential while the hold is `Pending`.

Key risks under Option (b):
- **Broad bearer exposure:** Any tailnet node permitted by L3/L4 ACLs to reach the `tailscale serve` host/port (or any local process able to reach loopback `[approval].listen`) that obtains the token can read the decoded request content while the hold is `Pending`.
- **URL-path leakage surface:** Because the token travels in the URL path (`/view/<token>`), it can be recorded in front/proxy access logs, browser history, Telegram client link-preview fetches or caches, or copy-pasted screenshots/transcripts.
- **No gate-level peer attribution:** Without WhoIs enforcement on the approval listener, the gate cannot restrict `/view/<token>` to specific allowlisted tailnet users/tags or log which peer read the link.

Current mitigations (why it is temporarily bounded, not permanent):
- `/view/<token>` is strictly read-only (approve/deny decisions happen via Telegram long-polling gated by `owner_chat_id`).
- Tokens are live only while the hold is `Pending` (uniform `404` for unknown or ended holds).
- Responses include `Referrer-Policy: no-referrer` and `Cache-Control: no-store`.

**Why the sunset rule matters:** Option (b) is **not** an acceptable permanent end state when `buttons = true`. Moving to Option (a) adds gate-enforced WhoIs allowlisting on top of the bearer token and eliminates loopback exposure.

## 5. Recommendation & Concrete Sunset Rule

**Adopt Option (b) as a time-bounded, explicit exception for Stage 1 / initial direct-bind migration, with Option (a) as the required target state after PR `#115` merges.**

### Sunset Rule for Option (b)

- **Trigger:** Merging of PR `#115` (`#110`) to `main` starts the sunset clock.
- **Deadline:** Option (b) expires **14 calendar days** after PR `#115` merges, or **before any non-pilot / multi-operator / Stage 2 production expansion**, whichever occurs first.
- **Overdue action (mandatory if Option (a) has not landed by the deadline):**
  1. Disable `[notify] buttons = true` (removing the unauthenticated `/view/<token>` bearer route) until Option (a) lands.
  2. Any review of new deployments or Stage 2 PRs relying on this exception **fails review** unless a maintainer records a dated, time-boxed renewal directly on `#111`.
  3. Implementing Option (a) becomes a blocking prerequisite for further Stage 2 changes.

### Exit criteria to retire Option (b)
1. PR `#115` (`#110`) is merged to `main`.
2. Direct-bind migration runbook (`docs/runbooks/direct-bind-migration.md`) is rehearsed on a test deployment.
3. A follow-up PR implements Option (a) (direct-bind TLS + WhoIs + approval-specific allowlist, preserving Basic auth, CSRF, and hardened headers).

## 6. Self-Connect Policy for the Approval Plane

The `#107` mandatory `deny_self = true` rule (`Node.StableID == Self` refused) was explicitly scoped to the **passthrough data plane**, where preventing a compromised local process from impersonating a remote caller node to reach upstream APIs is critical.

**Decision for the approval plane: Permit same-node self-connect (`allow_self` / `deny_self = false` on the approval/view listener) ONLY alongside an approval-specific peer allowlist.**

Honest rationale:
- **Operational necessity:** An operator or recovery CLI running directly on the gate host (e.g., via SSH during an incident when a remote approver device is unavailable) needs to reach `/pending` and decide holds without bouncing through a second tailnet host.
- **What is — and is NOT — a barrier against same-host processes:**
  - **CSRF is NOT an independent security barrier against same-host processes.** A local process that has HTTP Basic auth credentials can simply `GET /pending/<id>`, parse a fresh CSRF token, and `POST` it back. CSRF protects only browser-based approvers against cross-site request forgery.
  - **Unprivileged local processes without the approver password** are stopped by HTTP Basic auth (constant-time SHA-256 compare + 250 ms delay), **not** by CSRF.
  - **Root / `tailscaled` / host-level compromise** is already inside the gate's TCB on both planes; self-connect policy does not defend against a compromised gate host.
- **Approval-specific allowlist requirement (mandatory for Option (a)):**
  - The approval listener must enforce its **own** allowlist (`require_users` / `require_tags`), strictly separate from the passthrough caller allowlist. A caller node must **never** be allowlisted to approve or deny its own holds.
  - Allowing `deny_self = false` on the approval plane must be configured via an explicit approval-only setting and must **never** weaken the passthrough data plane's mandatory `deny_self = true`.

## 7. Open Design Choices for Option (a) (Post-`#115`)

The following choices are intentionally **not** decided in this docs-only PR and must be resolved in the follow-up Option (a) implementation PR once PR `#115` merges:

1. **Separate port vs multiplexed listener:** Dedicated tailnet IPv4 port for approval (e.g., `:8445`) vs sharing `:8444` with SNI/path routing. A separate port keeps L4 Tailscale ACL separation between caller and approver peers clean.
2. **Certificate lifecycle sharing:** Whether the approval listener shares `TlsHolder` / `cert_dir` with the passthrough `[direct_bind]` listener or runs its own certificate directory and renewal task.
3. **Config schema:** Exact TOML table and field names (e.g., `[approval.direct_bind]` with `require_users`, `require_tags`, and explicit `allow_self`).
4. **Audit stream integration:** Whether approval/view `PeerAudit` records go to the same durable audit sink as passthrough records or a separate approval audit stream, and the pre-auth deny rate limit.
5. **Dual-listener transition for approval:** Whether the approval listener also needs a `mode = "dual"` cutover step so pre-cutover Telegram links on the legacy `tailscale serve` URL remain decidable without a flag day.
6. **Buttons-mode `/view/<token>` allowlist & self-connect:** Whether `/view/<token>` shares the approver allowlist or uses a separate viewer allowlist, and whether `allow_self` applies to `/view/<token>` as well as `/pending*`.

## 8. Related Documents

- Migration runbook (dual-listener, URL continuity, rollback, `#107` residual risks): [`docs/runbooks/direct-bind-migration.md`](../runbooks/direct-bind-migration.md)
- Stage 1 runbook: [`docs/runbooks/muse-stage1.md`](../runbooks/muse-stage1.md)
- Canonical `[direct_bind]` example config: [`deploy/muse/pilot-policy.example.toml`](../../deploy/muse/pilot-policy.example.toml)
- Raw-head gate prerequisite: [`docs/design/direct-bind-raw-head-gate.md`](direct-bind-raw-head-gate.md)
- Parent design record: `openabdev/openab-sentinel#107`
