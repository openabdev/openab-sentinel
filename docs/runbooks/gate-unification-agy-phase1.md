# Gate Unification Phase 1: AGY (`caller=agy`) Observation & Audit Runbook

- **Tracking:** `Refs #377` (`ref 1797613790984902`)
- **Related PRs:** PR `#373` (GHES alias rewrite: `/api/v3/*` → `/github/*`, `POST /api/graphql` → `/github/graphql`)
- **Scope:** Phase 1 only — caller provisioning, `GH_HOST` setup, observation/audit queries, Phase 1 → Phase 2 readiness checklist, and rollback. Does **not** reduce `<agent-github-account>` repository permissions or enable branch protection enforcement on admins (those are Phase 2).

> **Placeholder policy:** Every hostname, token, hash, and repository name in this document is a placeholder. **Never** commit real tokens, real `authorization_sha256` digests, IP addresses, email addresses, device UDIDs, or local workstation paths.

---

## 1. Provision `caller=agy` with `authorization_sha256`

`authorization_sha256` hashes the **exact UTF-8 bytes** of the full `Authorization` header value, case-sensitive, **including** the scheme prefix, with **no** trailing newline:

```bash
# Run on the gate host or operator shell; do NOT paste the token into shell history or git.
printf '%s' 'Bearer <token>' | sha256sum
```

Output must be **64 lowercase hex characters**.

Add the `agy` identity to the gate policy TOML (outside git):

```toml
[[identity]]
name = "agy"
authorization_sha256 = "<64-lowercase-hex-sha256-of-authorization-header>"
```

Guardrails:
- `Config::validate` rejects uppercase hex, non-64-char digests, duplicate `authorization_sha256` across `[[identity]]`, and any hash that collides with `[[token_identity]].token_sha256`.
- When a caller explicitly presents a caller key header, `ap-proxy` will **not** fall back to `authorization_sha256`.

### Hot-Reload Verification

`ap-proxy` hot-reloads valid policy updates automatically via `reload_tick` (`crates/ap-proxy/src/passthrough.rs`) — no process restart is required for policy-only edits.

1. Validate the candidate policy file **before** atomically replacing the live policy file (an invalid policy causes `reload_tick` to fail closed and drop pending holds).
2. Atomically replace the live policy file and wait for the next `reload_tick`.
3. Issue a read-only call (for example `gh api user`) with `GH_HOST=<gate-host>` and confirm:
   - The audit line records `"identity":"agy"` and `"decision":"allow"`.
   - A request with an unknown `Authorization` header is still rejected (`401`).
   - No raw token or digest appears in audit output.

> **Note:** If a binary upgrade / full restart is required, verify zero active pending holds first (restarting clears the in-memory hold table).

---

## 2. Configure `GH_HOST=<gate-host>` (PR `#373`)

With PR `#373` deployed, `ap-proxy` rewrites GitHub Enterprise Server API shapes to the canonical `github` route before route parsing, grant evaluation, classification, hold handling, and audit logging:

- `/api/v3` and `/api/v3/` → `/github/`
- `/api/v3/<rest>` → `/github/<rest>`
- `POST /api/graphql` → `/github/graphql`

This rewrite is active only when a `github` route is configured **and** no explicit `api` route exists. Ambiguous paths (duplicate slashes, traversal segments, percent-encoded delimiters, embedded queries/fragments, control chars/backslashes) and non-`POST` `/api/graphql` fail closed with no upstream connection. Query strings are preserved verbatim.

On the AGY client environment:

```bash
export GH_HOST="<gate-host>"
# Point gh auth for <gate-host> to the credential whose full Authorization header
# matches [[identity]].authorization_sha256 for name = "agy".
gh api user
```

Check the audit record for that call: `route` must be `"github"` and `path` must be canonical (e.g. `"/user"`, **not** `"/api/v3/user"`).

> **`git push` boundary (Phase 1):** `git push` is intentionally **not** routed through the gate in Phase 1. If the gate is unreachable, `gh` / GitHub API operations fail closed while `git push` continues to work.

---

## 3. Observation Mode vs Enforcing `hold` Grants

> **WARNING — `dry_run` defaults to `false` (enforce):**
> Omitting `dry_run = true` on a passthrough `[[route]]` immediately blocks and holds matching requests. Set `dry_run = true` explicitly during initial observation.

| Mode | Policy settings | Effect |
| --- | --- | --- |
| **Observation (`dry_run = true`)** | `[[route]]` has `mode = "passthrough"` and `dry_run = true` | Evaluates `hold` grants, forwards requests without blocking, and emits `WouldHoldRec` (`"event":"would_hold"`). |
| **Enforcing with Green autopilot** | `[[route]]` has `dry_run = false`; `[autopilot]` has `max_tier = "green"`; `hold` grants carry `autopilot_tiers = ["green"]` | Daily Green operations auto-approve (`AutopilotDecisionRec`); Red operations (e.g., PR merges) hold and push a card showing `caller = agy`. |

Minimal Phase 1 policy fragment (adjust `path_patterns` to match your repo/org rollout):

```toml
[autopilot]
max_tier = "green"
pending_window_secs = 15

[[route]]
name = "github"
host = "api.github.com"
mode = "passthrough"
dry_run = true # Flip to false only when entering enforcing mode.

[[grant]]
identity = "agy"
route = "github"
methods = ["GET", "POST", "PATCH", "DELETE"]
paths = ["/"]
decision = "allow"

[[grant]]
identity = "agy"
route = "github"
methods = ["PUT"]
path_patterns = ["/repos/*/*/pulls/*/merge"]
decision = "hold"
# Autopilot tiers are only valid on decision = "hold" grants.
# Note: "orange" is disabled in the policy layer (MVP lock); "red" is rejected.
autopilot_tiers = ["green"]

[[grant]]
identity = "agy"
route = "github"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
autopilot_tiers = ["green"]
```

---

## 4. `jq` Audit Query Recipes

All records are written as JSONL (one JSON object per line) to the `ap-proxy` audit stream (below: `AUDIT=/var/log/ap-proxy/audit.jsonl`, replace with your host's audit log path or `journalctl -u ap-proxy -o cat`).

### 4.1 Filter `AuditRec` by `identity == "agy"`

```bash
# Recent allow/deny decisions for caller=agy
jq -c 'select(.identity == "agy" and has("decision"))
  | {route, method, path, decision, code, status, duration_ms}' "$AUDIT"

# Count allow vs deny (and refusal codes) for caller=agy
jq -s '[.[] | select(.identity == "agy" and has("decision"))]
  | group_by(.decision, (.code // ""))
  | map({decision: .[0].decision, code: .[0].code, count: length})' "$AUDIT"
```

### 4.2 Filter `WouldHoldRec` (`dry_run = true`) by `identity == "agy"`

```bash
# List every would_hold event for caller=agy with classification and enrichment status
jq -c 'select(.event == "would_hold" and .identity == "agy")
  | {route, method, path, action_class, org_repo, pr_number, ci_state, enrichment_status}' "$AUDIT"

# Summary counts by action_class for caller=agy
jq -s '[.[] | select(.event == "would_hold" and .identity == "agy")]
  | group_by(.action_class)
  | map({action_class: .[0].action_class, count: length})' "$AUDIT"
```

### 4.3 Filter `HoldRec` by `identity == "agy"`

```bash
# All hold lifecycle transitions for caller=agy
jq -c 'select(.identity == "agy" and has("transition"))
  | {request_id, transition, route, method, path, approver, code, status, duration_ms, policy_generation}' "$AUDIT"

# Terminal hold outcomes only (approved, denied, expired, abandoned, dropped_on_reload)
jq -c 'select(.identity == "agy" and has("transition")
    and (.transition | IN("approved","denied","expired","abandoned","superseded","dropped_on_reload","completed","connect_failed")))
  | {request_id, transition, method, path, approver, status, duration_ms}' "$AUDIT"
```

### 4.4 Join `AutopilotDecisionRec` to `HoldRec` by `request_id`

`AutopilotDecisionRec` does **not** carry an `identity` field; it links 1-to-1 to `HoldRec` via `request_id`.

```bash
# Join every agy hold's Autopilot decision (including cancelled outcomes)
jq -s '
  (map(select(.identity == "agy" and .transition == "held"))
    | INDEX(.request_id)) as $holds
  | .[]
  | select(has("decision_source") and $holds[.request_id] != null)
  | {
      request_id,
      identity: $holds[.request_id].identity,
      method: $holds[.request_id].method,
      path: $holds[.request_id].path,
      decision_source,
      final_tier,
      scan_categories,
      cancel_reason,
      grant_id,
      policy_generation,
      classifier_version
    }
' "$AUDIT"
```

### 4.5 Verify Phase 1 Coverage (Red vs Green / Unmatched)

```bash
# Check for any unexpected 423 no_grant denials for caller=agy
jq -c 'select(.identity == "agy" and .decision == "deny" and .code == "no_grant")
  | {route, method, path, status}' "$AUDIT"

# Verify zero GHES alias prefixes leaked into canonical audit paths
jq -c 'select(.identity == "agy" and ((.path // "") | startswith("/api/v3") or . == "/api/graphql"))' "$AUDIT"
```

---

## 5. Phase 1 → Phase 2 Readiness Checklist

All items must be verified before opening the Phase 2 decision to reduce `<agent-github-account>` permissions and enforce branch protection on admins:

- [ ] **Caller attribution:** `caller=agy` completed at least one **issue**, **PR**, **comment**, **label**, **review**, and **merge** through the gate, each visible in audit with `"identity": "agy"`.
- [ ] **Canonical paths:** Section 4.5 returns zero `/api/v3` or `/api/graphql` paths in audit logs (PR `#373` rewrite active).
- [ ] **Zero unexpected denials:** Zero unexplained `423 no_grant` errors during normal AGY daily workflows.
- [ ] **Green autopilot latency:** Daily Green operations do not prompt for approval cards and show no noticeable latency regression.
- [ ] **Red card UX & attribution:** Merge requests (both REST `PUT /repos/*/*/pulls/*/merge` and GraphQL `mergePullRequest`) trigger a Red approval card displaying caller `agy`, and both **Approve** (owner presence) and **Deny** paths are verified end-to-end.
- [ ] **Failure behavior documented:** Gate-unavailable behavior is verified and understood (GitHub API operations stop / fail closed; `git push` is unaffected).
- [ ] **Break-glass documented:** Emergency break-glass procedure is documented and controlled **exclusively by the owner** (switch not accessible to AGY).
- [ ] **Shared-account impact assessed:** `<agent-github-account>` is shared by AGY and reviewer pods — confirm Phase 2 permission downgrade will not break reviewer pod workflows.

---

## 6. Rollback & Break-Glass

Use the least disruptive rollback that restores service:

1. **Disable enforcement (keep routing & audit):**
   Set `dry_run = true` on the `github` `[[route]]`, validate the policy file, and atomically replace it so `reload_tick` picks it up (zero downtime; `would_hold` continues logging).
2. **Pause Autopilot auto-approval (force human review for holds):**
   Remove `autopilot_tiers` from `agy`'s `hold` grants (or set `[autopilot]` `max_tier = "off"` via owner-signed mode change), validate, and reload.
3. **Bypass gate for AGY (owner-only break-glass):**
   Unset `GH_HOST` (or restore the default `github.com` host) in the AGY environment so `gh` talks directly to `github.com`.
   - Record the break-glass start time, reason, and end time.
   - Re-enable `GH_HOST=<gate-host>` once the gate is healthy.
4. **Full policy rollback for `caller=agy`:**
   Confirm zero pending `agy` holds (approve, deny, or let expire), remove the `[[identity]] name = "agy"` block and its `[[grant]]` entries, validate, and atomically replace the live policy file.

> **Reminder:** In Phase 1, `<agent-github-account>` permissions and branch protection are **unchanged**, so owner-controlled break-glass does not require any GitHub permission changes.
