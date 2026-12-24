# GitHub Pilot Runbook (3 Stages)

> **Owner-Only Actions:**
> - Setting `enabled = true` (or flipping `dry_run = false` in production)
> - Issuing and configuring the `apk_` caller key (`caller_key_sha256`) and Custom Connector credentials
> - Never modify the built-in connector endpoint; always create a **separate Custom Connector** pointing to Sentinel (caller key only, per `#66`).

> **Transport Note (APNs Not Yet Shipped):**
> - Real-device E2E testing currently runs in **WebSocket mode** (`wss://<gate-host>/api/v1/events/stream?since=<cursor>`). Do not advertise or assume background APNs push wakeups until APNs lands.

> **Decision Auth Note:**
> - `POST /api/v1/decisions` currently authenticates via trusted-peer identity plus the ASN.1 DER ECDSA-P256-SHA256 signature on `SignedDecisionRequest`. It does **not** read an `Authorization: Bearer` header (bearer session tokens are currently for feed/WebSocket endpoints only).

## Stage 0 — Pre-Flight (Owner Confirmation Required)

1. Copy `deploy/muse/github-pilot-policy.example.toml` to the gate host (outside git).
2. **Owner-only:** Replace `<gate-host>`, `<caller-user@example.com>`, and `<64-lowercase-hex-sha256-of-apk-caller-key>`.
3. Verify `GET /.well-known/sentinel-gate` returns `protocol_version`, `rp_id`, `rp_name`, `server_public_key_b64`, `supported_modes`, `default_theme`, and `auth_extensions`.
4. Pair a physical iPhone (Secure Enclave P-256 key enrollment via `POST /api/v1/pairing/options` + `POST /api/v1/pairing/complete`).
5. Confirm key-loss fail-closed behavior (removing the Keychain key requires explicit re-pairing).

## Stage 1 — Read-Only Allow Path Smoke (`dry_run = true`)

- **Goal:** Verify `Custom Connector → Sentinel → GitHub` passthrough and audit logging without blocking any traffic.
- **Policy:** `merge = hold`, non-`PUT` (`GET`/`POST`/`PATCH`/`DELETE`) `allow`, `dry_run = true`.
- **Checks:**
  1. Run a read-only GitHub API call (e.g., list PRs or fetch repo metadata) through the Custom Connector.
  2. Confirm HTTP 200 response matches upstream GitHub.
  3. Confirm Sentinel audit log records the `allow` decision with caller identity `muse-github-pilot` and **no** raw tokens/secrets logged.
  4. Exit criteria: clean audit trail and zero unexpected `423 no_grant` responses.

## Stage 2 — Scratch Repo `merge = hold` Full Chain (`dry_run = false`)

- **Goal:** Close the live human-in-the-loop gate on a **scratch repository** with zero production impact.
- **Owner-only:** Scope the route/grants strictly to `<scratch-owner>/<scratch-repo>` and set `dry_run = false` before running Stage 2 checks (do **not** point wildcard `/repos/*/*/pulls/*/merge` at production traffic yet):

```toml
[[route]]
name = "github-scratch"
host = "api.github.com"
mode = "passthrough"
dry_run = false

# Read + non-merge writes strictly scoped to the scratch repo (PUT excluded to avoid
# overlapping the non-predicate merge hold below).
[[grant]]
identity = "muse-github-pilot"
route = "github-scratch"
methods = ["GET", "POST", "PATCH", "DELETE"]
path_patterns = ["/repos/<scratch-owner>/<scratch-repo>/**"]
decision = "allow"

# Hold REST PR merges on the scratch repo only.
[[grant]]
identity = "muse-github-pilot"
route = "github-scratch"
methods = ["PUT"]
path_patterns = ["/repos/<scratch-owner>/<scratch-repo>/pulls/*/merge"]
decision = "hold"

# Optional: hold GraphQL mergePullRequest mutations while testing against the scratch repo.
[[grant]]
identity = "muse-github-pilot"
route = "github-scratch"
methods = ["POST"]
path_patterns = ["/graphql"]
decision = "hold"
graphql_mutations = ["mergePullRequest"]
```

- **Checks (both mandatory):**
  1. **Approve with Face ID:**
     - Trigger a PR merge via the Custom Connector against the scratch repo.
     - Confirm Sentinel holds the request and pushes the event over WebSocket to the paired iPhone.
     - Tap **Approve** → physical Face ID prompt → iOS submits `SignedDecisionRequest` (`simulated: false`, `owner_presence_verified: true`) to `POST /api/v1/decisions`.
     - Confirm daemon verifies the ASN.1 DER ECDSA-P256-SHA256 signature and releases the merge.
  2. **Reject without Face ID:**
     - Trigger a second PR merge on the scratch repo.
     - Tap **Deny** → no Face ID prompt → iOS submits `SignedDecisionRequest` (`owner_presence_verified: false`) to `POST /api/v1/decisions`.
     - Confirm daemon verifies the signature, rejects the merge, and logs the rejection in the audit trail.

## Stage 3 — Pilot Expansion to `openab-sentinel` Daily Writes

- **Goal:** Route daily GitHub write operations for `openabdev/openab-sentinel` through the Custom Connector.
- **Entry criteria:** Stage 1 and Stage 2 both passed; Owner explicitly approves expansion.
- **Policy:** Keep `merge = hold` and non-`PUT` (`GET`/`POST`/`PATCH`/`DELETE`) `allow` initially; expand `hold` patterns incrementally only after observing audit logs.
- **Blast Radius (Explicit Owner Acceptance Required):**
  - From Stage 3 onward, **all non-merge `GET`, `POST`, `PATCH`, and `DELETE` requests pass unheld** — including destructive `DELETE` operations (e.g., deleting git refs/branches, comments, labels, webhooks, or repositories if the upstream GitHub token permits them).
  - Non-merge `PUT` endpoints are **not** allowed by default (they fail closed with `423 no_grant`) because a broad `PUT /` allow would overlap the non-predicate merge hold. Add explicit, non-overlapping `PUT` `path_patterns` only as needed.
- **GitHub Token Scope Prerequisites:**
  - Use a **fine-grained PAT** (or dedicated GitHub App installation token) scoped strictly to the pilot repository (`openabdev/openab-sentinel`).
  - Follow least privilege: grant only the specific read/write permissions required for daily PR/issue workflows, and do **not** grant `admin:org`, `delete_repo`, or wildcard all-repository access.
- **Rollback:** Owner sets `dry_run = true` (or pauses the Custom Connector) without touching the built-in connector.
