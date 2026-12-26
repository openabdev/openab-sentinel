# Pilot Switch Checklist: `[[token_identity]]` to `[[identity]].authorization_sha256`

- **Issues:** `Closes #213`, `Refs #210`
- **Prerequisite:** PR `#211` (`authorization_sha256` binding) must be merged/deployed in the running binary before adding `authorization_sha256` entries.

All names, tokens, and SHA-256 digests below are placeholders. Never commit real tokens, hashes, hostnames, IP addresses, or production config values.

## Exact Hash Contract

`authorization_sha256` and `token_identity.token_sha256` both hash the **exact UTF-8 bytes** of the full `Authorization` header value, case-sensitive, **including** the scheme prefix, with **no** trailing newline:

```bash
printf '%s' 'Bearer <placeholder-token>' | sha256sum
```

Output must be 64 lowercase hex characters.

## Guardrail: Cross-Table Hash Uniqueness

`Config::validate` rejects any policy where an `[[identity]].authorization_sha256` equals any `[[token_identity]].token_sha256`. This prevents accidental shadow matching between the two admission paths and fails fast on startup/reload using numeric indices only (`token_identity[i].token_sha256` / `identity[j].authorization_sha256`) without echoing user-controlled names or hash values.

## Zero-Downtime Policy Reload

`auth-proxy` hot-reloads the policy file automatically on file change via `reload_tick` (`crates/ap-proxy/src/passthrough.rs`). For valid policy updates, no process restart is required, and two **separate** predicates govern pending holds:

- **Reload predicate (`still_held`):** Keeps an entry in the in-memory hold table as long as the updated policy still yields `hold` for that identity, route, method, and path. Holds no longer matched (or all holds if the policy file becomes missing or invalid) are dropped by `reload_tick`.
- **Approval/forward predicate (`still_holds` + `token_bound`):** Re-checks token expiry and token binding before forwarding. Keeping an entry in the hold table on reload does **not** guarantee it can forward if `[[token_identity]]` or its token-binding semantics change.

> **Drain gate before removing `[[token_identity]]`:** Before any policy edit that removes `[[token_identity]]`, confirm zero pending token-admitted holds (or approve/deny/expire them first).

> **Note on process restarts:** If a full process restart is ever required (for example, when upgrading the binary itself), restarting clears the in-memory hold table. Confirm zero active pending holds before restarting.

## Zero-Downtime Migration Steps

### 1. Pre-flight
- [ ] Confirm the deployed `auth-proxy` binary supports `[[identity]].authorization_sha256`.
- [ ] Confirm the target identity name does **not** reuse the existing `[[token_identity]].name` while both tables are present (names share the audit namespace).
- [ ] Confirm the candidate policy file is valid before replacing the active file (an invalid file causes `reload_tick` to drop pending holds and fail closed).

### 2. Provision a New Credential (Recommended) or Cut Over Atomically

**Option A — Zero-downtime rotation (preferred):**
- [ ] Issue a new credential for the caller (so its `Authorization` header hash differs from the existing `[[token_identity]].token_sha256`).
- [ ] Add `[[identity]]` with the new `authorization_sha256` and explicit `[[grant]]` entries matching the intended route/methods/paths:
  ```toml
  [[identity]]
  name = "<new-identity-name>"
  authorization_sha256 = "<64-lower-hex-sha256-of-new-auth-header>"

  [[grant]]
  identity = "<new-identity-name>"
  route = "<route-name>"
  methods = ["POST"]
  decision = "hold"
  path_patterns = ["/<example-path>/*"]
  ```
- [ ] Validate the candidate policy before atomically replacing the live policy file (fails closed if any hash collides across tables).
- [ ] Wait for `reload_tick` to load the updated policy file (zero downtime; pending holds for the existing `[[token_identity]]` stay intact and remain forwardable because its block and grants are unchanged).
- [ ] Switch the caller to send the new `Authorization` header and verify audit logs attribute requests to `<new-identity-name>`.
- [ ] **Drain gate:** Confirm zero pending token-admitted holds (or approve/deny/expire them first).
- [ ] Once zero traffic matches the legacy `[[token_identity]]` and zero token-admitted holds are pending, remove the `[[token_identity]]` block and its grants, validate, and atomically update the policy file.
- [ ] Revoke the old credential upstream.

**Option B — Reusing the same credential (brief atomic cutover):**
- [ ] **Drain gate:** Confirm zero pending token-admitted holds (or approve/deny/expire them first) — even a same-name replacement changes token-binding semantics and is unsafe without draining first.
- [ ] Because `Config::validate` forbids the same hash in both tables simultaneously, replace `[[token_identity]]` with `[[identity]].authorization_sha256` in a single atomic policy file edit.
- [ ] Update the corresponding `[[grant]]` entries (`identity = "<identity-name>"`).
- [ ] Validate the candidate policy and atomically replace the live policy file for `reload_tick` to pick up.

### 3. Post-Switch Verification
- [ ] Confirm requests with the migrated `Authorization` header match the expected `[[identity]]` name and policy verdict (`allow` / `hold` / `deny`).
- [ ] Confirm an unknown `Authorization` header is still rejected (`401`).
- [ ] Confirm no raw token or hash appears in logs or error messages.
- [ ] Confirm the old `[[token_identity]]` entry (if rotated) is removed and its credential revoked.

### 4. Rollback
- **During Option A (before removing `[[token_identity]]`):** Point the caller back to the previous credential; no policy reload or restart required.
- **After removing `[[token_identity]]` (or Option B):** First confirm zero pending token-admitted holds (or approve/deny/expire them) before removing or replacing `[[token_identity]]`/binding entries. Restore the previous `[[token_identity]]` block and grants, remove the conflicting `[[identity]].authorization_sha256`, validate the policy, and atomically replace the live policy file for `reload_tick` to pick up. (If a full process restart is ever needed during rollback, confirm zero active pending holds first.)
