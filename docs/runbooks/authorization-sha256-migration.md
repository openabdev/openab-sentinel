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

`Config::validate` rejects any policy where an `[[identity]].authorization_sha256` equals any `[[token_identity]].token_sha256`. This prevents accidental shadow matching between the two admission paths and fails fast on startup without echoing the hash value.

## Zero-Downtime Migration Steps

### 1. Pre-flight
- [ ] Confirm the deployed `auth-proxy` binary supports `[[identity]].authorization_sha256`.
- [ ] Confirm zero active pending holds before any restart (restarting clears the in-memory hold table).
- [ ] Confirm the target identity name does **not** reuse the existing `[[token_identity]].name` while both tables are present (names share the audit namespace).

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
- [ ] Validate the candidate policy before reload/restart (fails closed if any hash collides across tables).
- [ ] Restart `auth-proxy` and confirm both the legacy `[[token_identity]]` and the new `[[identity]]` load cleanly.
- [ ] Switch the caller to send the new `Authorization` header and verify audit logs attribute requests to `<new-identity-name>`.
- [ ] Once zero traffic matches the legacy `[[token_identity]]`, remove the `[[token_identity]]` block and its grants, then restart `auth-proxy`.
- [ ] Revoke the old credential upstream.

**Option B — Reusing the same credential (maintenance window):**
- [ ] Because `Config::validate` forbids the same hash in both tables simultaneously, replace `[[token_identity]]` with `[[identity]].authorization_sha256` in a single atomic policy edit.
- [ ] Update the corresponding `[[grant]]` entries (`identity = "<identity-name>"`).
- [ ] Validate the candidate policy, confirm zero active pending holds, and restart `auth-proxy`.

### 3. Post-Switch Verification
- [ ] Confirm requests with the migrated `Authorization` header match the expected `[[identity]]` name and policy verdict (`allow` / `hold` / `deny`).
- [ ] Confirm an unknown `Authorization` header is still rejected (`401`).
- [ ] Confirm no raw token or hash appears in logs or error messages.
- [ ] Confirm the old `[[token_identity]]` entry (if rotated) is removed and its credential revoked.

### 4. Rollback
- **During Option A (before removing `[[token_identity]]`):** Point the caller back to the previous credential; no restart required.
- **After removing `[[token_identity]]` (or Option B):** Restore the previous `[[token_identity]]` block and grants, remove the conflicting `[[identity]].authorization_sha256`, validate the policy, verify zero pending holds, and restart `auth-proxy`.
