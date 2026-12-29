# OAB Sentinel

**The authorization layer every agent call passes through.** OAB Sentinel sits between AI agents and upstream APIs so agents never hold real credentials, every outbound request is evaluated against per-identity policy, and actions that require human judgment surface as rich approval cards in the OAB Sentinel mobile app (iOS and Android).

> Formerly **auth-proxy** (renamed 2026-12-16). OAB Sentinel is live in production (`v0.2.0`).

## What problem it solves

- **Real credentials stay out of the agent.** Agents never hold a real GitHub PAT, upstream API key, or bot token. For GitHub writes, Sentinel mints short-lived, single-repository installation tokens cached by scope from the `OAB Sentinel Gate` GitHub App; in sidecar mode, agents hold only a session-scoped surrogate that Sentinel swaps over TLS.
- **Approval that means something.** All-or-nothing gates either spam reviewers with context-free prompts or leave writes unguarded. Sentinel replaces approval fatigue with **Autopilot 3-tier risk classification** and **context-rich approval cards** — showing real PR/issue titles, request reasons, and Markdown-rendered payloads — so routine work flows while sensitive or irreversible actions always wait for an informed human decision.
- **Mandatory enforcement for every agent and connector.** Routing agent and custom-connector egress through Sentinel makes policy evaluation, human approval, and fail-closed durable audit mandatory infrastructure rather than a best-effort prompt rule.

## How it works

Every outbound agent call enters OAB Sentinel, where caller identity, URL/path canonicalization, per-identity fail-closed policy, and durable audit are enforced before anything reaches an upstream API.

```mermaid
flowchart LR
    agent["AI Agent / Connector<br/>caller key only · no real PAT"]
    subgraph gate["OAB Sentinel (Authorization Layer)"]
        direction TB
        policy["Caller check · canonicalize<br/>Autopilot 3-tier classification"]
        sync["Single-writer card lifecycle<br/>replayable per-identity event log"]
        vend["GitHub App token vending<br/>short-lived, single-repo token"]
        audit["Fail-closed durable audit"]
        policy --> sync --> vend --> audit
    end
    app["OAB Sentinel Mobile App<br/>iOS & Android · swipe cards · Face ID"]
    upstream["Upstream APIs<br/>GitHub & connectors"]

    agent -- "outbound request + reason" --> policy
    sync <-- "APNs / FCM alert push<br/>& synced decision" --> app
    vend -- "scoped token over TLS" --> upstream
```

- **Autopilot 3-tier classification:** Every route is classified into one of three risk tiers:
  - **Green** — low-risk operations that auto-approve after a visible, configurable countdown (default 15 s, max 30 s; production configured at 30 s, cancelable/deniable before execution).
  - **Orange** — medium-risk actions held for explicit human approval under default `max_tier=green`.
  - **Red** — high-impact or irreversible actions that are **never auto-approved** and always require human sign-off.
  - Per-route overrides let operators adjust tiers: raising a route's risk tier takes effect immediately; lowering a tier requires Face ID / biometric verification, pushes a notification to all registered devices, and records an audit entry.
- **GitHub App short-lived token vending:** Agents hold **no real PAT**. Sentinel mints short-lived, single-repository installation tokens from the `OAB Sentinel Gate` GitHub App, cached by scope: `/api/v1/vend/git` vends `contents`-only tokens for git operations, while proxied GitHub API writes are scoped to the configured route allowlist. Read operations remain separated through an explicitly tagged passthrough path.
- **Single-writer sync protocol across devices:** The Sentinel server is the single writer of approval-card lifecycle, backed by a replayable per-identity event log. A decision made on one device immediately clears the card across all other devices, and reconnecting devices replay missed events to stay consistent without resurrecting resolved cards.
- **iOS & Android mobile app approvals:** Human approvals happen exclusively through the **OAB Sentinel mobile app** (iOS and Android), delivered via APNs and FCM alert pushes that surface the risk tier even on the lock screen. Reviewers triage requests with **swipe cards**, inspect context in a **rich request detail view** (real GitHub PR/issue titles and collapsed-by-default payloads rendered as Markdown with tables and task lists), and confirm sensitive approvals with **Face ID / biometrics** (strictly for approvals and policy-lowering actions).
- **Sidecar credential-swap (in-cluster):** For runtime-managed agent pods, Sentinel also supports a same-pod loopback sidecar where a runtime registers session-scoped surrogates with an Ed25519 proof and Sentinel swaps in real credentials over TLS. See [docs/session-plane.md](docs/session-plane.md) and [docs/images/architecture.svg](docs/images/architecture.svg).

## Deployment

OAB Sentinel supports two production-oriented deployment models:

- **Sentinel Gate (production, `v0.2.0`):** Deployed as a standalone authorization gate for GitHub writes and third-party connectors. Every gated write flows through Autopilot risk-tier evaluation, GitHub App single-repo token vending, single-writer multi-device sync, fail-closed durable audit, and the iOS / Android mobile app (`0.2.0`).
- **Sidecar mode (in-cluster, Kubernetes):** Deployed as a same-pod sidecar next to runtime-managed agents with per-UID network isolation (`netinit` + `netcheck`/`netprobe`), 12 h absolute surrogate TTL, lease renewal, synchronous revocation, and allowlisted `CONNECT` egress (`ap-egress`). See [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md).

## Features

- **Autopilot 3-tier policy** (Green auto-approve countdown, Orange held under default `max_tier=green`, Red never auto-approved) with auditable per-route overrides
- **GitHub App short-lived token vending** — short-lived, single-repository installation tokens cached by scope (`/api/v1/vend/git` `contents`-only vs. proxied route allowlist); no real PAT on agents
- **iOS & Android mobile app approvals** — APNs/FCM alert pushes, swipe cards, rich Markdown request detail view, and Face ID / biometric confirmation strictly for approvals and policy-lowering actions
- **Real GitHub PR/issue title enrichment** on approval cards (including private repositories via GitHub App path)
- **Single-writer multi-device card sync** with replayable per-identity event log
- **Fail-closed durable audit** (`fsync` audit trail written before execution) ([design](docs/design/durable-audit.md))
- **Caller-key routing, URL/path canonicalization & surrogate swap** with per-identity fail-closed TOML policy ([design](docs/design/phase1.md))
- **Ed25519 runtime proof & session plane** with 12 h absolute TTL, lease renewal, persistent expiry store, and synchronous revoke ([session plane](docs/session-plane.md))
- **Allowlisting `ap-egress` `CONNECT` proxy** with proxy-side DNS resolution and private/IP-literal refusal
- **Kubernetes pod isolation** with per-UID `iptables` rules and manifest validator ([deploy/k8s/pod.yaml](deploy/k8s/pod.yaml), [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md))
- **59-row fail-closed test matrix** ([tests/matrix/matrix.py](tests/matrix/matrix.py))

## Roadmap

- **Durable audit, later stages** ([#58](https://github.com/openabdev/openab-sentinel/issues/58), [#59](https://github.com/openabdev/openab-sentinel/issues/59)): heartbeat and audit metrics, followed by an optional hash chain over the audit trail.
- **Passkey approval** ([#37](https://github.com/openabdev/openab-sentinel/issues/37)): WebAuthn-bound approval for held requests, tied to the request hash.
- **Additional deployment targets**: ECS / Fargate deployment and external Secrets Manager store backends.

## Documentation

| Document | Covers |
| --- | --- |
| [docs/design/sentinel-gate-design.md](docs/design/sentinel-gate-design.md) | Sentinel Gate architecture, structured gate events, and mobile approval cards |
| [docs/design/sentinel-gate-api-contract.md](docs/design/sentinel-gate-api-contract.md) | Sentinel Gate API contract |
| [docs/design/direct-bind-approval-plane.md](docs/design/direct-bind-approval-plane.md) | Direct-bind approval plane design |
| [docs/kubernetes-deployment.md](docs/kubernetes-deployment.md) | Kubernetes pod topology, runtime hardening, credential Secret requirements, and pre-release checklist |
| [docs/session-plane.md](docs/session-plane.md) | Session plane protocol, Ed25519 `hello` proof, TTL, resync, and revocation |
| [docs/gated-passthrough-for-muse.md](docs/gated-passthrough-for-muse.md) | Connector gated passthrough overview |
| [docs/runbooks/github-pilot-stages.md](docs/runbooks/github-pilot-stages.md) | GitHub gate rollout stages and operations |
| [docs/runbooks/pre-deploy-device-checklist.md](docs/runbooks/pre-deploy-device-checklist.md) | Standard pre-deploy real-device push E2E checklist (Android FCM + iOS APNs) |
| [docs/runbooks/muse-key-rotation.md](docs/runbooks/muse-key-rotation.md) | Caller key rotation runbook |
| [docs/runbooks/netfilter-selfcheck.md](docs/runbooks/netfilter-selfcheck.md) | Per-UID netfilter rules, `netcheck`, and `netprobe` |
| [docs/recipes/kiro-cli.md](docs/recipes/kiro-cli.md) | Per-upstream credential scope recipe (Kiro CLI) |
| [docs/design/](docs/design/) | Architecture & design docs (`phase1.md`, `durable-audit.md`, `runtime-split.md`, `webauthn-approval.md`, and more) |
| [docs/status/phase1.md](docs/status/phase1.md) | Phase 1 implementation status |
| [docs/evidence/runtime-split.md](docs/evidence/runtime-split.md) | Cluster verification evidence for the runtime split |
