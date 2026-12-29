# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

## [0.2.0] - 2026-12-28

First tagged release (PRs #461–#518). OAB Sentinel Gate is live in production: GitHub writes from agents pass through Sentinel as swipeable approval cards in the mobile app.

### Added

- **Autopilot with risk tiers:** Green cards auto-approve after a visible 30-second countdown; Orange cards hold for human approval; Red cards are never auto-approved. Per-route overrides can raise or lower a route's tier (raising takes effect immediately; lowering requires Face ID, a push notification to all devices, and an audit entry).
- **GitHub App token vending:** Agents no longer hold a real PAT. Sentinel mints short-lived, single-repository installation tokens (`contents` read/write only) from the `OAB Sentinel Gate` GitHub App, while PR reads continue working through an explicitly tagged passthrough.
- **Card titles from GitHub:** Approval cards display real PR and issue titles (via a read-only enrichment token, with a GitHub App path for private repositories) instead of raw API paths.
- **Detail page honesty:** Request payloads are collapsed by default and render as Markdown (including tables and task lists); push banners surface the risk level even on the lock screen.
- **Reliable card sync:** Server acts as the single writer of card lifecycle with a replayable per-identity event log — a decision on one device clears the card everywhere, and reconnecting devices fill gaps instead of resurrecting resolved cards.

### Fixed

- **Push notifications & iOS delivery:** APNs and FCM notifications are delivered as proper alerts (no more silent background pushes), and iOS approval decisions reliably reach the server.

### Apps

- iOS and Android app versions synced to `0.2.0 (2)`.
- iOS `0.2.0` submitted to App Store review (manual release); Android build queued for Google Play closed testing.

### Changed

- **Project renamed from `auth-proxy` to OAB Sentinel** ([`openabdev/openab-sentinel`](https://github.com/openabdev/openab-sentinel), [#74](https://github.com/openabdev/openab-sentinel/issues/74)).
  - **Rationale:** The project's positioning has outgrown "auth-proxy". It is the mandatory authorization layer for agent and custom-connector egress — policy evaluation, human approval gates, and durable audit — joining the OpenAB role-metaphor family (Shepherd, Switchboard, Sentinel).
  - **Scope note:** Workspace crate names (`ap-*`), the `auth-proxy` binary name, and runtime/wire/Kubernetes identifiers remain tracked in [#75](https://github.com/openabdev/openab-sentinel/issues/75).
