use std::net::IpAddr;

use oab_tailnet_identity::{
    binding_decision, BindingPolicy, PeerIdentity as TailnetPeer, SelfIdentity, WhoIsMode,
};

use crate::error::GateError;

/// Verified principal type derived from tailnet WhoIs (`#460` AC4).
///
/// Only peers with a verified user login and empty tags receive [`PeerPrincipalKind::User`].
/// Tagged machines or nodes without a user login always receive [`PeerPrincipalKind::Machine`]
/// and can never authorize on the owner plane, even if their `node_name` matches a string in
/// `owner_identities`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerPrincipalKind {
    /// Verified human user login (`WhoIs.user = Some(...)` and `WhoIs.tags.is_empty()`).
    User,
    /// Machine / tagged node principal (`WhoIs.user = None` or `!WhoIs.tags.is_empty()`).
    Machine,
}

/// Authenticated tailnet peer identity attached to request extensions after
/// `oab-tailnet-identity` WhoIs Enforce verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub tailnet_identity: String,
    pub node_id: Option<String>,
    pub principal_kind: PeerPrincipalKind,
}

impl PeerIdentity {
    /// Constructs a verified human-user peer identity.
    ///
    /// Callers MUST only invoke this after verifying a real user login with empty tags
    /// (e.g., via [`verify_whois_enforce`]). Tagged/machine nodes MUST use [`Self::new_machine`].
    pub fn new_verified_user(tailnet_identity: impl Into<String>, node_id: Option<String>) -> Self {
        Self {
            tailnet_identity: tailnet_identity.into(),
            node_id,
            principal_kind: PeerPrincipalKind::User,
        }
    }

    /// Constructs a machine/tagged-node peer identity (never authorized on the owner plane).
    pub fn new_machine(node_name: impl Into<String>, node_id: Option<String>) -> Self {
        Self {
            tailnet_identity: node_name.into(),
            node_id,
            principal_kind: PeerPrincipalKind::Machine,
        }
    }

    /// Returns `true` iff this peer was verified as a human tailnet user principal.
    pub fn is_verified_user(&self) -> bool {
        self.principal_kind == PeerPrincipalKind::User
    }
}

/// Verifies a tailnet peer using `oab-tailnet-identity` in strict `WhoIsMode::Enforce`.
/// Fails closed with `403 untrusted_peer` on any denied condition.
pub fn verify_whois_enforce(
    peer_ip: IpAddr,
    whois: Option<&TailnetPeer>,
    policy: &BindingPolicy,
    self_id: Option<&SelfIdentity>,
) -> Result<PeerIdentity, GateError> {
    let enforce_policy = BindingPolicy::new(
        WhoIsMode::Enforce,
        policy.deny_self,
        policy.require_users.clone(),
        policy.require_tags.clone(),
    );
    let (allowed, reason) = binding_decision(peer_ip, whois, &enforce_policy, self_id);
    if !allowed {
        return Err(GateError::untrusted_peer(format!(
            "tailnet WhoIs Enforce rejected peer: {reason}"
        )));
    }
    let peer = whois.ok_or_else(|| GateError::untrusted_peer("missing tailnet WhoIs identity"))?;
    let (identity, principal_kind) = match (
        peer.tags.is_empty(),
        peer.user
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty()),
    ) {
        (true, Some(u)) => (u, PeerPrincipalKind::User),
        _ => {
            let n = peer.node_name.trim();
            if n.is_empty() {
                return Err(GateError::untrusted_peer(
                    "tailnet peer identity has no login or node name",
                ));
            }
            (n, PeerPrincipalKind::Machine)
        }
    };

    if identity.chars().any(char::is_control) {
        return Err(GateError::untrusted_peer(
            "tailnet peer identity contains invalid control characters",
        ));
    }

    Ok(PeerIdentity {
        tailnet_identity: crate::sync::normalize_sync_identity(identity),
        node_id: peer.node_id.clone(),
        principal_kind,
    })
}

/// Validates that a request carries a non-empty `PeerIdentity` without control characters.
pub fn require_trusted_peer(peer: Option<&PeerIdentity>) -> Result<&PeerIdentity, GateError> {
    match peer {
        Some(p)
            if !p.tailnet_identity.trim().is_empty()
                && !p.tailnet_identity.chars().any(char::is_control) =>
        {
            Ok(p)
        }
        _ => Err(GateError::untrusted_peer(
            "missing or untrusted tailnet peer identity",
        )),
    }
}

/// Validates that a request carries a verified human-user `PeerIdentity` (`#460` AC4).
/// Fails closed with `403 untrusted_peer` if missing/malformed, or
/// `403 owner_authorization_required` if the peer is a machine/tagged node.
pub fn require_verified_user_peer(peer: Option<&PeerIdentity>) -> Result<&PeerIdentity, GateError> {
    let peer = require_trusted_peer(peer)?;
    if !peer.is_verified_user() {
        return Err(GateError::owner_authorization_required(
            "verified tailnet user principal is required (machine/tagged nodes are not authorized)",
        ));
    }
    Ok(peer)
}
