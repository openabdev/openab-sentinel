use std::net::IpAddr;

use oab_tailnet_identity::{
    binding_decision, BindingPolicy, PeerIdentity as TailnetPeer, SelfIdentity, WhoIsMode,
};

use crate::error::GateError;

/// Authenticated tailnet peer identity attached to request extensions after
/// `oab-tailnet-identity` WhoIs Enforce verification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerIdentity {
    pub tailnet_identity: String,
    pub node_id: Option<String>,
}

impl PeerIdentity {
    pub fn new(tailnet_identity: impl Into<String>, node_id: Option<String>) -> Self {
        Self {
            tailnet_identity: tailnet_identity.into(),
            node_id,
        }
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
    let identity = peer
        .user
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            let n = peer.node_name.trim();
            if n.is_empty() {
                None
            } else {
                Some(n)
            }
        })
        .ok_or_else(|| {
            GateError::untrusted_peer("tailnet peer identity has no login or node name")
        })?;

    if identity.chars().any(char::is_control) {
        return Err(GateError::untrusted_peer(
            "tailnet peer identity contains invalid control characters",
        ));
    }

    Ok(PeerIdentity {
        tailnet_identity: crate::sync::normalize_sync_identity(identity),
        node_id: peer.node_id.clone(),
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
