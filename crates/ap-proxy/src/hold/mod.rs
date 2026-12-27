//! The hold table (design 3.4 steps 4 to 8, the approve table, cooldown, and 3.7 caps).
//!
//! Library only: nothing here reads a socket or writes an audit line by itself. A handler admits
//! a request, waits on the returned [`Decision`] channel, and writes the audit record for the
//! transition it learns about. One mutex guards every entry, the per-identity cooldown and the
//! supersede lookup, so the first transition out of `Pending` wins and no later one can happen.
//!
//! Only `Pending` entries count against the caps. A decided entry is reduced to a tombstone
//! (state, identity, newest id) so a late approve still gets the right answer, and the tombstones
//! are bounded.
//!
//! Nothing in this module prints a header, a body or a fingerprint, and every type that holds one
//! has a hand-written `Debug`.

pub mod digest;
pub mod entry;
mod reserve;

use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;
use std::io;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ap_core::canon::redact_path;
use ap_core::config::Passthrough;
use ap_core::error::Code;
use sentinel_gate_core::RiskLevel;
use tokio::sync::oneshot;
use tokio::time::Instant;

pub use entry::{
    ApproveResult, CallbackAction, CallbackRefusal, CallbackTransition, Confirm, ConfirmTx,
    Decision, DenyResult, HeldRequest, State, Upstream, View, ViewContent, ViewHeader,
};
use entry::{Done, Entry};
pub use reserve::{Claim, ClaimRefusal, Reservation};

/// How long an approve call waits for the handler's confirmation (design 3.4 step 8).
pub const CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);

/// Decided entries remembered so a late approve, deny or page view gets a precise answer.
const DONE_MAX: usize = 1024;

/// The bounds of the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// How long a handler waits for a decision before it calls [`Table::expire`].
    pub hold: Duration,
    pub max_total: usize,
    pub max_per_identity: usize,
    /// Refusal window after a human deny (hold expiry does not trigger cooldown). Zero disables it.
    pub cooldown: Duration,
}

impl Limits {
    pub fn from_config(pt: &Passthrough) -> Limits {
        Limits {
            hold: Duration::from_secs(pt.hold_secs),
            max_total: pt.max_held_total,
            max_per_identity: pt.max_held_per_identity,
            cooldown: Duration::from_secs(pt.cooldown_secs),
        }
    }
}

/// What [`Table::admit`] decided.
#[derive(Debug)]
pub enum Admission {
    /// The request is held. `superseded` names the older entry it replaced, if any; a notifier
    /// fires only when it is `None`.
    Held(Held),
    /// Refused; nothing was inserted and no older entry changed.
    Refused(Code),
}

/// The handler's side of a new entry.
pub struct Held {
    pub id: String,
    /// Credential-blind digest, as written to the `held` audit record.
    pub digest: String,
    /// Resolves when a transition other than expiry or abandonment wins.
    pub decision: oneshot::Receiver<Decision>,
    pub superseded: Option<String>,
    /// Secret that a Telegram callback must echo (24 hex). Never printed.
    pub nonce: String,
    /// Bearer of the one-time view link (32 hex). Never printed.
    pub view_token: String,
}

impl fmt::Debug for Held {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Held")
            .field("id", &self.id)
            .field("digest", &self.digest)
            .field("superseded", &self.superseded)
            .finish_non_exhaustive()
    }
}

struct Inner {
    pending: HashMap<String, Entry>,
    done: HashMap<String, Done>,
    done_order: VecDeque<String>,
    /// Identity to the instant its cooldown ends.
    cooldown: HashMap<String, Instant>,
    /// Set by `drain_pending`: no new entry is admitted.
    closed: bool,
    /// Next admission sequence number.
    next_seq: u64,
    /// Reservations of `fail_closed` admission (id to identity): counted toward the caps, never
    /// visible as entries.
    reserved: HashMap<String, String>,
    /// Lower-tier pending entry IDs pledged to live `fail_closed` reservations (reservation id
    /// to victim ids), so concurrent higher-tier reserves cannot over-commit the same victim.
    reserved_victims: HashMap<String, Vec<String>>,
    /// Open forward claims of `fail_closed`.
    claiming: usize,
}

impl Inner {
    /// Move `id` out of `Pending` into a tombstone with `state`. Returns the entry.
    fn finish(&mut self, id: &str, state: State, superseded_by: Option<String>) -> Option<Entry> {
        let entry = self.pending.remove(id)?;
        self.done.insert(
            id.to_string(),
            Done {
                state,
                identity: entry.identity.clone(),
                superseded_by,
            },
        );
        self.done_order.push_back(id.to_string());
        while self.done_order.len() > DONE_MAX {
            if let Some(old) = self.done_order.pop_front() {
                self.done.remove(&old);
            }
        }
        Some(entry)
    }
}

/// Entries, cooldowns and the equality key, behind one mutex.
pub struct Table {
    limits: Limits,
    fingerprinter: digest::Fingerprinter,
    inner: Mutex<Inner>,
    /// Woken when the last open claim ends, for `wait_claims`.
    claims_idle: tokio::sync::Notify,
}

impl fmt::Debug for Table {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Table")
            .field("limits", &self.limits)
            .field("pending", &self.pending_len())
            .finish_non_exhaustive()
    }
}

impl Table {
    pub fn new(limits: Limits) -> Table {
        Table {
            limits,
            fingerprinter: digest::Fingerprinter::new(),
            inner: Mutex::new(Inner {
                pending: HashMap::new(),
                done: HashMap::new(),
                done_order: VecDeque::new(),
                cooldown: HashMap::new(),
                closed: false,
                next_seq: 0,
                reserved: HashMap::new(),
                reserved_victims: HashMap::new(),
                claiming: 0,
            }),
            claims_idle: tokio::sync::Notify::new(),
        }
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        }
    }

    /// Number of `Pending` entries.
    pub fn pending_len(&self) -> usize {
        self.lock().pending.len()
    }

    /// The state of `id`, if the table still knows it.
    pub fn state(&self, id: &str) -> Option<State> {
        let g = self.lock();
        if g.pending.contains_key(id) {
            Some(State::Pending)
        } else {
            g.done.get(id).map(|d| d.state)
        }
    }

    fn start_cooldown(&self, g: &mut Inner, identity: &str) {
        if !self.limits.cooldown.is_zero() {
            g.cooldown
                .insert(identity.to_string(), Instant::now() + self.limits.cooldown);
        }
    }

    pub(crate) fn risk_rank(risk: RiskLevel) -> u8 {
        match risk {
            RiskLevel::None => 0,
            RiskLevel::Orange => 1,
            RiskLevel::Red => 2,
        }
    }

    /// Compute a single complete, distinct eviction plan that satisfies **both**
    /// `max_per_identity` and `max_total` (accounting for live `pending`, `reserved`, and
    /// `reserved_victims` pledges) **without mutating the table**.
    ///
    /// Never double-counts a victim across both caps, and never returns a partial plan: if the
    /// full plan cannot satisfy both caps, returns `Err(Code::IdentityCap)` or
    /// `Err(Code::TableFull)` with zero victims touched.
    ///
    /// Residual risk: under `max_total` (`table_full`), a higher-tier request from an identity
    /// below its own per-identity cap may evict another identity's oldest lower-tier hold.
    fn plan_evictions(
        &self,
        g: &Inner,
        identity: &str,
        incoming: RiskLevel,
        check_per_identity: bool,
    ) -> Result<Vec<String>, Code> {
        let incoming_rank = Self::risk_rank(incoming);
        // Only count pledged victims that are still `Pending` (an entry may have been approved,
        // expired, or dropped after a reservation pledged it). Subtracting active pledges from
        // `pending + reserved` prevents double-counting a reserved slot together with the victim
        // it is pledged to replace.
        let pledged: HashSet<&str> = g
            .reserved_victims
            .values()
            .flat_map(|vs| vs.iter().map(String::as_str))
            .filter(|vid| g.pending.contains_key(*vid))
            .collect();
        // For `pledged_own`, only subtract live victims whose pledging reservation ALSO belongs
        // to `identity`. Cross-identity pledges offset `total`, never `identity`'s per-identity
        // cap, so another identity's reserve cannot let `identity` bypass `max_per_identity`.
        let pledged_own = g
            .reserved_victims
            .iter()
            .filter(|(rid, _)| g.reserved.get(*rid).is_some_and(|i| i == identity))
            .flat_map(|(_, vs)| vs.iter().map(String::as_str))
            .filter(|vid| g.pending.get(*vid).is_some_and(|e| e.identity == identity))
            .collect::<HashSet<&str>>()
            .len();
        let pledged_total = pledged.len();

        let raw_own = g
            .pending
            .values()
            .filter(|e| e.identity == identity)
            .count()
            + g.reserved.values().filter(|i| *i == identity).count();
        let raw_total = g.pending.len() + g.reserved.len();
        let own = raw_own.saturating_sub(pledged_own);
        let total = raw_total.saturating_sub(pledged_total);

        let own_need = if check_per_identity {
            (own + 1).saturating_sub(self.limits.max_per_identity)
        } else {
            0
        };
        let mut total_need = (total + 1).saturating_sub(self.limits.max_total);

        let mut victims: Vec<String> = Vec::new();
        let mut chosen: HashSet<String> = HashSet::new();

        if own_need > 0 {
            if incoming_rank == 0 {
                return Err(Code::IdentityCap);
            }
            let mut candidates: Vec<(u64, &str)> = g
                .pending
                .iter()
                .filter(|(id, e)| {
                    e.identity == identity
                        && Self::risk_rank(e.req.risk) < incoming_rank
                        && !pledged.contains(id.as_str())
                })
                .map(|(id, e)| (e.seq, id.as_str()))
                .collect();
            candidates.sort_by_key(|(seq, _)| *seq);
            if candidates.len() < own_need {
                return Err(Code::IdentityCap);
            }
            for (_, id) in candidates.into_iter().take(own_need) {
                let owned = id.to_string();
                chosen.insert(owned.clone());
                victims.push(owned);
            }
            // Each evicted same-identity entry frees both a per-identity slot and a total slot.
            total_need = total_need.saturating_sub(victims.len());
        }

        if total_need > 0 {
            if incoming_rank == 0 {
                return Err(Code::TableFull);
            }
            let mut candidates: Vec<(bool, u64, &str)> = g
                .pending
                .iter()
                .filter(|(id, e)| {
                    Self::risk_rank(e.req.risk) < incoming_rank
                        && !pledged.contains(id.as_str())
                        && !chosen.contains(id.as_str())
                })
                .map(|(id, e)| (e.identity != identity, e.seq, id.as_str()))
                .collect();
            // Prefer same-identity victims first, then oldest overall.
            candidates.sort_by_key(|(other_id, seq, _)| (*other_id, *seq));
            if candidates.len() < total_need {
                return Err(Code::TableFull);
            }
            for (_, _, id) in candidates.into_iter().take(total_need) {
                let owned = id.to_string();
                chosen.insert(owned.clone());
                victims.push(owned);
            }
        }

        Ok(victims)
    }

    /// Execute a complete eviction plan returned by [`Self::plan_evictions`].
    /// Preemption does **not** start cooldown for any evicted identity.
    fn apply_evictions(g: &mut Inner, victims: Vec<String>) {
        for victim_id in victims {
            if let Some(mut old) = g.finish(&victim_id, State::Expired, None) {
                if let Some(tx) = old.tx.take() {
                    let _ = tx.send(Decision::Preempted);
                }
            }
        }
    }

    /// Compute and execute a complete eviction plan atomically under the table lock.
    fn enforce_caps_with_preemption(
        &self,
        g: &mut Inner,
        identity: &str,
        incoming: RiskLevel,
        check_per_identity: bool,
    ) -> Result<(), Code> {
        let victims = self.plan_evictions(g, identity, incoming, check_per_identity)?;
        Self::apply_evictions(g, victims);
        Ok(())
    }

    /// Admit a new hold, in the order of design 3.4 step 5: cooldown, then dedupe, then the caps.
    ///
    /// `persist` writes the fallible `held` audit record. It runs under the table lock, after
    /// every check passed and before anything changes, so a failure refuses with
    /// `audit_unavailable` and leaves the table as it was: no entry, no supersede, no cooldown.
    /// It receives the new id and the audit digest and must not call back into the table.
    pub fn admit<F>(&self, identity: &str, req: Arc<HeldRequest>, persist: F) -> Admission
    where
        F: FnOnce(&str, &str) -> io::Result<()>,
    {
        let fingerprint = self.fingerprinter.fingerprint(&req);
        let digest = digest::audit_digest(&req);
        let now = Instant::now();
        let mut g = self.lock();
        if g.closed {
            return Admission::Refused(Code::Shutdown);
        }
        g.cooldown.retain(|_, until| *until > now);
        if g.cooldown.contains_key(identity) {
            return Admission::Refused(Code::Cooldown);
        }
        let duplicate = g
            .pending
            .iter()
            .find(|(_, e)| e.identity == identity && e.fingerprint == fingerprint)
            .map(|(id, _)| id.clone());
        if duplicate.is_none() {
            if let Err(code) = self.plan_evictions(&g, identity, req.risk, true) {
                return Admission::Refused(code);
            }
        }
        let id = digest::random_hex(16);
        let nonce = digest::random_hex(12);
        let view_token = digest::random_hex(16);
        if persist(&id, &digest).is_err() {
            return Admission::Refused(Code::AuditUnavailable);
        }
        if duplicate.is_none() {
            if let Err(code) = self.enforce_caps_with_preemption(&mut g, identity, req.risk, true) {
                return Admission::Refused(code);
            }
        }
        if let Some(old_id) = &duplicate {
            if let Some(mut old) = g.finish(old_id, State::Superseded, Some(id.clone())) {
                if let Some(tx) = old.tx.take() {
                    let _ = tx.send(Decision::Superseded { newest: id.clone() });
                }
            }
            // Older tombstones that pointed at the replaced entry now point at the newest one.
            for d in g.done.values_mut() {
                if d.superseded_by.as_deref() == Some(old_id.as_str()) {
                    d.superseded_by = Some(id.clone());
                }
            }
        }
        let (tx, rx) = oneshot::channel();
        let seq = g.next_seq;
        g.next_seq += 1;
        g.pending.insert(
            id.clone(),
            Entry {
                seq,
                held_at: now,
                identity: identity.to_string(),
                fingerprint,
                digest: digest.clone(),
                req,
                tx: Some(tx),
                nonce: nonce.clone(),
                view_token: view_token.clone(),
                github_card: None,
            },
        );
        Admission::Held(Held {
            id,
            digest,
            decision: rx,
            superseded: duplicate,
            nonce,
            view_token,
        })
    }

    /// Admit a new hold in async mode (`muse-async-poll.md`): the `held` record comes first,
    /// then the admission checks. There is no fingerprint dedupe and no supersede, so every
    /// request is an independent entry.
    ///
    /// `persist` runs under the table lock, before the cooldown and cap checks. A failed write
    /// refuses with `audit_unavailable` and leaves no entry. A refusal after the write leaves the
    /// `held` record in the log, so `refused` then writes the terminal record for the same id and
    /// digest with the refusal's code, under the same lock, before the refusal is returned.
    pub fn admit_async<F, R>(
        &self,
        identity: &str,
        req: Arc<HeldRequest>,
        persist: F,
        refused: R,
    ) -> Admission
    where
        F: FnOnce(&str, &str) -> io::Result<()>,
        R: FnOnce(&str, &str, Code),
    {
        let fingerprint = self.fingerprinter.fingerprint(&req);
        let digest = digest::audit_digest(&req);
        let now = Instant::now();
        let mut g = self.lock();
        if g.closed {
            return Admission::Refused(Code::Shutdown);
        }
        let id = digest::random_hex(16);
        if persist(&id, &digest).is_err() {
            return Admission::Refused(Code::AuditUnavailable);
        }
        g.cooldown.retain(|_, until| *until > now);
        let refusal = if g.cooldown.contains_key(identity) {
            Some(Code::Cooldown)
        } else {
            self.enforce_caps_with_preemption(&mut g, identity, req.risk, true)
                .err()
        };
        if let Some(code) = refusal {
            refused(&id, &digest, code);
            return Admission::Refused(code);
        }
        let nonce = digest::random_hex(12);
        let view_token = digest::random_hex(16);
        let (tx, rx) = oneshot::channel();
        let seq = g.next_seq;
        g.next_seq += 1;
        g.pending.insert(
            id.clone(),
            Entry {
                seq,
                held_at: now,
                identity: identity.to_string(),
                fingerprint,
                digest: digest.clone(),
                req,
                tx: Some(tx),
                nonce: nonce.clone(),
                view_token: view_token.clone(),
                github_card: None,
            },
        );
        Admission::Held(Held {
            id,
            digest,
            decision: rx,
            superseded: None,
            nonce,
            view_token,
        })
    }

    /// Approve `id` for `approver` and wait for the handler's confirmation, with no policy
    /// re-check. The approval listener uses [`Table::approve_if`].
    ///
    /// The first transition out of `Pending` wins, so two concurrent approves give one result
    /// from the handler and `AlreadyDecided` for the other.
    pub async fn approve(&self, id: &str, approver: &str) -> ApproveResult {
        self.approve_if(id, approver, |_, _| true).await
    }

    /// Like [`Table::approve`], but `still_held(identity, request)` is asked first, under the
    /// table lock. The callback must read the policy itself, when it is called: a snapshot
    /// taken before the call is a view the table lock does not protect. When it answers `false` the entry is dropped (the caller gets
    /// `dropped_on_reload`, nothing is sent upstream) and the result is `PolicyChanged`, so an
    /// approval can never run a permission the policy no longer gives.
    pub async fn approve_if(
        &self,
        id: &str,
        approver: &str,
        still_held: impl FnOnce(&str, &HeldRequest) -> bool,
    ) -> ApproveResult {
        let confirmed = {
            let mut g = self.lock();
            let keep = g.pending.get(id).map(|e| still_held(&e.identity, &e.req));
            if keep == Some(false) {
                if let Some(mut entry) = g.finish(id, State::Dropped, None) {
                    if let Some(tx) = entry.tx.take() {
                        let _ = tx.send(Decision::Dropped);
                    }
                }
                return ApproveResult::PolicyChanged;
            }
            match g.finish(id, State::Approved, None) {
                Some(mut entry) => {
                    let (ctx, crx) = oneshot::channel();
                    let decision = Decision::Approved {
                        approver: approver.to_string(),
                        confirm: ConfirmTx(ctx),
                        github_card: entry.github_card.clone().map(Box::new),
                    };
                    match entry.tx.take().map(|tx| tx.send(decision)) {
                        Some(Ok(())) => crx,
                        // The handler is already gone, so nothing can be sent.
                        _ => return ApproveResult::ApprovedButAbandoned,
                    }
                }
                None => return Self::approve_when_decided(&g, id),
            }
        };
        Self::await_confirm(confirmed).await
    }

    /// Like [`Table::approve_if`], but when `still_ok` returns `false` the entry is **NOT**
    /// dropped: it remains pending in manual hold so the owner can still approve or deny it.
    ///
    /// Returns `None` when `still_ok` returned `false` (cancelled back to manual hold), or
    /// `Some(ApproveResult)` once the transition was attempted.
    pub async fn try_approve_keep_hold(
        &self,
        id: &str,
        approver: &str,
        still_ok: impl FnOnce(&str, &HeldRequest) -> bool,
    ) -> Option<ApproveResult> {
        let confirmed = {
            let mut g = self.lock();
            if g.pending.get(id).map(|e| still_ok(&e.identity, &e.req)) == Some(false) {
                return None;
            }
            match g.finish(id, State::Approved, None) {
                Some(mut entry) => {
                    let (ctx, crx) = oneshot::channel();
                    let decision = Decision::Approved {
                        approver: approver.to_string(),
                        confirm: ConfirmTx(ctx),
                        github_card: entry.github_card.clone().map(Box::new),
                    };
                    match entry.tx.take().map(|tx| tx.send(decision)) {
                        Some(Ok(())) => crx,
                        _ => return Some(ApproveResult::ApprovedButAbandoned),
                    }
                }
                None => return Some(Self::approve_when_decided(&g, id)),
            }
        };
        Some(Self::await_confirm(confirmed).await)
    }

    /// Wait up to [`CONFIRM_TIMEOUT`] for the handler's answer to an approve that already won.
    pub async fn await_confirm(confirmed: oneshot::Receiver<Confirm>) -> ApproveResult {
        match tokio::time::timeout(CONFIRM_TIMEOUT, confirmed).await {
            Ok(Ok(Confirm::Started)) => ApproveResult::Success,
            Ok(Ok(Confirm::Abandoned)) | Ok(Err(_)) => ApproveResult::ApprovedButAbandoned,
            Ok(Ok(Confirm::AuditUnavailable)) => ApproveResult::AuditUnavailable,
            Ok(Ok(Confirm::ConnectFailed)) => ApproveResult::ConnectFailed,
            Ok(Ok(Confirm::PolicyChanged)) => ApproveResult::PolicyChanged,
            Err(_) => ApproveResult::ApprovedUnconfirmed,
        }
    }

    fn approve_when_decided(g: &Inner, id: &str) -> ApproveResult {
        match g.done.get(id) {
            None => ApproveResult::NotFound,
            Some(d) => match d.state {
                State::Approved | State::Denied | State::Pending => ApproveResult::AlreadyDecided,
                State::Expired => ApproveResult::Expired,
                State::Dropped => ApproveResult::Dropped,
                State::Abandoned => ApproveResult::Gone,
                State::Superseded => ApproveResult::Superseded {
                    newest: d.superseded_by.clone().unwrap_or_default(),
                },
            },
        }
    }

    /// Deny `id`. A human deny starts the identity's cooldown and frees the slot at once.
    pub fn deny(&self, id: &str, approver: &str) -> DenyResult {
        let mut g = self.lock();
        match g.finish(id, State::Denied, None) {
            Some(mut entry) => {
                self.start_cooldown(&mut g, &entry.identity);
                if let Some(tx) = entry.tx.take() {
                    let _ = tx.send(Decision::Denied {
                        approver: approver.to_string(),
                    });
                }
                DenyResult::Denied
            }
            None => match g.done.get(id) {
                None => DenyResult::NotFound,
                Some(d) => match d.state {
                    State::Approved | State::Denied | State::Pending => DenyResult::AlreadyDecided,
                    State::Expired => DenyResult::Expired,
                    State::Dropped => DenyResult::Dropped,
                    State::Abandoned => DenyResult::Gone,
                    State::Superseded => DenyResult::Superseded {
                        newest: d.superseded_by.clone().unwrap_or_default(),
                    },
                },
            },
        }
    }

    /// `hold_secs` elapsed. Called by the handler whose timer fired. Returns `true` when the
    /// entry moved to `Expired`; `false` means another transition won first and the decision is
    /// already in the handler's channel. Expiry does **not** start cooldown — only a human deny
    /// triggers cooldown.
    pub fn expire(&self, id: &str) -> bool {
        let mut g = self.lock();
        g.finish(id, State::Expired, None).is_some()
    }

    /// The caller went away. Called from the handler's drop guard. Returns `true` when the entry
    /// moved to `Abandoned`; `false` when a decision already won (the handler then sees it as
    /// `abandoned_after_approve`, or has nothing to do). No cooldown.
    pub fn abandon(&self, id: &str) -> bool {
        self.lock().finish(id, State::Abandoned, None).is_some()
    }

    fn drop_where<P, D>(&self, mut pred: P, decision: D) -> usize
    where
        P: FnMut(&str, &HeldRequest) -> bool,
        D: Fn() -> Decision,
    {
        let mut g = self.lock();
        let ids: Vec<String> = g
            .pending
            .iter()
            .filter(|(_, e)| pred(&e.identity, &e.req))
            .map(|(id, _)| id.clone())
            .collect();
        for id in &ids {
            if let Some(mut e) = g.finish(id, State::Dropped, None) {
                if let Some(tx) = e.tx.take() {
                    let _ = tx.send(decision());
                }
            }
        }
        ids.len()
    }

    /// A policy reload kept only the identities in `present`: drop the `Pending` entries of the
    /// others. Entries of identities that remain are untouched. Returns the number dropped.
    pub fn drop_identities_missing(&self, present: &HashSet<String>) -> usize {
        self.drop_where(
            |identity, _| !present.contains(identity),
            || Decision::Dropped,
        )
    }

    /// A policy reload: drop every `Pending` entry for which `still_held(identity, request)` is
    /// false, that is, whose identity, route, method or path no longer yields a hold. Returns
    /// the number dropped.
    pub fn drop_unless(&self, mut still_held: impl FnMut(&str, &HeldRequest) -> bool) -> usize {
        self.drop_where(|i, r| !still_held(i, r), || Decision::Dropped)
    }

    /// The policy file went away: drop every `Pending` entry.
    pub fn drop_all(&self) -> usize {
        self.drop_where(|_, _| true, || Decision::Dropped)
    }

    /// Shutdown: answer every `Pending` entry `Shutdown` and refuse new admissions. An approved
    /// entry that has not yet claimed its start (`claim_start`) is refused at the claim; one that
    /// has claimed runs on in its handler.
    pub fn drain_pending(&self) -> usize {
        self.lock().closed = true;
        self.drop_where(|_, _| true, || Decision::Shutdown)
    }

    /// An approved request asks to start its forward (design 3.7). The closed check and `f`, the
    /// `forward_started` write, run under the table lock that `drain_pending` takes to close the
    /// table, so shutdown either comes before the claim (`Ok(false)`, nothing is written) or
    /// after the whole claim (`Ok(true)`), never between the check and the write. `f` must not
    /// call back into the table.
    pub fn claim_start<E>(&self, f: impl FnOnce() -> Result<(), E>) -> Result<bool, E> {
        let g = self.lock();
        if g.closed {
            return Ok(false);
        }
        f()?;
        drop(g);
        Ok(true)
    }

    /// A Telegram callback for `id`. Under one lock: the entry must be `Pending`, `nonce` must
    /// match its nonce, and for an approve the policy must still hold it (`still_held`, read
    /// inside the lock as in [`Table::approve_if`]). Any refusal changes nothing, except that a
    /// failed policy check drops the entry, exactly as the approval page's approve does. A deny
    /// starts the identity's cooldown, as [`Table::deny`] does.
    pub fn transition_by_callback(
        &self,
        id: &str,
        nonce: &str,
        action: CallbackAction,
        approver: &str,
        still_held: impl FnOnce(&str, &HeldRequest) -> bool,
    ) -> CallbackTransition {
        let mut g = self.lock();
        let keep = match g.pending.get(id) {
            None => return CallbackTransition::Refused(CallbackRefusal::NoLiveEntry),
            Some(e) => {
                if !digest::ct_eq(&e.nonce, nonce) {
                    return CallbackTransition::Refused(CallbackRefusal::NonceMismatch);
                }
                match action {
                    CallbackAction::Deny => true,
                    CallbackAction::Approve => still_held(&e.identity, &e.req),
                }
            }
        };
        if !keep {
            if let Some(mut entry) = g.finish(id, State::Dropped, None) {
                if let Some(tx) = entry.tx.take() {
                    let _ = tx.send(Decision::Dropped);
                }
            }
            return CallbackTransition::Refused(CallbackRefusal::PolicyChanged);
        }
        match action {
            CallbackAction::Deny => {
                let Some(mut entry) = g.finish(id, State::Denied, None) else {
                    return CallbackTransition::Refused(CallbackRefusal::NoLiveEntry);
                };
                self.start_cooldown(&mut g, &entry.identity);
                if let Some(tx) = entry.tx.take() {
                    let _ = tx.send(Decision::Denied {
                        approver: approver.to_string(),
                    });
                }
                CallbackTransition::Denied
            }
            CallbackAction::Approve => {
                let Some(mut entry) = g.finish(id, State::Approved, None) else {
                    return CallbackTransition::Refused(CallbackRefusal::NoLiveEntry);
                };
                let (ctx, crx) = oneshot::channel();
                let decision = Decision::Approved {
                    approver: approver.to_string(),
                    confirm: ConfirmTx(ctx),
                    github_card: entry.github_card.clone().map(Box::new),
                };
                match entry.tx.take().map(|tx| tx.send(decision)) {
                    Some(Ok(())) => CallbackTransition::ApproveStarted(crx),
                    // The handler is already gone, so nothing can be sent.
                    _ => CallbackTransition::Refused(CallbackRefusal::NoLiveEntry),
                }
            }
        }
    }

    /// The view of the `Pending` entry whose one-time view token is `token`. Every token is
    /// compared in constant time and the scan does not stop at a match. An entry that left
    /// `Pending` no longer holds its token, so an ended hold answers `None`.
    pub fn view_by_token(&self, token: &str) -> Option<View> {
        let g = self.lock();
        let mut hit: Option<String> = None;
        for (id, e) in &g.pending {
            if digest::ct_eq(&e.view_token, token) {
                hit = Some(id.clone());
            }
        }
        let id = hit?;
        view_in(&g, &id, self.limits.hold).filter(|v| v.state == State::Pending)
    }

    /// Test-only: the nonce and view token of a `Pending` entry.
    #[cfg(test)]
    pub(crate) fn test_secrets(&self, id: &str) -> Option<(String, String)> {
        let g = self.lock();
        g.pending
            .get(id)
            .map(|e| (e.nonce.clone(), e.view_token.clone()))
    }

    /// The `Pending` entries in admission order, as the approval API may show them.
    pub fn list(&self) -> Vec<View> {
        let mut ids: Vec<(u64, String)> = {
            let g = self.lock();
            g.pending
                .iter()
                .map(|(id, e)| (e.seq, id.clone()))
                .collect()
        };
        ids.sort();
        ids.iter().filter_map(|(_, id)| self.view(id)).collect()
    }

    /// What the approval API may show about `id`. Credential header values are left out, and
    /// request content is present only while the entry is `Pending`.
    /// Attach a built GitHub approval card to a still-pending entry.
    pub fn set_github_card(&self, id: &str, card: ap_core::github::GitHubCard) {
        let mut g = self.lock();
        if let Some(e) = g.pending.get_mut(id) {
            e.github_card = Some(card);
        }
    }

    pub fn view(&self, id: &str) -> Option<View> {
        view_in(&self.lock(), id, self.limits.hold)
    }
}

fn view_in(g: &Inner, id: &str, hold: Duration) -> Option<View> {
    if let Some(e) = g.pending.get(id) {
        let req = &e.req;
        let held = Instant::now().saturating_duration_since(e.held_at);
        let remaining = hold.saturating_sub(held);
        let content_type = req
            .headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("content-type"))
            .map(|(_, v)| String::from_utf8_lossy(v).into_owned());
        let body_text = String::from_utf8_lossy(&req.body);
        let body_lossy = std::str::from_utf8(&req.body).is_err();
        let headers = req
            .headers
            .iter()
            .map(|(n, v)| ViewHeader {
                name: n.clone(),
                value: if HeldRequest::is_credential(n) {
                    None
                } else {
                    Some(String::from_utf8_lossy(v).into_owned())
                },
            })
            .collect();
        return Some(View {
            id: id.to_string(),
            state: State::Pending,
            identity: e.identity.clone(),
            superseded_by: None,
            content: Some(ViewContent {
                method: req.method.clone(),
                route: req.route.clone(),
                upstream: req.upstream.authority(),
                path: redact_path(&req.path),
                query: req.query.clone(),
                content_type,
                body_len: req.body.len(),
                body_text: body_text.into_owned(),
                body_lossy,
                digest: e.digest.clone(),
                headers,
                held_secs: held.as_secs(),
                remaining_secs: remaining.as_secs(),
                github_card: e.github_card.clone(),
            }),
        });
    }
    g.done.get(id).map(|d| View {
        id: id.to_string(),
        state: d.state,
        identity: d.identity.clone(),
        superseded_by: d.superseded_by.clone(),
        content: None,
    })
}

#[cfg(test)]
mod tests;
