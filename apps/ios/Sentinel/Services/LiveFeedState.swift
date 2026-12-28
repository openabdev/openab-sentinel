import Foundation

/// An expired hold card retained in memory for display-only `"已過期"` rendering (#304).
/// Cleared on next cold launch, 24 hours after `expiredAt`, or when evicted past the 20-card cap.
struct RetainedExpiredCard: Equatable {
    let event: GateEvent
    let expiredAt: Date
}

/// Thread-contained live feed state for a single endpoint session.
/// Mirrors Android `LiveFeedState` (PR #190) so iOS and Android converge on the exact same
/// `status=pending` snapshot reconcile, ghost pruning, E13 non-resurrection, post-snapshot
/// live WS preservation, daemon cursor reset handling, and inert grey expired cards (#304).
final class LiveFeedState {
    /// Defense-in-depth cap on `snapshot.pending` count (`#450`, B10-F4).
    /// Matches the server's `passthrough.max_held_total` hard upper bound (`1_024`)
    /// and exceeds `DEFAULT_SNAPSHOT_GAP_THRESHOLD` (`500`) so legitimate full
    /// snapshots are accepted while malformed/hostile payloads fail closed.
    static let maxSnapshotPendingCount: Int = 1_024

    /// Consecutive non-decreasing same-epoch authoritative WS snapshots with
    /// `snapshotSeq < lastSeenSeq` required during cold start (before the persisted
    /// cursor has ever been confirmed by the server in this session) to conclude that
    /// the on-disk persisted `lastSeenSeq` is corrupted above the server head and
    /// re-anchor to the authoritative WS snapshot (#466).
    ///
    /// Live-session anti-rollback is NEVER relaxed: once any server message confirms
    /// the session cursor (`hasUnconfirmedPersistedCursor == false`), same-epoch
    /// snapshot regressions are rejected indefinitely.
    static let coldStartCorruptCursorRecoveryThreshold: Int = 3

    private(set) var activeEndpoint: String = ""
    private(set) var activeEpoch: UInt64 = 0
    private(set) var highestCursor: Int64 = 0
    private(set) var lastKnownInstanceId: String? = nil
    private(set) var syncEpoch: String? = nil
    private(set) var lastSeenSeq: UInt64 = 0
    private(set) var syncCaughtUp: Bool = false
    private(set) var needsColdStartSnapshot: Bool = false
    private(set) var currentEvents: [GateEvent] = []

    private let cursorSnapshotLock = NSLock()
    private var _syncCursorSnapshot: SyncCursorSnapshot = .initial

    /// Thread-safe snapshot of the latest committed `(syncEpoch, lastSeenSeq)` cursor (`#441`).
    /// Safe to read synchronously from `EventFeedSocket` background callbacks (zero deadlock risk).
    var syncCursorSnapshot: SyncCursorSnapshot {
        cursorSnapshotLock.lock()
        defer { cursorSnapshotLock.unlock() }
        return _syncCursorSnapshot
    }

    private func publishSyncCursorSnapshot() {
        let snapshot = SyncCursorSnapshot(
            epoch: syncEpoch,
            lastSeenSeq: syncEpoch != nil ? lastSeenSeq : 0
        )
        cursorSnapshotLock.lock()
        _syncCursorSnapshot = snapshot
        cursorSnapshotLock.unlock()
    }

    static func normalizeInstanceId(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
    private(set) var retainedExpiredCards: [RetainedExpiredCard] = []

    var retainedExpiredEvents: [GateEvent] {
        retainedExpiredCards.map(\.event)
    }

    var displayEvents: [GateEvent] {
        currentEvents + retainedExpiredEvents
    }

    private var decidedIds: Set<String> = []
    private(set) var expiredEventIds: Set<String> = []
    private var hasUnconfirmedPersistedCursor: Bool = false
    private var coldStartRegressionCount: Int = 0
    private var lastColdStartRegressionSeq: UInt64? = nil
    private var retiredEpochs: Set<String> = []
    private(set) var syncEpochGeneration: UInt64 = 0

    private func markSessionCursorConfirmed() {
        hasUnconfirmedPersistedCursor = false
        coldStartRegressionCount = 0
        lastColdStartRegressionSeq = nil
    }
    private var liveSeq: Int64 = 0
    private var eventLiveSeq: [String: Int64] = [:]

    func isKnownExpired(eventId: String) -> Bool {
        expiredEventIds.contains(eventId)
    }

    private func isRetainedExpired(eventId: String) -> Bool {
        retainedExpiredCards.contains(where: { $0.event.id == eventId })
    }

    /// Anchors the 24h retention clock to `min(serverExpiry, now)` (B2 F1 + B11 F2).
    static func effectiveExpiredAt(for event: GateEvent, now: Date) -> Date {
        min(event.expiry, now)
    }

    private func retainExpired(_ event: GateEvent, now: Date) {
        // Strict invariant: an event cannot coexist in both active pending and retained grey lists (B5 F1).
        currentEvents.removeAll { $0.id == event.id }
        expiredEventIds.insert(event.id)
        if isRetainedExpired(eventId: event.id) {
            pruneRetainedExpired(now: now)
            return
        }
        let anchor = Self.effectiveExpiredAt(for: event, now: now)
        retainedExpiredCards.insert(
            RetainedExpiredCard(event: event.markedExpired(), expiredAt: anchor),
            at: 0
        )
        retainedExpiredCards.sort { $0.expiredAt > $1.expiredAt }
        pruneRetainedExpired(now: now)
    }

    /// Enforces retention policy (#304): drops cards older than 24h after expiry
    /// and caps retained expired grey cards at 20 (evicting oldest first).
    /// Returns the number of cards evicted.
    @discardableResult
    func pruneRetainedExpired(now: Date = Date()) -> Int {
        let before = retainedExpiredCards.count
        retainedExpiredCards.removeAll { now.timeIntervalSince($0.expiredAt) >= GateEvent.expiredRetentionInterval }
        if retainedExpiredCards.count > GateEvent.maxRetainedExpiredCards {
            retainedExpiredCards = Array(retainedExpiredCards.prefix(GateEvent.maxRetainedExpiredCards))
        }
        return before - retainedExpiredCards.count
    }

    /// Permanently removes a retained expired grey card from local display state (#337).
    /// Also handles the pre-prune expiry-boundary race atomically: if the event is still in
    /// `currentEvents` with `status == .expired` or `isExpired(at: now)`, removes it, clears its
    /// live sequence, removes any retained copy, and writes both tombstones in one operation.
    /// Keeps the event tombstoned in `decidedIds`/`expiredEventIds` so subsequent snapshots
    /// or late WS frames cannot resurrect it. Never removes an active unexpired pending card.
    @discardableResult
    func dismissRetainedExpired(eventId: String, now: Date = Date()) -> Bool {
        if let pending = currentEvents.first(where: { $0.id == eventId }) {
            guard pending.status == .expired || pending.isExpired(at: now) else {
                return false
            }
            currentEvents.removeAll { $0.id == eventId }
            eventLiveSeq.removeValue(forKey: eventId)
            retainedExpiredCards.removeAll { $0.event.id == eventId }
            decidedIds.insert(eventId)
            expiredEventIds.insert(eventId)
            return true
        }
        let before = retainedExpiredCards.count
        retainedExpiredCards.removeAll { $0.event.id == eventId }
        let removed = retainedExpiredCards.count != before
        if removed {
            decidedIds.insert(eventId)
            expiredEventIds.insert(eventId)
        }
        return removed
    }

    /// Clears all retained expired grey cards (e.g. cold launch / session reset).
    func clearRetainedExpired() {
        retainedExpiredCards.removeAll()
    }

    func reset(
        endpoint: String,
        epoch: UInt64,
        initialCursor: Int64 = 0,
        initialInstanceId: String? = nil,
        initialSyncEpoch: String? = nil,
        initialLastSeenSeq: UInt64 = 0
    ) {
        activeEndpoint = endpoint
        activeEpoch = epoch
        highestCursor = max(0, initialCursor)
        lastKnownInstanceId = Self.normalizeInstanceId(initialInstanceId)
        syncEpoch = Self.normalizeInstanceId(initialSyncEpoch)
        lastSeenSeq = (syncEpoch != nil) ? initialLastSeenSeq : 0
        syncCaughtUp = false
        // Option A (#456): Cold start restoring a non-zero persisted cursor while the
        // in-memory pending deck is empty arms a forced initial Snapshot so still-pending
        // cards at seq <= lastSeenSeq are rehydrated without persisting card payloads.
        needsColdStartSnapshot = (syncEpoch != nil && lastSeenSeq > 0)
        hasUnconfirmedPersistedCursor = (syncEpoch != nil && lastSeenSeq > 0)
        coldStartRegressionCount = 0
        lastColdStartRegressionSeq = nil
        currentEvents.removeAll()
        retainedExpiredCards.removeAll()
        decidedIds.removeAll()
        expiredEventIds.removeAll()
        retiredEpochs.removeAll()
        syncEpochGeneration &+= 1
        liveSeq = 0
        eventLiveSeq.removeAll()
        publishSyncCursorSnapshot()
    }

    /// Applies a `ServerSyncMessage.snapshot` atomically (`#422`).
    /// - Replaces all `.live` pending cards with `snapshot.pending` (clearing stale local pending cards).
    /// - Strictly preserves `.localSimulated` cards so demo/simulated items are never wiped by server sync.
    /// - Sets `(syncEpoch, lastSeenSeq) = (snapshot.epoch, snapshot.snapshotSeq)`.
    @discardableResult
    func applySyncSnapshot(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        snapshot: SyncSnapshot,
        now: Date = Date(),
        onCursorPersisted: (_ syncEpoch: String, _ lastSeenSeq: UInt64) -> Void = { _, _ in },
        onAck: (_ seq: UInt64) -> Void = { _ in }
    ) -> SyncApplyResult {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return .ignoredInactive
        }
        // Fail closed on oversized snapshot.pending before any state mutation (B10-F4, #450).
        if snapshot.pending.count > Self.maxSnapshotPendingCount {
            return .resyncRequired(
                reason: .snapshotPendingOverflow(
                    count: snapshot.pending.count,
                    limit: Self.maxSnapshotPendingCount,
                    snapshotSeq: snapshot.snapshotSeq
                ),
                forceSnapshot: true
            )
        }
        guard let normalizedEpoch = Self.normalizeInstanceId(snapshot.epoch) else {
            return .resyncRequired(
                reason: .malformedFrame(frameType: "snapshot", detail: "blank_epoch"),
                forceSnapshot: true
            )
        }
        // Reject same-epoch rollback (B5-F2): never rewind lastSeenSeq or overwrite newer state.
        // Exception (#466): if the cursor came only from local disk on cold start (never confirmed
        // by any server message in this session) and the server delivers
        // `coldStartCorruptCursorRecoveryThreshold` consecutive non-decreasing authoritative WS
        // snapshots in the same epoch with `snapshotSeq < lastSeenSeq`, re-anchor to the
        // authoritative WS snapshot instead of looping forever. Live-session anti-rollback
        // (`hasUnconfirmedPersistedCursor == false`) is NEVER relaxed.
        if let existingEpoch = syncEpoch, existingEpoch == normalizedEpoch, snapshot.snapshotSeq < lastSeenSeq {
            var recoveredFromCorruptPersistedCursor = false
            if hasUnconfirmedPersistedCursor {
                if let prevObserved = lastColdStartRegressionSeq, snapshot.snapshotSeq < prevObserved {
                    // Server itself regressed/oscillated between retries: re-seed count = 1 from this new low.
                    coldStartRegressionCount = 1
                } else {
                    coldStartRegressionCount += 1
                }
                lastColdStartRegressionSeq = snapshot.snapshotSeq
                if coldStartRegressionCount >= Self.coldStartCorruptCursorRecoveryThreshold {
                    recoveredFromCorruptPersistedCursor = true
                }
            }
            if !recoveredFromCorruptPersistedCursor {
                return .resyncRequired(
                    reason: .snapshotRegression(
                        epoch: normalizedEpoch,
                        currentSeq: lastSeenSeq,
                        snapshotSeq: snapshot.snapshotSeq
                    ),
                    forceSnapshot: true
                )
            }
        }

        let preservedSimulated = currentEvents.filter(\.isLocalSimulated)
        let previousEpoch = syncEpoch
        let epochChanged = previousEpoch != nil && previousEpoch != normalizedEpoch
        if epochChanged {
            if let previousEpoch {
                retiredEpochs.insert(previousEpoch)
            }
            // Clear all per-epoch tombstones and retained expired cards together (B5-F1).
            decidedIds.removeAll()
            expiredEventIds.removeAll()
            retainedExpiredCards.removeAll()
        }
        // Authoritative WS snapshot (or accepted epoch transition) activates normalizedEpoch,
        // so remove it from retiredEpochs if the server legitimately rolled back/restored.
        retiredEpochs.remove(normalizedEpoch)
        if previousEpoch != normalizedEpoch {
            syncEpochGeneration &+= 1
        }

        var nextLive: [GateEvent] = []
        var seenIds: Set<String> = []
        for evt in snapshot.pending {
            // Resurrection guard aligned with Android (B4-F1 + B11-F3): suppress locally
            // decided or locally expired cards on same-epoch snapshots.
            if decidedIds.contains(evt.id) || expiredEventIds.contains(evt.id) || isRetainedExpired(eventId: evt.id) {
                continue
            }
            guard evt.status == .pending && !evt.isExpired(at: now) else {
                continue
            }
            if seenIds.insert(evt.id).inserted {
                nextLive.append(evt)
            }
        }
        let liveIds = Set(nextLive.map(\.id))
        // Deduplicate overlap between snapshot cards and retained expired cards (B5-F1).
        retainedExpiredCards.removeAll { liveIds.contains($0.event.id) }
        currentEvents = nextLive + preservedSimulated.filter { !liveIds.contains($0.id) }
        eventLiveSeq.removeAll()
        syncEpoch = normalizedEpoch
        lastSeenSeq = snapshot.snapshotSeq
        syncCaughtUp = true
        needsColdStartSnapshot = false
        markSessionCursorConfirmed()
        highestCursor = Int64(clamping: snapshot.snapshotSeq)
        publishSyncCursorSnapshot()
        pruneRetainedExpired(now: now)
        onCursorPersisted(normalizedEpoch, snapshot.snapshotSeq)
        onAck(snapshot.snapshotSeq)
        return .snapshotApplied(epoch: normalizedEpoch, snapshotSeq: snapshot.snapshotSeq)
    }

    /// Applies a `ServerSyncMessage.event` strictly and idempotently by `(epoch, seq)` (`#422`).
    /// - Epoch mismatch → returns `.resyncRequired(.epochMismatch, forceSnapshot: true)`.
    /// - `seq <= lastSeenSeq` → duplicate, ignored idempotently (no-op).
    /// - `seq > lastSeenSeq + 1` → protocol gap, MUST NOT silently skip → `.resyncRequired(.sequenceGap, forceSnapshot: false)`.
    /// - `seq == lastSeenSeq + 1` → applies upsert or terminal removal (clean no-op if unseen), advances `lastSeenSeq`, invokes `onAck`.
    @discardableResult
    func applySyncEvent(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        envelope: SyncEventEnvelope,
        now: Date = Date(),
        onCursorPersisted: (_ syncEpoch: String, _ lastSeenSeq: UInt64) -> Void = { _, _ in },
        onAck: (_ seq: UInt64) -> Void = { _ in },
        onAcceptedPending: (([GateEvent]) -> Void)? = nil
    ) -> SyncApplyResult {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return .ignoredInactive
        }
        // Validate envelope/payload ID integrity at ingress (B11-F4).
        guard envelope.eventId == envelope.payload.id else {
            return .resyncRequired(
                reason: .eventIdMismatch(
                    envelopeId: envelope.eventId,
                    payloadId: envelope.payload.id,
                    seq: envelope.seq
                ),
                forceSnapshot: true
            )
        }
        guard let receivedEpoch = Self.normalizeInstanceId(envelope.epoch) else {
            return .resyncRequired(
                reason: .malformedFrame(frameType: "event", detail: "blank_epoch"),
                forceSnapshot: true
            )
        }
        // Only Snapshot may establish syncEpoch (B10-F3).
        guard let expectedEpoch = syncEpoch else {
            return .resyncRequired(
                reason: .unestablishedEpoch(frameType: "event", receivedEpoch: receivedEpoch),
                forceSnapshot: true
            )
        }
        if receivedEpoch != expectedEpoch {
            return .resyncRequired(
                reason: .epochMismatch(expected: expectedEpoch, received: receivedEpoch),
                forceSnapshot: true
            )
        }
        if envelope.seq <= lastSeenSeq {
            return .duplicateIgnored(seq: envelope.seq)
        }
        let expectedSeq = lastSeenSeq &+ 1
        if envelope.seq > expectedSeq {
            return .resyncRequired(
                reason: .sequenceGap(expected: expectedSeq, received: envelope.seq),
                forceSnapshot: false
            )
        }

        let evt = envelope.payload
        var acceptedPending: [GateEvent] = []
        let existingLive = currentEvents.first(where: { $0.id == envelope.eventId && !$0.isLocalSimulated })

        switch evt.status {
        case .pending:
            if !evt.isExpired(at: now) {
                // Resurrection guard aligned with Android (B4-F1 + B11-F3):
                // suppress locally decided or locally expired cards.
                if decidedIds.contains(envelope.eventId)
                    || expiredEventIds.contains(envelope.eventId)
                    || isRetainedExpired(eventId: envelope.eventId) {
                    currentEvents.removeAll { $0.id == envelope.eventId && !$0.isLocalSimulated }
                    eventLiveSeq.removeValue(forKey: envelope.eventId)
                } else {
                    currentEvents.removeAll { $0.id == envelope.eventId && !$0.isLocalSimulated }
                    currentEvents.append(evt)
                    liveSeq += 1
                    eventLiveSeq[envelope.eventId] = liveSeq
                    acceptedPending.append(evt)
                }
            } else {
                eventLiveSeq.removeValue(forKey: envelope.eventId)
                expiredEventIds.insert(envelope.eventId)
                decidedIds.insert(envelope.eventId)
                if let existingLive {
                    retainExpired(existingLive, now: now)
                }
            }
        case .expired:
            eventLiveSeq.removeValue(forKey: envelope.eventId)
            expiredEventIds.insert(envelope.eventId)
            decidedIds.insert(envelope.eventId)
            if let existingLive {
                retainExpired(existingLive, now: now)
            }
        case .approved, .denied, .superseded, .unknown:
            eventLiveSeq.removeValue(forKey: envelope.eventId)
            decidedIds.insert(envelope.eventId)
            currentEvents.removeAll { $0.id == envelope.eventId && !$0.isLocalSimulated }
        }

        lastSeenSeq = envelope.seq
        needsColdStartSnapshot = false
        markSessionCursorConfirmed()
        highestCursor = max(highestCursor, Int64(clamping: envelope.seq))
        publishSyncCursorSnapshot()
        pruneRetainedExpired(now: now)
        onCursorPersisted(receivedEpoch, envelope.seq)
        onAck(envelope.seq)
        if !acceptedPending.isEmpty {
            onAcceptedPending?(acceptedPending)
        }
        return .eventApplied(seq: envelope.seq, eventId: envelope.eventId, status: evt.status)
    }

    /// Applies a `ServerSyncMessage.replayComplete` frame (`#422`).
    @discardableResult
    func applySyncReplayComplete(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        syncEpoch receivedEpochRaw: String,
        latestSeq: UInt64,
        onCursorPersisted: (_ syncEpoch: String, _ lastSeenSeq: UInt64) -> Void = { _, _ in }
    ) -> SyncApplyResult {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return .ignoredInactive
        }
        guard let receivedEpoch = Self.normalizeInstanceId(receivedEpochRaw) else {
            return .resyncRequired(
                reason: .malformedFrame(frameType: "replay_complete", detail: "blank_epoch"),
                forceSnapshot: true
            )
        }
        // Only Snapshot may establish syncEpoch (B10-F3).
        guard let expectedEpoch = syncEpoch else {
            return .resyncRequired(
                reason: .unestablishedEpoch(frameType: "replay_complete", receivedEpoch: receivedEpoch),
                forceSnapshot: true
            )
        }
        if receivedEpoch != expectedEpoch {
            return .resyncRequired(
                reason: .epochMismatch(expected: expectedEpoch, received: receivedEpoch),
                forceSnapshot: true
            )
        }
        // Never silently fast-forward past unreceived events (B11-F2).
        if latestSeq > lastSeenSeq {
            return .resyncRequired(
                reason: .sequenceGap(expected: lastSeenSeq, received: latestSeq),
                forceSnapshot: true
            )
        }
        syncCaughtUp = true
        needsColdStartSnapshot = false
        if latestSeq == lastSeenSeq {
            markSessionCursorConfirmed()
        }
        highestCursor = max(highestCursor, Int64(clamping: lastSeenSeq))
        onCursorPersisted(receivedEpoch, lastSeenSeq)
        return .replayComplete(epoch: receivedEpoch, latestSeq: latestSeq)
    }

    /// Handles a `ServerSyncMessage.gap` frame from the server (`#422`, hardened in `#450` B11-F5).
    /// Independently verifies `syncEpoch` before reporting a server gap so frames on an
    /// unestablished or mismatched epoch emit the exact epoch diagnostic and never mutate state.
    @discardableResult
    func applySyncGap(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        syncEpoch receivedEpochRaw: String,
        expectedSeq: UInt64,
        receivedSeq: UInt64
    ) -> SyncApplyResult {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return .ignoredInactive
        }
        let receivedEpoch = Self.normalizeInstanceId(receivedEpochRaw) ?? receivedEpochRaw
        // Only Snapshot may establish syncEpoch (B10-F3 / B11-F5).
        guard let expectedEpoch = syncEpoch else {
            return .resyncRequired(
                reason: .unestablishedEpoch(frameType: "gap", receivedEpoch: receivedEpoch),
                forceSnapshot: true
            )
        }
        if receivedEpoch != expectedEpoch {
            return .resyncRequired(
                reason: .epochMismatch(expected: expectedEpoch, received: receivedEpoch),
                forceSnapshot: true
            )
        }
        return .resyncRequired(
            reason: .serverGap(epoch: receivedEpoch, expected: expectedSeq, received: receivedSeq),
            forceSnapshot: true
        )
    }

    /// Applies any `ServerSyncMessage` using the single authoritative sync state machine (`#422`).
    @discardableResult
    func applySyncMessage(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        message: ServerSyncMessage,
        now: Date = Date(),
        onCursorPersisted: (_ syncEpoch: String, _ lastSeenSeq: UInt64) -> Void = { _, _ in },
        onAck: (_ seq: UInt64) -> Void = { _ in },
        onAcceptedPending: (([GateEvent]) -> Void)? = nil
    ) -> SyncApplyResult {
        switch message {
        case .snapshot(let snapshot):
            return applySyncSnapshot(
                endpoint: endpoint,
                epoch: epoch,
                isDemoMode: isDemoMode,
                snapshot: snapshot,
                now: now,
                onCursorPersisted: onCursorPersisted,
                onAck: onAck
            )
        case .event(let envelope):
            return applySyncEvent(
                endpoint: endpoint,
                epoch: epoch,
                isDemoMode: isDemoMode,
                envelope: envelope,
                now: now,
                onCursorPersisted: onCursorPersisted,
                onAck: onAck,
                onAcceptedPending: onAcceptedPending
            )
        case .replayComplete(let syncEpoch, let latestSeq):
            return applySyncReplayComplete(
                endpoint: endpoint,
                epoch: epoch,
                isDemoMode: isDemoMode,
                syncEpoch: syncEpoch,
                latestSeq: latestSeq,
                onCursorPersisted: onCursorPersisted
            )
        case .gap(let syncEpoch, let expectedSeq, let receivedSeq):
            return applySyncGap(
                endpoint: endpoint,
                epoch: epoch,
                isDemoMode: isDemoMode,
                syncEpoch: syncEpoch,
                expectedSeq: expectedSeq,
                receivedSeq: receivedSeq
            )
        }
    }

    /// Captures the live WS sequence marker immediately before issuing a REST snapshot request.
    /// Pass the returned token to `reconcileSnapshotIfActive` so undecided live WS events that
    /// arrive while the snapshot is in flight are preserved.
    func markSnapshotStart() -> Int64 {
        liveSeq
    }

    /// Merges live WS events if the session is still active.
    /// - Advances `highestCursor` and invokes `onCursorAdvanced` only for `cursor > 0`.
    /// - Never resurrects locally decided cards (E13).
    /// - Drops non-pending events and records `liveSeq` for pending events.
    @discardableResult
    func mergeEventsIfActive(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        incoming: [GateEvent],
        now: Date = Date(),
        onCursorAdvanced: (Int64) -> Void = { _ in },
        onAcceptedPending: (([GateEvent]) -> Void)? = nil
    ) -> Bool {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return false
        }
        var acceptedPending: [GateEvent] = []
        for evt in incoming {
            if evt.cursor > 0 {
                if evt.cursor > highestCursor {
                    highestCursor = evt.cursor
                }
                onCursorAdvanced(evt.cursor)
            }
            if decidedIds.contains(evt.id) || isRetainedExpired(eventId: evt.id) {
                currentEvents.removeAll { $0.id == evt.id }
                eventLiveSeq.removeValue(forKey: evt.id)
                continue
            }
            let existing = currentEvents.first(where: { $0.id == evt.id })
            currentEvents.removeAll { $0.id == evt.id }
            if evt.status == .pending && !evt.isExpired(at: now) {
                liveSeq += 1
                eventLiveSeq[evt.id] = liveSeq
                currentEvents.append(evt)
                acceptedPending.append(evt)
            } else {
                eventLiveSeq.removeValue(forKey: evt.id)
                if evt.status == .expired || evt.isExpired(at: now) {
                    decidedIds.insert(evt.id)
                    expiredEventIds.insert(evt.id)
                    if let existing {
                        retainExpired(existing, now: now)
                    }
                }
            }
        }
        pruneRetainedExpired(now: now)
        onAcceptedPending?(acceptedPending)
        return true
    }

    /// Replaces the buffered pending deck with a full `status=pending` server snapshot.
    /// - Prunes ghost cards that were already present at `snapshotStartSeq` and are absent from `snapshot`.
    /// - Preserves undecided live WS events that arrived after `snapshotStartSeq`.
    /// - Never resurrects locally decided cards (E13).
    /// - Never rolls cursor below the high-water mark of preserved post-snapshot live events.
    /// - Invokes `onCursorRegressed` when the server cursor regressed below `previousCursor`
    ///   (e.g. after a daemon restart) so the caller can force-reconnect the WebSocket.
    /// Single-writer REST snapshot ingress converging `GET /api/v1/events` headers
    /// (`x-sentinel-sync-epoch`, `x-sentinel-sync-seq`) into `LiveFeedState`'s monotonic
    /// `(syncEpoch, lastSeenSeq)` authority (`#441`):
    /// - Same `syncEpoch` and `syncSeq <= lastSeenSeq` -> stale REST response; idempotent no-op.
    /// - Same `syncEpoch` and `syncSeq > lastSeenSeq`, OR epoch changed, OR local `syncEpoch == nil`
    ///   -> delegates directly to `applySyncSnapshot(...)` (atomic REPLACE + monotonic advance).
    /// - Missing sync headers (pre-sync server fallback) -> only allowed when local `syncEpoch == nil`;
    ///   never permitted to overwrite an established sync epoch.
    @discardableResult
    func applyRestSnapshot(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        syncEpoch headerEpoch: String?,
        syncSeq headerSeq: UInt64?,
        oldestRetainedSeq: UInt64? = nil,
        expectedSyncEpochGeneration: UInt64? = nil,
        snapshot: [GateEvent],
        snapshotStartSeq: Int64? = nil,
        previousCursor: Int64? = nil,
        latestCursor: Int64? = nil,
        instanceId: String? = nil,
        now: Date = Date(),
        onCursorPersisted: (_ syncEpoch: String, _ lastSeenSeq: UInt64) -> Void = { _, _ in },
        onCursorReset: (Int64) -> Void = { _ in },
        onCursorRegressed: (Int64) -> Void = { _ in }
    ) -> RestSnapshotApplyResult {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return .ignoredInactive
        }

        if let normalizedEpoch = Self.normalizeInstanceId(headerEpoch),
           let headerSeq {
            if let existingEpoch = syncEpoch {
                if existingEpoch == normalizedEpoch {
                    if headerSeq <= lastSeenSeq {
                        return .staleIgnored(
                            currentEpoch: existingEpoch,
                            currentSeq: lastSeenSeq,
                            receivedSeq: headerSeq
                        )
                    }
                } else if retiredEpochs.contains(normalizedEpoch)
                    || (expectedSyncEpochGeneration != nil && expectedSyncEpochGeneration != syncEpochGeneration) {
                    // B11-F1: reject delayed REST responses carrying an already-retired epoch or
                    // an epoch transition raced against a newer committed epoch. Authoritative WS
                    // applySyncSnapshot still accepts legitimate server rollbacks/restores.
                    return .staleIgnored(
                        currentEpoch: existingEpoch,
                        currentSeq: lastSeenSeq,
                        receivedSeq: headerSeq
                    )
                }
            } else if retiredEpochs.contains(normalizedEpoch) {
                return .staleIgnored(
                    currentEpoch: normalizedEpoch,
                    currentSeq: lastSeenSeq,
                    receivedSeq: headerSeq
                )
            }
            let reason: SnapshotReason = (syncEpoch == nil)
                ? .initial
                : (syncEpoch == normalizedEpoch ? .requested : .epochMismatch)
            if let normalizedInstance = Self.normalizeInstanceId(instanceId) {
                lastKnownInstanceId = normalizedInstance
            }
            let result = applySyncSnapshot(
                endpoint: endpoint,
                epoch: epoch,
                isDemoMode: isDemoMode,
                snapshot: SyncSnapshot(
                    epoch: normalizedEpoch,
                    snapshotSeq: headerSeq,
                    oldestRetainedSeq: oldestRetainedSeq ?? 0,
                    reason: reason,
                    pending: snapshot
                ),
                now: now,
                onCursorPersisted: onCursorPersisted
            )
            switch result {
            case .snapshotApplied(let appliedEpoch, let appliedSeq):
                return .applied(syncEpoch: appliedEpoch, lastSeenSeq: appliedSeq)
            default:
                return .ignoredInactive
            }
        }

        // Pre-sync headerless fallback: never permitted to overwrite an established sync epoch.
        if let existingEpoch = syncEpoch {
            return .ignoredHeaderlessWhileSynced(
                currentEpoch: existingEpoch,
                currentSeq: lastSeenSeq
            )
        }

        let accepted = reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: epoch,
            isDemoMode: isDemoMode,
            snapshot: snapshot,
            snapshotStartSeq: snapshotStartSeq,
            previousCursor: previousCursor,
            latestCursor: latestCursor,
            instanceId: instanceId,
            now: now,
            onCursorReset: onCursorReset,
            onCursorRegressed: onCursorRegressed
        )
        if accepted {
            needsColdStartSnapshot = false
            return .applied(syncEpoch: nil, lastSeenSeq: nil)
        }
        return .ignoredInactive
    }

    @discardableResult
    func reconcileSnapshotIfActive(
        endpoint: String,
        epoch: UInt64,
        isDemoMode: Bool,
        snapshot: [GateEvent],
        snapshotStartSeq: Int64? = nil,
        previousCursor: Int64? = nil,
        latestCursor: Int64? = nil,
        instanceId: String? = nil,
        now: Date = Date(),
        onCursorReset: (Int64) -> Void = { _ in },
        onCursorRegressed: (Int64) -> Void = { _ in }
    ) -> Bool {
        guard !isDemoMode, epoch == activeEpoch, activeEndpoint == endpoint else {
            return false
        }
        let startSeq = snapshotStartSeq ?? liveSeq
        let prevCursor = previousCursor ?? highestCursor
        let normalizedInstanceId = Self.normalizeInstanceId(instanceId)
        let normalizedLatestCursor = latestCursor.flatMap { $0 >= 0 ? $0 : nil }
        let baselineCursor = max(max(0, prevCursor), highestCursor)

        // Compute post-snapshot live high-water before deciding regression so a live event
        // from the current boot prevents a false regression signal (matches Android PR #199).
        var postSnapshotLiveMax: Int64 = 0
        for existing in currentEvents {
            let seq = eventLiveSeq[existing.id] ?? -1
            if !decidedIds.contains(existing.id),
               !isRetainedExpired(eventId: existing.id),
               seq > startSeq,
               !existing.isExpired(at: now),
               existing.cursor > postSnapshotLiveMax {
                postSnapshotLiveMax = existing.cursor
            }
        }

        let instanceChanged = normalizedInstanceId != nil
            && lastKnownInstanceId != nil
            && normalizedInstanceId != lastKnownInstanceId
        let latestCursorRegressed = normalizedLatestCursor != nil
            && baselineCursor > 0
            && normalizedLatestCursor! < baselineCursor
            && postSnapshotLiveMax < baselineCursor
        if instanceChanged || latestCursorRegressed {
            decidedIds.removeAll()
        }

        var reconciledById: [String: GateEvent] = [:]
        var orderedIds: [String] = []
        var snapshotMax: Int64 = 0

        for evt in snapshot {
            if evt.cursor > snapshotMax {
                snapshotMax = evt.cursor
            }
            if decidedIds.contains(evt.id) || isRetainedExpired(eventId: evt.id) {
                continue
            }
            guard evt.status == .pending && !evt.isExpired(at: now) else {
                if evt.status == .expired || evt.isExpired(at: now) {
                    decidedIds.insert(evt.id)
                    expiredEventIds.insert(evt.id)
                    if let existing = currentEvents.first(where: { $0.id == evt.id }) {
                        retainExpired(existing, now: now)
                    }
                }
                continue
            }
            if reconciledById[evt.id] == nil {
                orderedIds.append(evt.id)
            }
            reconciledById[evt.id] = evt
        }

        // Preserve grey-card visibility for omitted existing events whose TTL already expired
        // before the 1s prune tick ran (B11 F3).
        let snapshotIds = Set(snapshot.map(\.id))
        for existing in currentEvents {
            if !snapshotIds.contains(existing.id),
               !decidedIds.contains(existing.id),
               existing.isExpired(at: now) {
                decidedIds.insert(existing.id)
                expiredEventIds.insert(existing.id)
                retainExpired(existing, now: now)
            }
        }

        // Preserve any undecided, unexpired live WS events that arrived after snapshotStartSeq.
        var preservedLiveIds: Set<String> = []
        for existing in currentEvents {
            let seq = eventLiveSeq[existing.id] ?? -1
            if !decidedIds.contains(existing.id),
               !isRetainedExpired(eventId: existing.id),
               seq > startSeq,
               !existing.isExpired(at: now) {
                if reconciledById[existing.id] == nil {
                    orderedIds.append(existing.id)
                }
                reconciledById[existing.id] = existing
                preservedLiveIds.insert(existing.id)
                if existing.cursor > postSnapshotLiveMax {
                    postSnapshotLiveMax = existing.cursor
                }
            }
        }

        let serverCursor = normalizedLatestCursor ?? snapshotMax
        let effectiveCursor: Int64
        let regressed: Bool
        switch (normalizedInstanceId, normalizedLatestCursor) {
        case (let inst?, let latest?):
            // 1. Both instance_id and latest_cursor present.
            lastKnownInstanceId = inst
            if instanceChanged || latestCursorRegressed {
                effectiveCursor = max(latest, postSnapshotLiveMax)
                regressed = true
            } else {
                effectiveCursor = max(baselineCursor, max(latest, postSnapshotLiveMax))
                regressed = false
            }
        case (let inst?, nil):
            // 2. Only instance_id present (latest_cursor absent or malformed).
            lastKnownInstanceId = inst
            if instanceChanged {
                effectiveCursor = max(snapshotMax, postSnapshotLiveMax)
                regressed = true
            } else {
                effectiveCursor = max(baselineCursor, max(snapshotMax, postSnapshotLiveMax))
                regressed = false
            }
        case (nil, let latest?):
            // 3. Only latest_cursor present (instance_id absent or malformed).
            if latestCursorRegressed {
                effectiveCursor = max(latest, postSnapshotLiveMax)
                regressed = true
            } else {
                effectiveCursor = max(baselineCursor, max(latest, postSnapshotLiveMax))
                regressed = false
            }
        case (nil, nil):
            // 4. Neither present (older server): preserve PR #190 heuristic.
            effectiveCursor = max(serverCursor, postSnapshotLiveMax)
            regressed = baselineCursor > 0
                && snapshotMax < baselineCursor
                && postSnapshotLiveMax < baselineCursor
        }

        currentEvents = orderedIds.compactMap { reconciledById[$0] }
        eventLiveSeq = eventLiveSeq.filter { preservedLiveIds.contains($0.key) }
        highestCursor = effectiveCursor
        pruneRetainedExpired(now: now)

        onCursorReset(effectiveCursor)
        if regressed {
            onCursorRegressed(effectiveCursor)
        }
        return true
    }

    /// Marks an event as locally decided so in-flight snapshots or late WS frames
    /// cannot resurrect it (E13).
    func removeEvent(eventId: String) {
        decidedIds.insert(eventId)
        eventLiveSeq.removeValue(forKey: eventId)
        currentEvents.removeAll { $0.id == eventId }
    }

    /// Locally transitions an expired card to the inert grey `"已過期"` retained list so stale
    /// snapshots or WS frames cannot resurrect it (#304).
    /// Distinct from an active deny: never sends a decision to the server.
    func discardExpiredEvent(eventId: String, fallbackEvent: GateEvent? = nil, now: Date = Date()) {
        let existing = currentEvents.first(where: { $0.id == eventId }) ?? fallbackEvent
        decidedIds.insert(eventId)
        expiredEventIds.insert(eventId)
        eventLiveSeq.removeValue(forKey: eventId)
        currentEvents.removeAll { $0.id == eventId }
        if let existing {
            retainExpired(existing, now: now)
        } else {
            pruneRetainedExpired(now: now)
        }
    }

    /// Proactively transitions buffered events whose `isExpired(at:)` is true at `now`
    /// into the inert grey `"已過期"` retained list (#304), and prunes retained cards past
    /// the 24h TTL or 20-card cap.
    /// Returns the newly expired events transitioned.
    @discardableResult
    func pruneExpired(now: Date = Date()) -> [GateEvent] {
        let expired = currentEvents.filter { $0.isExpired(at: now) }
        if !expired.isEmpty {
            let expiredIds = Set(expired.map(\.id))
            for evt in expired {
                decidedIds.insert(evt.id)
                expiredEventIds.insert(evt.id)
                eventLiveSeq.removeValue(forKey: evt.id)
                retainExpired(evt, now: now)
            }
            currentEvents.removeAll { expiredIds.contains($0.id) }
        }
        pruneRetainedExpired(now: now)
        return expired
    }
}
