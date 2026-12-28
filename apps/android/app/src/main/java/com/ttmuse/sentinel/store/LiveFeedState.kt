package com.ttmuse.sentinel.store

import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.net.ClientSyncMessage
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.net.ServerSyncMessage
import com.ttmuse.sentinel.net.SyncEventKind
import java.io.IOException
import java.util.concurrent.atomic.AtomicReference

/**
 * Immutable, thread-safe snapshot of the authoritative `#422` sync cursor owned by [LiveFeedState].
 * Transport adapters (e.g. `EventFeedSocket`) read this lock-free on background threads when
 * building `ClientSyncMessage.Hello`, eliminating mutable shadow cursor state (`#441`).
 */
data class SyncCursorSnapshot(
    val epoch: String? = null,
    val lastSeenSeq: Long = 0L
) {
    fun toHelloMessage(): ClientSyncMessage.Hello =
        ClientSyncMessage.Hello(
            epoch = epoch?.trim()?.takeIf { it.isNotEmpty() },
            lastSeenSeq = lastSeenSeq.coerceAtLeast(0L)
        )
}

/**
 * Explicit post-commit directives returned by [LiveFeedState.applySyncMessage] and
 * [LiveFeedState.applyRestSnapshot] so callers enforce persist-before-ack and
 * ack-after-apply structurally in one place (`#441`).
 */
sealed class SyncTransitionOutcome {
    data class Applied(
        val persistCursor: SyncCursorSnapshot? = null,
        val ackSeq: Long? = null,
        val deckReplaced: Boolean = false,
        val warning: String? = null
    ) : SyncTransitionOutcome()

    /** Idempotent duplicate WS event or stale REST snapshot (`same epoch && seq <= lastSeenSeq`). */
    data object Ignored : SyncTransitionOutcome()

    /** Session epoch, active endpoint, or Demo Mode guard rejected the write. */
    data object Inactive : SyncTransitionOutcome()

    /**
     * Protocol invariant violation or server-reported gap requiring a forced snapshot reconnect
     * (`Hello(epoch = null, last_seen_seq = 0)` without mutating [LiveFeedState] early).
     */
    data class RequestResync(
        val forceSnapshot: Boolean = true,
        val reason: String
    ) : SyncTransitionOutcome()
}

/**
 * An expired hold card retained in memory for display-only `"已過期"` rendering (#304).
 * Cleared on next cold launch, 24 hours after [expiredAtEpochMs], or when evicted past the 20-card cap.
 */
data class RetainedExpiredCard(
    val event: GateEvent,
    val expiredAtEpochMs: Long
)

/**
 * Shared client-side expiry policy for hold cards (#220, #304).
 * Once expired, a card is void and inert: gestures do not send decisions (fail-closed, display-only),
 * cards transition to grey `"已過期"` cards retained until the earlier of next cold launch or 24h
 * (capped at 20 most recent per device), and `410` / `event_expired` race responses show an explicit
 * expired message.
 */
object ExpiryPolicy {
    const val MESSAGE_EXPIRED = "此請求已過期"
    const val LABEL_EXPIRED = "已過期"
    const val RETENTION_MS: Long = 24L * 60L * 60L * 1000L
    const val MAX_RETAINED_EXPIRED: Int = 20

    enum class DecisionDispatchResult {
        PROCEED,
        LOCAL_DISCARD_EXPIRED
    }

    fun checkBeforeDecision(
        event: GateEvent,
        nowEpochMs: Long = System.currentTimeMillis()
    ): DecisionDispatchResult =
        if (event.isExpired(nowEpochMs)) {
            DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
        } else {
            DecisionDispatchResult.PROCEED
        }

    fun isExpiredHttpError(error: Throwable): Boolean =
        error is GateHttpException && error.isEventExpiredError

    fun isAlreadyResolvedHttpError(error: Throwable): Boolean =
        error is GateHttpException && error.isAlreadyResolvedError

    fun isEventNotFoundHttpError(error: Throwable): Boolean =
        error is GateHttpException && error.isEventNotFoundError

    /**
     * Authoritative pre-sign / post-biometric guard (#304 R1 B11 F1):
     * an event may only be signed when it is NOT tombstoned as expired, is still present in
     * [pendingEvents], and is unexpired at [nowEpochMs].
     */
    fun checkAuthoritativePending(
        eventId: String,
        pendingEvents: List<GateEvent>,
        isKnownExpired: Boolean,
        nowEpochMs: Long = System.currentTimeMillis()
    ): DecisionDispatchResult {
        if (isKnownExpired) return DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
        val current = pendingEvents.firstOrNull { it.id == eventId }
            ?: return DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
        return checkBeforeDecision(current, nowEpochMs)
    }

    /**
     * Anchors the 24h retention clock to `min(serverExpiry, now)` when the server expiry timestamp
     * parses cleanly (B2 F1 + B11 F2), falling back to [nowEpochMs] only if unparseable.
     */
    fun effectiveExpiredAtEpochMs(event: GateEvent, nowEpochMs: Long = System.currentTimeMillis()): Long {
        val serverExpiryMs = event.parseExpiryEpochMs()
        return if (serverExpiryMs != null && serverExpiryMs < nowEpochMs) serverExpiryMs else nowEpochMs
    }
}

/**
 * Epoch-guarded live event buffer preventing late catch-up, resync, or WebSocket
 * events from a previous endpoint (or while Demo Mode is active) from leaking
 * into the active profile's event deck (B6-F1).
 *
 * Also tracks:
 * - Locally decided event IDs per active session so an in-flight REST snapshot
 *   or stale WS frame cannot resurrect an already-decided card (E13).
 * - Per-event live arrival sequence numbers so a slow REST snapshot preserves
 *   undecided live WS events that arrived after the snapshot request began (B11 F1).
 */
class LiveFeedState {
    companion object {
        /**
         * Consecutive non-decreasing same-epoch authoritative WS snapshots with
         * `snapshotSeq < lastSeenSeq` required during cold start (before the persisted
         * cursor has ever been confirmed by the server in this session) to conclude that
         * the on-disk persisted `lastSeenSeq` is corrupted above the server head and
         * re-anchor to the authoritative WS snapshot (#466).
         *
         * Live-session anti-rollback is NEVER relaxed: once any server message confirms
         * the session cursor (`hasUnconfirmedPersistedCursor == false`), same-epoch
         * snapshot regressions are rejected indefinitely.
         */
        const val COLD_START_CORRUPT_CURSOR_RECOVERY_THRESHOLD: Int = 3
    }

    private var activeEpoch: Long = 0L
    private var activeEndpoint: String? = null
    private val events = mutableListOf<GateEvent>()
    private val retainedExpired = mutableListOf<RetainedExpiredCard>()
    private val decidedIds = mutableSetOf<String>()
    private val expiredEventIds = mutableSetOf<String>()
    private var liveSeq: Long = 0L
    private val eventLiveSeq = mutableMapOf<String, Long>()
    private var highestCursor: Long = 0L
    private var lastKnownInstanceId: String? = null
    private var syncEpoch: String? = null
    private var lastSeenSeq: Long = 0L
    private var syncCaughtUp: Boolean = false
    private var _needsColdStartSnapshot: Boolean = false
    private var hasUnconfirmedPersistedCursor: Boolean = false
    private var coldStartRegressionCount: Int = 0
    private var lastColdStartRegressionSeq: Long? = null
    private val retiredEpochs = mutableSetOf<String>()
    private var _syncEpochGeneration: Long = 0L
    private val publishedCursor = AtomicReference(SyncCursorSnapshot())

    val currentEpoch: Long get() = activeEpoch
    val syncEpochGeneration: Long get() = _syncEpochGeneration
    val currentEvents: List<GateEvent> get() = events.toList()
    val retainedExpiredEvents: List<GateEvent> get() = retainedExpired.map { it.event }
    val displayEvents: List<GateEvent> get() = events + retainedExpired.map { it.event }
    val currentSyncEpoch: String? get() = syncEpoch
    val currentLastSeenSeq: Long get() = lastSeenSeq
    val isSyncCaughtUp: Boolean get() = syncCaughtUp
    val needsColdStartSnapshot: Boolean get() = _needsColdStartSnapshot
    val syncCursorSnapshot: SyncCursorSnapshot get() = publishedCursor.get()

    private fun publishCursorSnapshot() {
        publishedCursor.set(SyncCursorSnapshot(epoch = syncEpoch, lastSeenSeq = lastSeenSeq))
    }

    private fun markSessionCursorConfirmed() {
        hasUnconfirmedPersistedCursor = false
        coldStartRegressionCount = 0
        lastColdStartRegressionSeq = null
    }

    fun isKnownExpired(eventId: String): Boolean =
        eventId in expiredEventIds

    private fun isRetainedExpired(eventId: String): Boolean =
        retainedExpired.any { it.event.id == eventId }

    private fun retainExpired(event: GateEvent, nowEpochMs: Long) {
        // Strict invariant: an event cannot coexist in both active pending and retained grey lists (B5 F1).
        events.removeAll { it.id == event.id }
        expiredEventIds.add(event.id)
        if (isRetainedExpired(event.id)) {
            pruneRetainedExpired(nowEpochMs)
            return
        }
        val expiredEvent = event.copy(status = EventStatus.EXPIRED)
        val anchorMs = ExpiryPolicy.effectiveExpiredAtEpochMs(event, nowEpochMs)
        retainedExpired.add(0, RetainedExpiredCard(event = expiredEvent, expiredAtEpochMs = anchorMs))
        retainedExpired.sortByDescending { it.expiredAtEpochMs }
        pruneRetainedExpired(nowEpochMs)
    }

    /**
     * Enforces retention policy (#304): drops cards older than 24h after expiry
     * and caps retained expired grey cards at 20 (evicting oldest first).
     * Returns the number of cards evicted.
     */
    fun pruneRetainedExpired(nowEpochMs: Long = System.currentTimeMillis()): Int {
        val before = retainedExpired.size
        retainedExpired.removeAll { nowEpochMs - it.expiredAtEpochMs >= ExpiryPolicy.RETENTION_MS }
        if (retainedExpired.size > ExpiryPolicy.MAX_RETAINED_EXPIRED) {
            retainedExpired.subList(ExpiryPolicy.MAX_RETAINED_EXPIRED, retainedExpired.size).clear()
        }
        return before - retainedExpired.size
    }

    /** Clears all retained expired grey cards (e.g. cold launch / session reset). */
    fun clearRetainedExpired() {
        retainedExpired.clear()
    }

    /**
     * Captures the current live sequence token right BEFORE starting a REST snapshot
     * request. Pass this token into [reconcileSnapshotIfActive] so any live WS event
     * that arrives while the snapshot is in-flight is preserved.
     */
    fun markSnapshotStart(): Long = liveSeq

    /**
     * Clears buffered events and advances the epoch for [endpoint] (or null when
     * unpaired / Demo Mode is active). Returns the new epoch token.
     */
    fun resetFor(
        endpoint: String?,
        initialInstanceId: String? = null,
        initialSyncEpoch: String? = null,
        initialLastSeenSeq: Long = 0L
    ): Long {
        activeEpoch += 1L
        activeEndpoint = endpoint
        events.clear()
        retainedExpired.clear()
        decidedIds.clear()
        expiredEventIds.clear()
        liveSeq = 0L
        eventLiveSeq.clear()
        highestCursor = 0L
        lastKnownInstanceId = initialInstanceId?.trim()?.takeIf { it.isNotEmpty() }
        syncEpoch = initialSyncEpoch?.trim()?.takeIf { it.isNotEmpty() }
        // Parity with iOS LiveFeedState.reset (#466): a non-zero seq without a valid
        // syncEpoch is meaningless and must be normalized to 0L.
        lastSeenSeq = if (syncEpoch != null) initialLastSeenSeq.coerceAtLeast(0L) else 0L
        syncCaughtUp = false
        // Option A (#456): Cold start restoring a non-zero persisted cursor while the
        // in-memory pending deck is empty arms a forced initial Snapshot so still-pending
        // cards at seq <= lastSeenSeq are rehydrated without persisting card payloads.
        _needsColdStartSnapshot = (syncEpoch != null && lastSeenSeq > 0L)
        hasUnconfirmedPersistedCursor = (syncEpoch != null && lastSeenSeq > 0L)
        coldStartRegressionCount = 0
        lastColdStartRegressionSeq = null
        retiredEpochs.clear()
        _syncEpochGeneration += 1L
        publishCursorSnapshot()
        return activeEpoch
    }

    /**
     * Single-owner ingress for all `#422` WebSocket sync protocol messages (`#441`).
     *
     * Enforces all protocol invariants in one authoritative place:
     * - `Snapshot`: atomic REPLACE (preserving `LOCAL_SIMULATED`), clears `decidedIds`,
     *   `expiredEventIds`, and retained expired cards on epoch change, requests forced-snapshot resync
     *   on same-epoch regression (`snapshotSeq < lastSeenSeq`), drops `EventStatus.UNKNOWN`
     *   fail-closed, updates [syncCursorSnapshot], and returns `Applied(persistCursor, ackSeq)`.
     * - `Event`: requires an established `syncEpoch` matching `message.epoch`, verifies
     *   `envelope.eventId == payload.id`, ignores duplicates (`seq <= lastSeenSeq`), requests
     *   replay-first resync (`forceSnapshot = false`, aligned with iOS `#453`) on gap
     *   (`seq > lastSeenSeq + 1`) without advancing state, applies strict `EventStatus` fail-closed
     *   and resurrection guard, updates [syncCursorSnapshot], and returns `Applied(persistCursor, ackSeq)`.
     * - `ReplayComplete`: rejects null/mismatched epoch (`B10-4`) and `latestSeq > lastSeenSeq` (`B11-3`)
     *   with `RequestResync` (never fast-forwards), otherwise marks caught-up.
     * - `Gap`: returns `RequestResync(forceSnapshot = true)` without mutating local cursor early.
     */
    fun applySyncMessage(
        endpoint: String,
        epoch: Long,
        isDemoMode: Boolean,
        message: ServerSyncMessage,
        nowEpochMs: Long = System.currentTimeMillis()
    ): SyncTransitionOutcome {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return SyncTransitionOutcome.Inactive
        }
        return when (message) {
            is ServerSyncMessage.Snapshot -> applyAuthoritativeSnapshot(
                snapshotEpochRaw = message.epoch,
                snapshotSeqRaw = message.snapshotSeq,
                pending = message.pending,
                isRestSnapshot = false,
                shouldAck = true,
                nowEpochMs = nowEpochMs
            )
            is ServerSyncMessage.Event -> applyAuthoritativeEvent(
                message = message,
                nowEpochMs = nowEpochMs
            )
            is ServerSyncMessage.ReplayComplete -> applyAuthoritativeReplayComplete(
                message = message
            )
            is ServerSyncMessage.Gap -> SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Server reported sync gap (epoch=${message.epoch}, expected=${message.expectedSeq}, received=${message.receivedSeq}); forcing resync"
            )
        }
    }

    /**
     * Converged REST `GET /api/v1/events` snapshot writer sharing the exact same monotonic
     * `(syncEpoch, lastSeenSeq)` authority as WebSocket sync (`#441`):
     * - When `(syncEpoch, syncSeq)` headers are present:
     *   - Same `syncEpoch` and `syncSeq <= lastSeenSeq` -> stale REST response (`Ignored`).
     *   - Same `syncEpoch` and `syncSeq > lastSeenSeq`, OR epoch changed, OR local `syncEpoch == null`
     *     -> atomic REPLACE + monotonic advance of `(syncEpoch, lastSeenSeq)` (never sends WS Ack).
     * - When sync headers are absent (pre-sync server fallback):
     *   - Only permitted while local `syncEpoch == null`; never allowed to overwrite an established
     *     sync epoch.
     */
    fun applyRestSnapshot(
        endpoint: String,
        epoch: Long,
        isDemoMode: Boolean,
        syncEpoch: String?,
        syncSeq: Long?,
        pending: List<GateEvent>,
        expectedSyncEpochGeneration: Long? = null,
        snapshotStartSeq: Long = liveSeq,
        previousCursor: Long = highestCursor,
        latestCursor: Long? = null,
        instanceId: String? = null,
        nowEpochMs: Long = System.currentTimeMillis(),
        onCursorReset: (Long) -> Unit = {},
        onCursorRegressed: (Long) -> Unit = {}
    ): SyncTransitionOutcome {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return SyncTransitionOutcome.Inactive
        }
        val normalizedEpoch = syncEpoch?.trim()?.takeIf { it.isNotEmpty() }
        val normalizedSeq = syncSeq?.takeIf { it >= 0L }
        if (normalizedEpoch != null && normalizedSeq != null) {
            return applyAuthoritativeSnapshot(
                snapshotEpochRaw = normalizedEpoch,
                snapshotSeqRaw = normalizedSeq,
                pending = pending,
                isRestSnapshot = true,
                shouldAck = false,
                expectedSyncEpochGeneration = expectedSyncEpochGeneration,
                nowEpochMs = nowEpochMs
            )
        }
        // Pre-sync headerless REST fallback: never permitted to overwrite an established sync epoch.
        if (this.syncEpoch != null) {
            return SyncTransitionOutcome.Ignored
        }
        reconcileLegacySnapshotInternal(
            snapshot = pending,
            snapshotStartSeq = snapshotStartSeq,
            previousCursor = previousCursor,
            latestCursor = latestCursor,
            instanceId = instanceId,
            nowEpochMs = nowEpochMs,
            onCursorReset = onCursorReset,
            onCursorRegressed = onCursorRegressed
        )
        _needsColdStartSnapshot = false
        return SyncTransitionOutcome.Applied(
            persistCursor = null,
            ackSeq = null,
            deckReplaced = true
        )
    }

    private fun applyAuthoritativeSnapshot(
        snapshotEpochRaw: String,
        snapshotSeqRaw: Long,
        pending: List<GateEvent>,
        isRestSnapshot: Boolean,
        shouldAck: Boolean,
        expectedSyncEpochGeneration: Long? = null,
        nowEpochMs: Long
    ): SyncTransitionOutcome {
        val snapshotEpoch = snapshotEpochRaw.trim()
        if (snapshotEpoch.isEmpty()) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Sync snapshot missing epoch; forcing resync"
            )
        }
        if (snapshotSeqRaw < 0L) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Sync snapshot has negative snapshot_seq=$snapshotSeqRaw; forcing resync"
            )
        }
        val normalizedSnapshotSeq = snapshotSeqRaw
        // B11-F4 + B4 twin parity (#453): reject delayed REST snapshots from already-retired epochs
        // OR carrying an epoch transition raced against a newer committed epoch (e.g. A -> C via WS
        // while delayed REST carrying unseen epoch B arrives), while keeping authoritative WS
        // snapshots able to recover after a server rollback/restore.
        if (isRestSnapshot) {
            if (snapshotEpoch in retiredEpochs) {
                return SyncTransitionOutcome.Ignored
            }
            if (syncEpoch != null && syncEpoch != snapshotEpoch &&
                expectedSyncEpochGeneration != null &&
                expectedSyncEpochGeneration != _syncEpochGeneration
            ) {
                return SyncTransitionOutcome.Ignored
            }
        }
        var coldStartRecoveryWarning: String? = null
        if (syncEpoch == snapshotEpoch) {
            if (isRestSnapshot) {
                if (normalizedSnapshotSeq <= lastSeenSeq) {
                    return SyncTransitionOutcome.Ignored
                }
            } else if (normalizedSnapshotSeq < lastSeenSeq) {
                // #466: If the cursor came only from local disk on cold start (never confirmed
                // by any server message in this session) and the server delivers
                // COLD_START_CORRUPT_CURSOR_RECOVERY_THRESHOLD consecutive non-decreasing
                // authoritative WS snapshots in the same epoch with snapshotSeq < lastSeenSeq,
                // re-anchor to the authoritative WS snapshot instead of looping forever.
                // Live-session anti-rollback (hasUnconfirmedPersistedCursor == false) is NEVER
                // relaxed and always returns RequestResync(forceSnapshot = true).
                var recoveredFromCorruptPersistedCursor = false
                if (hasUnconfirmedPersistedCursor) {
                    val prevObserved = lastColdStartRegressionSeq
                    if (prevObserved != null && normalizedSnapshotSeq < prevObserved) {
                        // Server itself regressed/oscillated between retries: re-seed count = 1 from this new low.
                        coldStartRegressionCount = 1
                    } else {
                        coldStartRegressionCount += 1
                    }
                    lastColdStartRegressionSeq = normalizedSnapshotSeq
                    if (coldStartRegressionCount >= COLD_START_CORRUPT_CURSOR_RECOVERY_THRESHOLD) {
                        recoveredFromCorruptPersistedCursor = true
                        coldStartRecoveryWarning =
                            "Recovered from corrupted persisted cursor in epoch=$snapshotEpoch (persisted=$lastSeenSeq -> snapshot=$normalizedSnapshotSeq)"
                    }
                }
                if (!recoveredFromCorruptPersistedCursor) {
                    // B4-F1: Same-epoch WS snapshot regression must trigger forced-snapshot recovery
                    // (aligned with iOS #427/#453) instead of silently looping on stale Hello seq.
                    return SyncTransitionOutcome.RequestResync(
                        forceSnapshot = true,
                        reason = "snapshot_regression: same-epoch WS snapshot seq=$normalizedSnapshotSeq < lastSeenSeq=$lastSeenSeq"
                    )
                }
            }
        }
        val previousSyncEpoch = syncEpoch
        if (previousSyncEpoch != null && previousSyncEpoch != snapshotEpoch) {
            retiredEpochs.add(previousSyncEpoch)
            // B4-F2: Three-way epoch-change cleanup aligned with iOS (#453).
            decidedIds.clear()
            expiredEventIds.clear()
            retainedExpired.clear()
        }
        retiredEpochs.remove(snapshotEpoch)
        if (previousSyncEpoch != snapshotEpoch) {
            _syncEpochGeneration += 1L
        }
        val unknownWarning = if (pending.any { it.status == EventStatus.UNKNOWN }) {
            "Sync snapshot contained event(s) with unknown status; dropped fail-closed"
        } else {
            null
        }
        val warning = listOfNotNull(coldStartRecoveryWarning, unknownWarning)
            .takeIf { it.isNotEmpty() }
            ?.joinToString("; ")
        val preservedLocalSimulated = events.filter { it.source == EventSource.LOCAL_SIMULATED }
        val replaced = LinkedHashMap<String, GateEvent>()
        var snapshotMaxCursor = 0L
        pending.forEach { evt ->
            if (evt.cursor > snapshotMaxCursor) {
                snapshotMaxCursor = evt.cursor
            }
            if (evt.id in decidedIds || evt.id in expiredEventIds || isRetainedExpired(evt.id)) {
                return@forEach
            }
            if (evt.status == EventStatus.PENDING && !evt.isExpired(nowEpochMs)) {
                replaced[evt.id] = evt
            }
        }
        events.clear()
        events.addAll(preservedLocalSimulated)
        events.addAll(replaced.values)
        eventLiveSeq.clear()
        highestCursor = snapshotMaxCursor
        syncEpoch = snapshotEpoch
        lastSeenSeq = normalizedSnapshotSeq
        syncCaughtUp = true
        _needsColdStartSnapshot = false
        markSessionCursorConfirmed()
        publishCursorSnapshot()
        pruneRetainedExpired(nowEpochMs)
        return SyncTransitionOutcome.Applied(
            persistCursor = SyncCursorSnapshot(epoch = snapshotEpoch, lastSeenSeq = normalizedSnapshotSeq),
            ackSeq = if (shouldAck) normalizedSnapshotSeq else null,
            deckReplaced = true,
            warning = warning
        )
    }

    private fun applyAuthoritativeEvent(
        message: ServerSyncMessage.Event,
        nowEpochMs: Long
    ): SyncTransitionOutcome {
        if (message.seq < 0L) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Sync event has negative seq=${message.seq}; forcing resync"
            )
        }
        val expectedEpoch = syncEpoch
        if (expectedEpoch == null || message.epoch.trim() != expectedEpoch) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Sync epoch mismatch (expected=${expectedEpoch ?: "none"}, got=${message.epoch}); forcing resync"
            )
        }
        if (message.eventId.isBlank() || message.payload.id.isBlank() || message.eventId != message.payload.id) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "Sync event ID mismatch (envelope=${message.eventId}, payload=${message.payload.id}); forcing resync"
            )
        }
        if (message.seq <= lastSeenSeq) {
            return SyncTransitionOutcome.Ignored
        }
        val expectedSeq = lastSeenSeq + 1L
        if (message.seq > expectedSeq) {
            // B4-F3: Replay-first reconnect from lastSeenSeq (aligned with iOS #453);
            // server replies with Gap/Snapshot if the replay window was exceeded.
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = false,
                reason = "Sync sequence gap (expected=$expectedSeq, received=${message.seq}); reconnecting for replay"
            )
        }

        val warning = if (message.payload.status == EventStatus.UNKNOWN) {
            "Unknown event status for ${message.eventId}; dropping fail-closed"
        } else {
            null
        }
        if (message.payload.cursor > highestCursor) {
            highestCursor = message.payload.cursor
        }
        val effectiveId = message.eventId
        val existing = events.firstOrNull { it.id == effectiveId && it.source != EventSource.LOCAL_SIMULATED }
        if (message.payload.status == EventStatus.PENDING && !message.payload.isExpired(nowEpochMs)) {
            if (effectiveId !in decidedIds && effectiveId !in expiredEventIds && !isRetainedExpired(effectiveId)) {
                events.removeAll { it.id == effectiveId && it.source != EventSource.LOCAL_SIMULATED }
                liveSeq += 1L
                eventLiveSeq[effectiveId] = liveSeq
                events.add(message.payload)
            }
        } else {
            // Terminal or unknown status (approved/denied/expired/superseded/unknown):
            // remove card or clean no-op if unseen; never render as actionable pending.
            events.removeAll { it.id == effectiveId && it.source != EventSource.LOCAL_SIMULATED }
            eventLiveSeq.remove(effectiveId)
            if (message.payload.status == EventStatus.EXPIRED || message.payload.isExpired(nowEpochMs)) {
                decidedIds.add(effectiveId)
                expiredEventIds.add(effectiveId)
                if (existing != null) {
                    retainExpired(existing, nowEpochMs)
                }
            } else if (message.kind == SyncEventKind.TRANSITION || message.payload.status == EventStatus.UNKNOWN) {
                decidedIds.add(effectiveId)
            }
        }

        lastSeenSeq = message.seq
        _needsColdStartSnapshot = false
        markSessionCursorConfirmed()
        publishCursorSnapshot()
        pruneRetainedExpired(nowEpochMs)
        return SyncTransitionOutcome.Applied(
            persistCursor = SyncCursorSnapshot(epoch = expectedEpoch, lastSeenSeq = message.seq),
            ackSeq = message.seq,
            deckReplaced = false,
            warning = warning
        )
    }

    private fun applyAuthoritativeReplayComplete(
        message: ServerSyncMessage.ReplayComplete
    ): SyncTransitionOutcome {
        // B10-4: Require an established epoch (from a prior Snapshot or restored cursor) before accepting ReplayComplete.
        val expectedEpoch = syncEpoch ?: return SyncTransitionOutcome.RequestResync(
            forceSnapshot = true,
            reason = "ReplayComplete received before epoch established (got=${message.epoch}); forcing resync"
        )
        if (message.latestSeq < 0L) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "ReplayComplete has negative latest_seq=${message.latestSeq}; forcing resync"
            )
        }
        if (message.epoch.trim() != expectedEpoch) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "ReplayComplete epoch mismatch (expected=$expectedEpoch, got=${message.epoch}); forcing resync"
            )
        }
        val latestSeq = message.latestSeq
        // B11-3: Never silently fast-forward lastSeenSeq across missed events; force resync on gap.
        if (latestSeq > lastSeenSeq) {
            return SyncTransitionOutcome.RequestResync(
                forceSnapshot = true,
                reason = "ReplayComplete sequence gap (lastSeenSeq=$lastSeenSeq, latestSeq=$latestSeq); forcing resync"
            )
        }
        syncCaughtUp = true
        _needsColdStartSnapshot = false
        if (latestSeq == lastSeenSeq) {
            markSessionCursorConfirmed()
        }
        publishCursorSnapshot()
        return SyncTransitionOutcome.Applied(
            persistCursor = SyncCursorSnapshot(epoch = expectedEpoch, lastSeenSeq = lastSeenSeq),
            ackSeq = null,
            deckReplaced = false
        )
    }

    /**
     * Merges [incoming] only when Demo Mode is inactive, [epoch] matches the active
     * session, and [endpoint] matches [activeEndpoint].
     * Skips cards already recorded as decided in this session.
     * Returns `true` if accepted, or `false` if dropped as stale.
     */
    fun mergeIfActive(
        endpoint: String,
        epoch: Long,
        isDemoMode: Boolean,
        incoming: List<GateEvent>,
        nowEpochMs: Long = System.currentTimeMillis(),
        onCursorAdvanced: (Long) -> Unit = {}
    ): Boolean {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return false
        }
        incoming.forEach { evt ->
            if (evt.cursor > 0L) {
                if (evt.cursor > highestCursor) {
                    highestCursor = evt.cursor
                }
                onCursorAdvanced(evt.cursor)
            }
            if (evt.id in decidedIds || evt.id in expiredEventIds || isRetainedExpired(evt.id)) {
                events.removeAll { it.id == evt.id }
                eventLiveSeq.remove(evt.id)
                return@forEach
            }
            val existing = events.firstOrNull { it.id == evt.id }
            events.removeAll { it.id == evt.id }
            if (evt.status == EventStatus.PENDING && !evt.isExpired(nowEpochMs)) {
                liveSeq += 1L
                eventLiveSeq[evt.id] = liveSeq
                events.add(evt)
            } else {
                eventLiveSeq.remove(evt.id)
                if (evt.status == EventStatus.EXPIRED || evt.isExpired(nowEpochMs)) {
                    decidedIds.add(evt.id)
                    expiredEventIds.add(evt.id)
                    if (existing != null) {
                        retainExpired(existing, nowEpochMs)
                    }
                }
            }
        }
        pruneRetainedExpired(nowEpochMs)
        return true
    }

    /**
     * Replaces the buffered pending deck with a full `status=pending` server snapshot.
     * - Prunes ghost cards that were already present at [snapshotStartSeq] and are absent from [snapshot].
     * - Preserves undecided live WS events that arrived after [snapshotStartSeq] (B11 F1).
     * - Prevents resurrecting locally decided cards (E13).
     * - Never rolls cursor below the high-water mark of preserved post-snapshot live events.
     * - Calls [onCursorRegressed] when the server cursor regressed below [previousCursor]
     *   (e.g. after a daemon restart) so the caller can force-reconnect the WebSocket (B11 F2).
     */
    fun reconcileSnapshotIfActive(
        endpoint: String,
        epoch: Long,
        isDemoMode: Boolean,
        snapshot: List<GateEvent>,
        snapshotStartSeq: Long = liveSeq,
        previousCursor: Long = highestCursor,
        latestCursor: Long? = null,
        instanceId: String? = null,
        nowEpochMs: Long = System.currentTimeMillis(),
        onCursorReset: (Long) -> Unit = {},
        onCursorRegressed: (Long) -> Unit = {}
    ): Boolean = applyRestSnapshot(
        endpoint = endpoint,
        epoch = epoch,
        isDemoMode = isDemoMode,
        syncEpoch = null,
        syncSeq = null,
        pending = snapshot,
        snapshotStartSeq = snapshotStartSeq,
        previousCursor = previousCursor,
        latestCursor = latestCursor,
        instanceId = instanceId,
        nowEpochMs = nowEpochMs,
        onCursorReset = onCursorReset,
        onCursorRegressed = onCursorRegressed
    ) is SyncTransitionOutcome.Applied

    private fun reconcileLegacySnapshotInternal(
        snapshot: List<GateEvent>,
        snapshotStartSeq: Long,
        previousCursor: Long,
        latestCursor: Long?,
        instanceId: String?,
        nowEpochMs: Long,
        onCursorReset: (Long) -> Unit,
        onCursorRegressed: (Long) -> Unit
    ) {
        val normalizedInstanceId = instanceId?.trim()?.takeIf { it.isNotEmpty() }
        val normalizedLatestCursor = latestCursor?.takeIf { it >= 0L }
        val baselineCursor = maxOf(previousCursor.coerceAtLeast(0L), highestCursor)

        // Compute post-snapshot live high-water before deciding regression so a live event
        // from the current boot prevents a false regression signal.
        var postSnapshotLiveMax = 0L
        events.forEach { existing ->
            val seq = eventLiveSeq[existing.id] ?: -1L
            if (existing.id !in decidedIds && existing.id !in expiredEventIds && seq > snapshotStartSeq && existing.cursor > postSnapshotLiveMax) {
                postSnapshotLiveMax = existing.cursor
            }
        }

        val instanceChanged = normalizedInstanceId != null &&
            lastKnownInstanceId != null &&
            normalizedInstanceId != lastKnownInstanceId
        val latestCursorRegressed = normalizedLatestCursor != null &&
            baselineCursor > 0L &&
            normalizedLatestCursor < baselineCursor &&
            postSnapshotLiveMax < baselineCursor
        if (instanceChanged || latestCursorRegressed) {
            decidedIds.clear()
        }

        val reconciled = LinkedHashMap<String, GateEvent>()
        var snapshotMax = 0L
        snapshot.forEach { evt ->
            if (evt.cursor > snapshotMax) {
                snapshotMax = evt.cursor
            }
            if (evt.id in decidedIds || evt.id in expiredEventIds || isRetainedExpired(evt.id)) {
                return@forEach
            }
            if (evt.status == EventStatus.PENDING && !evt.isExpired(nowEpochMs)) {
                reconciled[evt.id] = evt
            } else if (evt.status == EventStatus.EXPIRED || evt.isExpired(nowEpochMs)) {
                decidedIds.add(evt.id)
                expiredEventIds.add(evt.id)
                val existing = events.firstOrNull { it.id == evt.id }
                if (existing != null) {
                    retainExpired(existing, nowEpochMs)
                }
            }
        }

        // Preserve grey-card visibility for omitted existing events whose TTL already expired
        // before the 1s prune tick ran (B11 F3).
        val snapshotIds = snapshot.mapTo(mutableSetOf()) { it.id }
        events.toList().forEach { existing ->
            if (existing.id !in snapshotIds && existing.id !in decidedIds && existing.id !in expiredEventIds && existing.isExpired(nowEpochMs)) {
                decidedIds.add(existing.id)
                expiredEventIds.add(existing.id)
                retainExpired(existing, nowEpochMs)
            }
        }

        // Preserve any undecided, unexpired live WS events that arrived after snapshotStartSeq.
        val preservedLiveIds = mutableSetOf<String>()
        events.forEach { existing ->
            val seq = eventLiveSeq[existing.id] ?: -1L
            if (existing.id !in decidedIds && existing.id !in expiredEventIds && !isRetainedExpired(existing.id) && seq > snapshotStartSeq && !existing.isExpired(nowEpochMs)) {
                reconciled[existing.id] = existing
                preservedLiveIds.add(existing.id)
                if (existing.cursor > postSnapshotLiveMax) {
                    postSnapshotLiveMax = existing.cursor
                }
            }
        }

        val serverCursor = normalizedLatestCursor ?: snapshotMax
        val effectiveCursor: Long
        val regressed: Boolean
        when {
            // 1. Both instance_id and latest_cursor present.
            normalizedInstanceId != null && normalizedLatestCursor != null -> {
                lastKnownInstanceId = normalizedInstanceId
                if (instanceChanged || latestCursorRegressed) {
                    effectiveCursor = maxOf(normalizedLatestCursor, postSnapshotLiveMax)
                    regressed = true
                } else {
                    effectiveCursor = maxOf(baselineCursor, normalizedLatestCursor, postSnapshotLiveMax)
                    regressed = false
                }
            }
            // 2. Only instance_id present (latest_cursor absent or malformed).
            normalizedInstanceId != null -> {
                lastKnownInstanceId = normalizedInstanceId
                if (instanceChanged) {
                    effectiveCursor = maxOf(snapshotMax, postSnapshotLiveMax)
                    regressed = true
                } else {
                    effectiveCursor = maxOf(baselineCursor, snapshotMax, postSnapshotLiveMax)
                    regressed = false
                }
            }
            // 3. Only latest_cursor present (instance_id absent or malformed).
            normalizedLatestCursor != null -> {
                if (latestCursorRegressed) {
                    effectiveCursor = maxOf(normalizedLatestCursor, postSnapshotLiveMax)
                    regressed = true
                } else {
                    effectiveCursor = maxOf(baselineCursor, normalizedLatestCursor, postSnapshotLiveMax)
                    regressed = false
                }
            }
            // 4. Neither present (older server): preserve PR #190 heuristic.
            else -> {
                effectiveCursor = maxOf(serverCursor, postSnapshotLiveMax)
                regressed = baselineCursor > 0L && snapshotMax < baselineCursor && postSnapshotLiveMax < baselineCursor
            }
        }

        events.clear()
        events.addAll(reconciled.values)
        eventLiveSeq.keys.retainAll(preservedLiveIds)
        highestCursor = effectiveCursor
        pruneRetainedExpired(nowEpochMs)

        onCursorReset(effectiveCursor)
        if (regressed) {
            onCursorRegressed(effectiveCursor)
        }
    }

    fun removeEvent(eventId: String) {
        decidedIds.add(eventId)
        eventLiveSeq.remove(eventId)
        events.removeAll { it.id == eventId }
    }

    /**
     * Locally transitions an expired card to the inert grey `"已過期"` retained list so it cannot
     * be resurrected by stale snapshots or WS frames (#304).
     * Distinct from active deny: never sends a decision to the server.
     */
    fun discardExpiredEvent(
        eventId: String,
        fallbackEvent: GateEvent? = null,
        nowEpochMs: Long = System.currentTimeMillis()
    ) {
        val existing = events.firstOrNull { it.id == eventId } ?: fallbackEvent
        decidedIds.add(eventId)
        expiredEventIds.add(eventId)
        eventLiveSeq.remove(eventId)
        events.removeAll { it.id == eventId }
        if (existing != null) {
            retainExpired(existing, nowEpochMs)
        } else {
            pruneRetainedExpired(nowEpochMs)
        }
    }

    /**
     * Locally dismisses an expired grey card from the retained list (#336).
     * Never removes unexpired pending cards, never signs, and performs zero network mutation.
     * Tombstones the dismissed ID in [decidedIds] and [expiredEventIds] so subsequent
     * `mergeIfActive` / `reconcileSnapshotIfActive` / `setEvents` refreshes cannot resurrect it.
     * Returns `true` if a card was removed.
     */
    fun dismissExpiredEvent(
        eventId: String,
        nowEpochMs: Long = System.currentTimeMillis()
    ): Boolean {
        val removedRetained = retainedExpired.removeAll { it.event.id == eventId }
        if (removedRetained) {
            decidedIds.add(eventId)
            expiredEventIds.add(eventId)
            eventLiveSeq.remove(eventId)
            events.removeAll { it.id == eventId }
            return true
        }
        val pending = events.firstOrNull { it.id == eventId }
        if (pending != null && pending.isExpired(nowEpochMs)) {
            decidedIds.add(eventId)
            expiredEventIds.add(eventId)
            eventLiveSeq.remove(eventId)
            events.removeAll { it.id == eventId }
            return true
        }
        return false
    }

    /**
     * Proactively transitions any buffered events whose [GateEvent.isExpired] is true at [nowEpochMs]
     * from the pending deck into the inert grey `"已過期"` retained list (#304), and prunes retained
     * cards past the 24h TTL or 20-card cap.
     * Returns the list of newly expired events transitioned.
     */
    fun pruneExpired(nowEpochMs: Long = System.currentTimeMillis()): List<GateEvent> {
        val expired = events.filter { it.isExpired(nowEpochMs) }
        if (expired.isNotEmpty()) {
            expired.forEach { evt ->
                decidedIds.add(evt.id)
                expiredEventIds.add(evt.id)
                eventLiveSeq.remove(evt.id)
                retainExpired(evt, nowEpochMs)
            }
            val expiredIds = expired.mapTo(mutableSetOf()) { it.id }
            events.removeAll { it.id in expiredIds }
        }
        pruneRetainedExpired(nowEpochMs)
        return expired
    }
}

/**
 * Classifies a failure thrown while submitting a signed decision to `POST /api/v1/decisions`.
 */
enum class DecisionSubmitErrorAction {
    DISCARD_EXPIRED,
    DISCARD_ALREADY_GONE,
    KEEP_PENDING_AND_SHOW_ERROR
}

fun classifyDecisionSubmitError(error: Throwable): DecisionSubmitErrorAction = when {
    ExpiryPolicy.isExpiredHttpError(error) -> DecisionSubmitErrorAction.DISCARD_EXPIRED
    ExpiryPolicy.isAlreadyResolvedHttpError(error) ||
        ExpiryPolicy.isEventNotFoundHttpError(error) -> DecisionSubmitErrorAction.DISCARD_ALREADY_GONE
    else -> DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR
}

/**
 * Applies the local state transition for a decision submission error.
 * - `DISCARD_ALREADY_GONE` (`already_resolved` #411 or `event_not_found` #414): removes the card
 *   from [liveFeedState] and tombstones it in `decidedIds` so stale WS frames or REST snapshots
 *   cannot resurrect it.
 * - Other actions leave [liveFeedState] mutation to the caller (`discardExpiredLocally` or no-op).
 */
fun applyDecisionSubmitErrorToFeed(
    liveFeedState: LiveFeedState,
    eventId: String,
    error: Throwable
): DecisionSubmitErrorAction {
    val action = classifyDecisionSubmitError(error)
    if (action == DecisionSubmitErrorAction.DISCARD_ALREADY_GONE) {
        liveFeedState.removeEvent(eventId)
    }
    return action
}

sealed class UnpairResult {
    data class Success(val endpoint: String) : UnpairResult()
    data class Failed(
        val endpoint: String,
        val error: Throwable,
        val isUnreachable: Boolean = isServerUnreachable(error)
    ) : UnpairResult()
}

/**
 * Returns true when [error] indicates the server could not be reached over the network
 * (e.g., DNS failure, connection refused, timeout, or no route to host).
 *
 * Reachable-server failures such as [GateHttpException] (HTTP 4xx/5xx) or protocol
 * mismatches return `false` so they stay on the normal retryable unpair path.
 */
fun isServerUnreachable(error: Throwable): Boolean =
    generateSequence(error) { it.cause }.any { it is IOException }

/**
 * Revokes the device on the server BEFORE deleting the local key alias and profile (B11-F5).
 * On failure (e.g., HTTP 500 or network error), preserves the local profile and key alias
 * so the user can retry cleanly.
 */
fun unpairSafely(
    endpoint: String,
    store: ProfileStore,
    pairingClient: PairingClientProtocol,
    keyStoreProvider: KeyStoreProvider
): UnpairResult {
    val profile = store.getProfile(endpoint)
        ?: return UnpairResult.Success(endpoint)
    if (!profile.deviceId.isNullOrBlank()) {
        try {
            pairingClient.revokeDevice(profile.endpoint, profile.deviceId)
        } catch (e: Throwable) {
            return UnpairResult.Failed(profile.endpoint, e)
        }
        runCatching { pairingClient.clearFcmToken(profile.endpoint, profile.deviceId) }
    }
    val alias = profile.keyAlias ?: KeyAliasPolicy.aliasForEndpoint(profile.endpoint)
    runCatching { keyStoreProvider.forAlias(alias).deleteKey() }
    store.removeProfile(profile.endpoint)
    return UnpairResult.Success(profile.endpoint)
}

/**
 * Deletes a profile and its local key material WITHOUT contacting the server.
 * Intended only for user-confirmed cleanup of a local profile (#317).
 *
 * Key deletion is the only security control on this path, so any keystore
 * failure aborts removal and preserves the profile so the user can retry.
 */
fun removeLocalProfileOnly(
    endpoint: String,
    store: ProfileStore,
    keyStoreProvider: KeyStoreProvider
): UnpairResult {
    val profile = store.getProfile(endpoint)
        ?: return UnpairResult.Success(endpoint)
    val alias = profile.keyAlias ?: KeyAliasPolicy.aliasForEndpoint(profile.endpoint)
    try {
        keyStoreProvider.forAlias(alias).deleteKey()
    } catch (e: Throwable) {
        return UnpairResult.Failed(profile.endpoint, e)
    }
    store.removeProfile(profile.endpoint)
    return UnpairResult.Success(profile.endpoint)
}

/**
 * Deletes [previousAlias] and any aliases queued in [ProfileStore.getPendingCleanupAliases]
 * for [endpoint], skipping [activeAlias] so the newly paired working key is never deleted.
 * Aliases whose `deleteKey()` succeeds are removed from the pending cleanup queue; failures
 * stay queued for retry on the next successful re-pair.
 */
fun cleanupPendingKeyAliases(
    endpoint: String,
    activeAlias: String?,
    previousAlias: String?,
    store: ProfileStore,
    keyStoreProvider: KeyStoreProvider
): List<String> {
    val candidates = linkedSetOf<String>()
    previousAlias?.trim()?.takeIf { it.isNotEmpty() }?.let { candidates.add(it) }
    candidates.addAll(store.getPendingCleanupAliases(endpoint))
    if (!activeAlias.isNullOrBlank()) {
        candidates.remove(activeAlias)
    }
    val deleted = mutableListOf<String>()
    for (alias in candidates) {
        val ok = runCatching { keyStoreProvider.forAlias(alias).deleteKey() }.isSuccess
        if (ok) {
            deleted.add(alias)
        }
    }
    if (deleted.isNotEmpty()) {
        store.clearPendingCleanupAliases(endpoint, deleted)
    }
    return deleted
}
