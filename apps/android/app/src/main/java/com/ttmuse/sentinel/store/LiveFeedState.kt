package com.ttmuse.sentinel.store

import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.PairingClientProtocol

/**
 * Shared client-side expiry policy for hold cards (#220).
 * Once expired, a card is void and inert: gestures discard locally with zero network effect,
 * and `410` / `event_expired` race responses show an explicit expired message.
 */
object ExpiryPolicy {
    const val MESSAGE_EXPIRED = "此請求已過期"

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
    private var activeEpoch: Long = 0L
    private var activeEndpoint: String? = null
    private val events = mutableListOf<GateEvent>()
    private val decidedIds = mutableSetOf<String>()
    private var liveSeq: Long = 0L
    private val eventLiveSeq = mutableMapOf<String, Long>()
    private var highestCursor: Long = 0L
    private var lastKnownInstanceId: String? = null

    val currentEpoch: Long get() = activeEpoch
    val currentEvents: List<GateEvent> get() = events.toList()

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
    fun resetFor(endpoint: String?, initialInstanceId: String? = null): Long {
        activeEpoch += 1L
        activeEndpoint = endpoint
        events.clear()
        decidedIds.clear()
        liveSeq = 0L
        eventLiveSeq.clear()
        highestCursor = 0L
        lastKnownInstanceId = initialInstanceId?.trim()?.takeIf { it.isNotEmpty() }
        return activeEpoch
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
            if (evt.id in decidedIds) {
                events.removeAll { it.id == evt.id }
                eventLiveSeq.remove(evt.id)
                return@forEach
            }
            events.removeAll { it.id == evt.id }
            if (evt.status == EventStatus.PENDING && !evt.isExpired(nowEpochMs)) {
                liveSeq += 1L
                eventLiveSeq[evt.id] = liveSeq
                events.add(evt)
            } else {
                eventLiveSeq.remove(evt.id)
                if (evt.status == EventStatus.EXPIRED || evt.isExpired(nowEpochMs)) {
                    decidedIds.add(evt.id)
                }
            }
        }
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
    ): Boolean {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return false
        }
        val normalizedInstanceId = instanceId?.trim()?.takeIf { it.isNotEmpty() }
        val normalizedLatestCursor = latestCursor?.takeIf { it >= 0L }
        val baselineCursor = maxOf(previousCursor.coerceAtLeast(0L), highestCursor)

        // Compute post-snapshot live high-water before deciding regression so a live event
        // from the current boot prevents a false regression signal.
        var postSnapshotLiveMax = 0L
        events.forEach { existing ->
            val seq = eventLiveSeq[existing.id] ?: -1L
            if (existing.id !in decidedIds && seq > snapshotStartSeq && existing.cursor > postSnapshotLiveMax) {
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
            if (evt.id in decidedIds) {
                return@forEach
            }
            if (evt.status == EventStatus.PENDING && !evt.isExpired(nowEpochMs)) {
                reconciled[evt.id] = evt
            } else if (evt.status == EventStatus.EXPIRED || evt.isExpired(nowEpochMs)) {
                decidedIds.add(evt.id)
            }
        }

        // Preserve any undecided, unexpired live WS events that arrived after snapshotStartSeq.
        val preservedLiveIds = mutableSetOf<String>()
        events.forEach { existing ->
            val seq = eventLiveSeq[existing.id] ?: -1L
            if (existing.id !in decidedIds && seq > snapshotStartSeq && !existing.isExpired(nowEpochMs)) {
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

        onCursorReset(effectiveCursor)
        if (regressed) {
            onCursorRegressed(effectiveCursor)
        }
        return true
    }

    fun removeEvent(eventId: String) {
        decidedIds.add(eventId)
        eventLiveSeq.remove(eventId)
        events.removeAll { it.id == eventId }
    }

    /**
     * Locally discards an expired card so it cannot be resurrected by stale snapshots or WS frames.
     * Distinct from active deny: never sends a decision to the server.
     */
    fun discardExpiredEvent(eventId: String) {
        decidedIds.add(eventId)
        eventLiveSeq.remove(eventId)
        events.removeAll { it.id == eventId }
    }

    /**
     * Proactively prunes any buffered events whose [GateEvent.isExpired] is true at [nowEpochMs].
     * Returns the list of expired events removed.
     */
    fun pruneExpired(nowEpochMs: Long = System.currentTimeMillis()): List<GateEvent> {
        val expired = events.filter { it.isExpired(nowEpochMs) }
        if (expired.isEmpty()) return emptyList()
        expired.forEach { evt ->
            decidedIds.add(evt.id)
            eventLiveSeq.remove(evt.id)
        }
        val expiredIds = expired.mapTo(mutableSetOf()) { it.id }
        events.removeAll { it.id in expiredIds }
        return expired
    }
}

sealed class UnpairResult {
    data class Success(val endpoint: String) : UnpairResult()
    data class Failed(val endpoint: String, val error: Throwable) : UnpairResult()
}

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
        runCatching { pairingClient.clearFcmToken(profile.endpoint, profile.deviceId) }
        try {
            pairingClient.revokeDevice(profile.endpoint, profile.deviceId)
        } catch (e: Throwable) {
            return UnpairResult.Failed(profile.endpoint, e)
        }
    }
    val alias = profile.keyAlias ?: KeyAliasPolicy.aliasForEndpoint(profile.endpoint)
    runCatching { keyStoreProvider.forAlias(alias).deleteKey() }
    store.removeProfile(profile.endpoint)
    return UnpairResult.Success(profile.endpoint)
}
