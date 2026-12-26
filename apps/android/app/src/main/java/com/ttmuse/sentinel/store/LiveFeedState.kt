package com.ttmuse.sentinel.store

import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.net.PairingClientProtocol

/**
 * Epoch-guarded live event buffer preventing late catch-up, resync, or WebSocket
 * events from a previous endpoint (or while Demo Mode is active) from leaking
 * into the active profile's event deck (B6-F1).
 *
 * Also tracks locally decided event IDs for the active session so an in-flight
 * REST snapshot or stale WS frame cannot resurrect an already-decided card (E13).
 */
class LiveFeedState {
    private var activeEpoch: Long = 0L
    private var activeEndpoint: String? = null
    private val events = mutableListOf<GateEvent>()
    private val decidedIds = mutableSetOf<String>()

    val currentEpoch: Long get() = activeEpoch
    val currentEvents: List<GateEvent> get() = events.toList()

    /**
     * Clears buffered events and advances the epoch for [endpoint] (or null when
     * unpaired / Demo Mode is active). Returns the new epoch token.
     */
    fun resetFor(endpoint: String?): Long {
        activeEpoch += 1L
        activeEndpoint = endpoint
        events.clear()
        decidedIds.clear()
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
        onCursorAdvanced: (Long) -> Unit = {}
    ): Boolean {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return false
        }
        incoming.forEach { evt ->
            if (evt.cursor > 0L) {
                onCursorAdvanced(evt.cursor)
            }
            if (evt.id in decidedIds) {
                events.removeAll { it.id == evt.id }
                return@forEach
            }
            events.removeAll { it.id == evt.id }
            if (evt.status == EventStatus.PENDING) {
                events.add(evt)
            }
        }
        return true
    }

    /**
     * Replaces the buffered pending deck with a full `status=pending` server snapshot.
     * Prunes ghost cards absent from [snapshot], prevents resurrecting locally decided
     * cards (E13), and reports the snapshot high-water cursor via [onCursorReset] so
     * daemon restarts that reset cursor are handled cleanly.
     */
    fun reconcileSnapshotIfActive(
        endpoint: String,
        epoch: Long,
        isDemoMode: Boolean,
        snapshot: List<GateEvent>,
        onCursorReset: (Long) -> Unit = {}
    ): Boolean {
        if (isDemoMode || epoch != activeEpoch || activeEndpoint != endpoint) {
            return false
        }
        val reconciled = LinkedHashMap<String, GateEvent>()
        var maxCursor = 0L
        snapshot.forEach { evt ->
            if (evt.cursor > maxCursor) {
                maxCursor = evt.cursor
            }
            if (evt.id in decidedIds) {
                return@forEach
            }
            if (evt.status == EventStatus.PENDING) {
                reconciled[evt.id] = evt
            }
        }
        events.clear()
        events.addAll(reconciled.values)
        onCursorReset(maxCursor)
        return true
    }

    fun removeEvent(eventId: String) {
        decidedIds.add(eventId)
        events.removeAll { it.id == eventId }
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
