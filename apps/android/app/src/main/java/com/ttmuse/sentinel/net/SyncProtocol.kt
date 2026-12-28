package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.GateEvent
import org.json.JSONObject

/**
 * Event kind emitted by `openabdev/openab-sentinel#422` sync protocol (`sync.rs`).
 */
enum class SyncEventKind(val wireValue: String) {
    CREATED("created"),
    UPDATED("updated"),
    TRANSITION("transition");

    companion object {
        fun fromWire(value: String): SyncEventKind =
            entries.firstOrNull { it.wireValue == value }
                ?: throw IllegalArgumentException("Unknown sync event kind: $value")
    }
}

/**
 * Reason the server sent a full `Snapshot` instead of a delta `Replay` (`sync.rs`).
 */
enum class SnapshotReason(val wireValue: String) {
    INITIAL("initial"),
    EPOCH_MISMATCH("epoch_mismatch"),
    GAP_TOO_LARGE("gap_too_large"),
    BEFORE_RETENTION_FLOOR("before_retention_floor"),
    LAGGED("lagged"),
    REQUESTED("requested");

    companion object {
        fun fromWire(value: String): SnapshotReason =
            entries.firstOrNull { it.wireValue == value }
                ?: throw IllegalArgumentException("Unknown snapshot reason: $value")
    }
}

/**
 * Client-to-server WebSocket JSON frames matching `ClientSyncMessage` in `sync.rs`
 * (`#[serde(tag = "type", rename_all = "snake_case")]`).
 */
sealed class ClientSyncMessage {
    data class Hello(
        val epoch: String?,
        val lastSeenSeq: Long
    ) : ClientSyncMessage() {
        override fun toJson(): JSONObject = JSONObject()
            .put("type", "hello")
            .put("epoch", epoch?.takeIf { it.isNotBlank() } ?: JSONObject.NULL)
            .put("last_seen_seq", lastSeenSeq.coerceAtLeast(0L))
    }

    data class Ack(
        val seq: Long
    ) : ClientSyncMessage() {
        override fun toJson(): JSONObject = JSONObject()
            .put("type", "ack")
            .put("seq", seq.coerceAtLeast(0L))
    }

    abstract fun toJson(): JSONObject

    fun toWireJson(): String = toJson().toString()
}

/**
 * Server-to-client WebSocket JSON frames matching `ServerSyncMessage<T>` in `sync.rs`
 * (`#[serde(tag = "type", rename_all = "snake_case")]`).
 */
sealed class ServerSyncMessage {
    data class Snapshot(
        val epoch: String,
        val snapshotSeq: Long,
        val oldestRetainedSeq: Long,
        val reason: SnapshotReason,
        val pending: List<GateEvent>
    ) : ServerSyncMessage()

    data class Event(
        val epoch: String,
        val seq: Long,
        val eventId: String,
        val kind: SyncEventKind,
        val payload: GateEvent
    ) : ServerSyncMessage()

    data class ReplayComplete(
        val epoch: String,
        val latestSeq: Long
    ) : ServerSyncMessage()

    data class Gap(
        val epoch: String,
        val expectedSeq: Long,
        val receivedSeq: Long
    ) : ServerSyncMessage()

    companion object {
        val SYNC_FRAME_TYPES = setOf("snapshot", "event", "replay_complete", "gap")

        fun isSyncFrame(obj: JSONObject): Boolean =
            obj.optString("type") in SYNC_FRAME_TYPES

        fun fromJson(obj: JSONObject): ServerSyncMessage = when (val type = obj.getString("type")) {
            "snapshot" -> {
                val epoch = obj.getString("epoch")
                val snapshotSeq = obj.getLong("snapshot_seq")
                val oldestRetainedSeq = obj.getLong("oldest_retained_seq")
                val reason = SnapshotReason.fromWire(obj.getString("reason"))
                val pendingArr = obj.getJSONArray("pending")
                val pending = buildList(pendingArr.length()) {
                    for (i in 0 until pendingArr.length()) {
                        add(GateEvent.fromJson(pendingArr.getJSONObject(i)))
                    }
                }
                Snapshot(
                    epoch = epoch,
                    snapshotSeq = snapshotSeq,
                    oldestRetainedSeq = oldestRetainedSeq,
                    reason = reason,
                    pending = pending
                )
            }
            "event" -> {
                val epoch = obj.getString("epoch")
                val seq = obj.getLong("seq")
                val eventId = obj.getString("event_id")
                val kind = SyncEventKind.fromWire(obj.getString("kind"))
                val payload = GateEvent.fromJson(obj.getJSONObject("payload"))
                Event(
                    epoch = epoch,
                    seq = seq,
                    eventId = eventId,
                    kind = kind,
                    payload = payload
                )
            }
            "replay_complete" -> ReplayComplete(
                epoch = obj.getString("epoch"),
                latestSeq = obj.getLong("latest_seq")
            )
            "gap" -> Gap(
                epoch = obj.getString("epoch"),
                expectedSeq = obj.getLong("expected_seq"),
                receivedSeq = obj.getLong("received_seq")
            )
            else -> throw IllegalArgumentException("Unknown server sync message type: $type")
        }
    }
}
