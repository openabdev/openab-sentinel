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

        private fun requireNonBlankEpoch(obj: JSONObject, frameType: String): String {
            val epoch = obj.getString("epoch").trim()
            if (epoch.isEmpty()) {
                throw IllegalArgumentException("Malformed $frameType frame: blank epoch")
            }
            return epoch
        }

        private fun requireNonNegativeSeq(obj: JSONObject, field: String, frameType: String): Long {
            val value = obj.getLong(field)
            if (value < 0L) {
                throw IllegalArgumentException("Malformed $frameType frame: negative $field=$value")
            }
            return value
        }

        fun fromJson(obj: JSONObject): ServerSyncMessage = when (val type = obj.getString("type")) {
            "snapshot" -> {
                val epoch = requireNonBlankEpoch(obj, "snapshot")
                val snapshotSeq = requireNonNegativeSeq(obj, "snapshot_seq", "snapshot")
                val oldestRetainedSeq = requireNonNegativeSeq(obj, "oldest_retained_seq", "snapshot")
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
                val epoch = requireNonBlankEpoch(obj, "event")
                val seq = requireNonNegativeSeq(obj, "seq", "event")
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
                epoch = requireNonBlankEpoch(obj, "replay_complete"),
                latestSeq = requireNonNegativeSeq(obj, "latest_seq", "replay_complete")
            )
            "gap" -> Gap(
                epoch = requireNonBlankEpoch(obj, "gap"),
                expectedSeq = requireNonNegativeSeq(obj, "expected_seq", "gap"),
                receivedSeq = requireNonNegativeSeq(obj, "received_seq", "gap")
            )
            else -> throw IllegalArgumentException("Unknown server sync message type: $type")
        }
    }
}
