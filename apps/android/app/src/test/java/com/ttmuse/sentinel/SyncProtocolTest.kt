package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.ClientSyncMessage
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.ServerSyncMessage
import com.ttmuse.sentinel.net.SnapshotReason
import com.ttmuse.sentinel.net.SyncEventKind
import com.ttmuse.sentinel.net.UrlNormalizer
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.SyncApplyResult
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

private class SyncFakeWebSocket : WebSocket {
    val sentMessages = mutableListOf<String>()
    var cancelled = false
    var closedCode: Int? = null

    override fun request(): Request = Request.Builder().url("https://gate.example.com").build()
    override fun queueSize(): Long = 0L
    override fun send(text: String): Boolean {
        sentMessages.add(text)
        return true
    }
    override fun send(bytes: ByteString): Boolean = true
    override fun close(code: Int, reason: String?): Boolean {
        closedCode = code
        return true
    }
    override fun cancel() {
        cancelled = true
    }
}

private class SyncScriptedTransport : EventFeedTransport {
    val sockets = mutableListOf<Pair<SyncFakeWebSocket, WebSocketListener>>()
    val urls = mutableListOf<String>()

    override fun openWebSocket(url: String, listener: WebSocketListener): WebSocket {
        val ws = SyncFakeWebSocket()
        sockets.add(ws to listener)
        urls.add(url)
        return ws
    }
}

private class SyncManualScheduler : AbstractExecutorService(), ScheduledExecutorService {
    private val tasks = mutableListOf<Runnable>()
    private var isShutdownFlag = false

    private class DummyFuture<V>(private val onCancel: () -> Unit) : ScheduledFuture<V> {
        private var cancelledFlag = false
        override fun getDelay(unit: TimeUnit): Long = 0L
        override fun compareTo(other: Delayed): Int = 0
        override fun cancel(mayInterruptIfRunning: Boolean): Boolean {
            cancelledFlag = true
            onCancel()
            return true
        }
        override fun isCancelled(): Boolean = cancelledFlag
        override fun isDone(): Boolean = cancelledFlag
        override fun get(): V = throw UnsupportedOperationException()
        override fun get(timeout: Long, unit: TimeUnit): V = throw UnsupportedOperationException()
    }

    override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
        tasks.add(command)
        return DummyFuture<Unit> { tasks.remove(command) }
    }
    override fun <V> schedule(callable: Callable<V>, delay: Long, unit: TimeUnit): ScheduledFuture<V> =
        throw UnsupportedOperationException()
    override fun scheduleAtFixedRate(command: Runnable, initialDelay: Long, period: Long, unit: TimeUnit): ScheduledFuture<*> =
        throw UnsupportedOperationException()
    override fun scheduleWithFixedDelay(command: Runnable, initialDelay: Long, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
        throw UnsupportedOperationException()
    override fun shutdown() { isShutdownFlag = true }
    override fun shutdownNow(): List<Runnable> {
        isShutdownFlag = true
        return tasks.toList().also { tasks.clear() }
    }
    override fun isShutdown(): Boolean = isShutdownFlag
    override fun isTerminated(): Boolean = isShutdownFlag
    override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = isShutdownFlag
    override fun execute(command: Runnable) { tasks.add(command) }
}

class SyncProtocolTest {

    private val futureExpiry = "2099-01-01T00:00:00Z"

    private fun assertHelloFrame(raw: String, expectedEpoch: String?, expectedSeq: Long) {
        val obj = JSONObject(raw)
        assertEquals("hello", obj.getString("type"))
        if (expectedEpoch == null) assertTrue(obj.isNull("epoch")) else assertEquals(expectedEpoch, obj.getString("epoch"))
        assertEquals(expectedSeq, obj.getLong("last_seen_seq"))
    }

    private fun assertAckFrame(raw: String, expectedSeq: Long) {
        val obj = JSONObject(raw)
        assertEquals("ack", obj.getString("type"))
        assertEquals(expectedSeq, obj.getLong("seq"))
    }

    private fun ok101(): Response = Response.Builder()
        .request(Request.Builder().url("https://gate.example.com/api/v1/events/stream?protocol=sync").build())
        .protocol(Protocol.HTTP_1_1)
        .code(101)
        .message("Switching Protocols")
        .build()

    private fun eventJsonObj(id: String, cursor: Long, status: String = "pending"): String = """
        {
          "id": "$id",
          "cursor": $cursor,
          "caller": "tester",
          "target": "demo-org/demo-repo",
          "action": "approve",
          "title": "Approval $id",
          "reason": "test",
          "risk": "none",
          "expiry": "$futureExpiry",
          "status": "$status"
        }
    """.trimIndent()

    private fun snapshotFrame(
        epoch: String,
        snapshotSeq: Long,
        oldestRetainedSeq: Long = 1L,
        reason: String = "initial",
        pendingJson: List<String> = emptyList()
    ): String = """
        {
          "type": "snapshot",
          "epoch": "$epoch",
          "snapshot_seq": $snapshotSeq,
          "oldest_retained_seq": $oldestRetainedSeq,
          "reason": "$reason",
          "pending": [${pendingJson.joinToString(",")}]
        }
    """.trimIndent()

    private fun eventFrame(
        epoch: String,
        seq: Long,
        eventId: String,
        kind: String = "transition",
        status: String = "approved",
        cursor: Long = seq
    ): String = """
        {
          "type": "event",
          "epoch": "$epoch",
          "seq": $seq,
          "event_id": "$eventId",
          "kind": "$kind",
          "payload": ${eventJsonObj(eventId, cursor, status)}
        }
    """.trimIndent()

    private fun makeEvent(
        id: String,
        cursor: Long = 1L,
        status: EventStatus = EventStatus.PENDING,
        source: EventSource = EventSource.LIVE
    ) = GateEvent(
        id = id,
        cursor = cursor,
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "approve",
        title = "Event $id",
        reason = "test",
        risk = RiskLevel.NONE,
        expiry = futureExpiry,
        status = status,
        source = source
    )

    @Test
    fun buildSyncEventsStreamUrlIncludesProtocolSyncAndOptionalLocale() {
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream?protocol=sync",
            UrlNormalizer.buildSyncEventsStreamUrl("https://gate.example.com")
        )
        assertEquals(
            "wss://gate.example.com/api/v1/events/stream?protocol=sync&locale=zh-Hant",
            UrlNormalizer.buildSyncEventsStreamUrl("https://gate.example.com", "zh-Hant")
        )
    }

    @Test
    fun clientSyncMessageEncodingMatchesWireContract() {
        val helloInitial = JSONObject(ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L).toWireJson())
        assertEquals("hello", helloInitial.getString("type"))
        assertTrue(helloInitial.isNull("epoch"))
        assertEquals(0L, helloInitial.getLong("last_seen_seq"))

        val helloResume = JSONObject(ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 42L).toWireJson())
        assertEquals("hello", helloResume.getString("type"))
        assertEquals("ep-1", helloResume.getString("epoch"))
        assertEquals(42L, helloResume.getLong("last_seen_seq"))

        val ack = JSONObject(ClientSyncMessage.Ack(seq = 99L).toWireJson())
        assertEquals("ack", ack.getString("type"))
        assertEquals(99L, ack.getLong("seq"))
    }

    @Test
    fun serverSyncMessageDecodingMatchesAllSyncRsVariants() {
        val snap = ServerSyncMessage.fromJson(
            JSONObject(snapshotFrame("ep-1", 10L, 1L, "before_retention_floor", listOf(eventJsonObj("e1", 10L))))
        ) as ServerSyncMessage.Snapshot
        assertEquals("ep-1", snap.epoch)
        assertEquals(10L, snap.snapshotSeq)
        assertEquals(1L, snap.oldestRetainedSeq)
        assertEquals(SnapshotReason.BEFORE_RETENTION_FLOOR, snap.reason)
        assertEquals(listOf("e1"), snap.pending.map { it.id })

        val evt = ServerSyncMessage.fromJson(
            JSONObject(eventFrame("ep-1", 11L, "e1", "transition", "superseded"))
        ) as ServerSyncMessage.Event
        assertEquals("ep-1", evt.epoch)
        assertEquals(11L, evt.seq)
        assertEquals("e1", evt.eventId)
        assertEquals(SyncEventKind.TRANSITION, evt.kind)
        assertEquals(EventStatus.SUPERSEDED, evt.payload.status)

        val replay = ServerSyncMessage.fromJson(
            JSONObject("""{"type":"replay_complete","epoch":"ep-1","latest_seq":12}""")
        ) as ServerSyncMessage.ReplayComplete
        assertEquals("ep-1", replay.epoch)
        assertEquals(12L, replay.latestSeq)

        val gap = ServerSyncMessage.fromJson(
            JSONObject("""{"type":"gap","epoch":"ep-1","expected_seq":13,"received_seq":15}""")
        ) as ServerSyncMessage.Gap
        assertEquals("ep-1", gap.epoch)
        assertEquals(13L, gap.expectedSeq)
        assertEquals(15L, gap.receivedSeq)
    }

    @Test
    fun legacyProfileMigratesToNullEpochZeroSeqAndPersistsSyncState() {
        val legacyJson = JSONObject("""
            {
              "endpoint": "https://gate.example.com",
              "rp_id": "gate.example.com",
              "rp_name": "Gate",
              "device_id": "dev-1",
              "key_id": "key-1",
              "last_cursor": 77
            }
        """.trimIndent())
        val migrated = EndpointProfile.fromJson(legacyJson)
        assertEquals(77L, migrated.lastCursor)
        assertNull(migrated.syncEpoch)
        assertEquals(0L, migrated.lastSeenSeq)

        val store = ProfileStore(InMemoryPreferencesStore())
        store.saveProfile(migrated)
        store.setSyncState("https://gate.example.com", "ep-42", 123L)
        val reloaded = store.getProfile("https://gate.example.com")!!
        assertEquals("ep-42", reloaded.syncEpoch)
        assertEquals(123L, reloaded.lastSeenSeq)
        assertEquals(77L, reloaded.lastCursor)
    }

    @Test
    fun socketSendsHelloOnOpenAndAcksSnapshotAndContiguousEvents() {
        val transport = SyncScriptedTransport()
        val snapshots = mutableListOf<ServerSyncMessage.Snapshot>()
        val events = mutableListOf<ServerSyncMessage.Event>()
        val replays = mutableListOf<ServerSyncMessage.ReplayComplete>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialSyncEpoch = null,
            initialLastSeenSeq = 0L,
            onSyncSnapshot = { snapshots.add(it) },
            onSyncEvent = { events.add(it) },
            onReplayComplete = { replays.add(it) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.urls[0])
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], null, 0L)

        listener.onMessage(ws, snapshotFrame("ep-1", 42L, pendingJson = listOf(eventJsonObj("evt_42", 42L))))
        assertEquals(1, snapshots.size)
        assertEquals("ep-1", socket.syncEpoch)
        assertEquals(42L, socket.lastSeenSeq)
        assertAckFrame(ws.sentMessages[1], 42L)

        // Duplicate seq <= last_seen_seq must be ignored idempotently (no callback, no ack).
        listener.onMessage(ws, eventFrame("ep-1", 42L, "evt_42", "created", "pending"))
        assertEquals(0, events.size)
        assertEquals(2, ws.sentMessages.size)

        // Contiguous seq == 43 applies and acks.
        listener.onMessage(ws, eventFrame("ep-1", 43L, "evt_42", "transition", "approved"))
        assertEquals(1, events.size)
        assertEquals(43L, socket.lastSeenSeq)
        assertAckFrame(ws.sentMessages[2], 43L)

        // ReplayComplete at contiguous latest_seq == 43 marks replay complete without skipping.
        listener.onMessage(ws, """{"type":"replay_complete","epoch":"ep-1","latest_seq":43}""")
        assertEquals(1, replays.size)
        assertEquals(43L, socket.lastSeenSeq)

        socket.shutdown()
    }

    @Test
    fun socketSequenceGapTriggersResyncAndNeverSilentlySkips() {
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()
        val events = mutableListOf<ServerSyncMessage.Event>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialSyncEpoch = "ep-1",
            initialLastSeenSeq = 10L,
            onSyncEvent = { events.add(it) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        // seq 12 arrives when expected is 11 -> GAP! Must NOT deliver event, must reconnect with Hello(null, 0).
        listener1.onMessage(ws1, eventFrame("ep-1", 12L, "evt_12", "created", "pending"))
        assertTrue(events.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        socket.shutdown()
    }

    @Test
    fun socketEpochMismatchTriggersResync() {
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()
        val events = mutableListOf<ServerSyncMessage.Event>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialSyncEpoch = "ep-old",
            initialLastSeenSeq = 5L,
            onSyncEvent = { events.add(it) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, eventFrame("ep-new", 6L, "evt_6", "created", "pending"))
        assertTrue(events.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        socket.shutdown()
    }

    @Test
    fun socketServerGapFrameTriggersResync() {
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialSyncEpoch = "ep-1",
            initialLastSeenSeq = 10L,
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, """{"type":"gap","epoch":"ep-1","expected_seq":11,"received_seq":15}""")
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        socket.shutdown()
    }

    @Test
    fun liveFeedStateSnapshotReplacesStalePendingAndPreservesLocalSimulated() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Seed stale live card and a local simulated event.
        val sim = makeEvent("sim_1", cursor = 0L, source = EventSource.LOCAL_SIMULATED)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(sim, makeEvent("stale_1", cursor = 1L)))
        assertEquals(listOf("sim_1", "stale_1"), state.currentEvents.map { it.id })

        val persisted = mutableListOf<Pair<String, Long>>()
        assertTrue(
            state.applySyncSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshotEpoch = "ep-1",
                snapshotSeq = 10L,
                pending = listOf(makeEvent("fresh_10", cursor = 10L)),
                onSyncStateChanged = { e, s -> persisted.add(e to s) }
            )
        )
        assertEquals(listOf("sim_1", "fresh_10"), state.currentEvents.map { it.id })
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertTrue(state.isSyncCaughtUp)
        assertEquals(listOf("ep-1" to 10L), persisted)
    }

    @Test
    fun coldStart420BoundarySnapshotAtNAndTransitionAtNPlus1RemovesCardCleanly() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Cold-start snapshot at seq=42 with pending card evt_42.
        state.applySyncSnapshot(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshotEpoch = "ep-1",
            snapshotSeq = 42L,
            pending = listOf(makeEvent("evt_42", cursor = 42L))
        )
        assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })

        // Duplicate seq <= 42 is ignored idempotently.
        assertEquals(
            SyncApplyResult.Duplicate,
            state.applySyncEvent(endpoint, epoch, false, "ep-1", 42L, "evt_42", SyncEventKind.CREATED, makeEvent("evt_42", 42L))
        )

        // Terminal transition arrives at seq=43 -> card removed cleanly & lastSeenSeq advances to 43.
        assertEquals(
            SyncApplyResult.Applied,
            state.applySyncEvent(
                endpoint, epoch, false, "ep-1", 43L, "evt_42",
                SyncEventKind.TRANSITION, makeEvent("evt_42", 43L, EventStatus.APPROVED)
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(43L, state.currentLastSeenSeq)

        // Terminal transition for unseen event_id at seq=44 is clean no-op + advances seq.
        assertEquals(
            SyncApplyResult.Applied,
            state.applySyncEvent(
                endpoint, epoch, false, "ep-1", 44L, "evt_never_seen",
                SyncEventKind.TRANSITION, makeEvent("evt_never_seen", 44L, EventStatus.SUPERSEDED)
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(44L, state.currentLastSeenSeq)

        // Gap at seq=46 returns Gap without advancing lastSeenSeq.
        assertEquals(
            SyncApplyResult.Gap(expectedSeq = 45L, receivedSeq = 46L),
            state.applySyncEvent(
                endpoint, epoch, false, "ep-1", 46L, "evt_46",
                SyncEventKind.CREATED, makeEvent("evt_46", 46L, EventStatus.PENDING)
            )
        )
        assertEquals(44L, state.currentLastSeenSeq)

        // Epoch mismatch returns EpochMismatch without advancing state.
        assertEquals(
            SyncApplyResult.EpochMismatch,
            state.applySyncEvent(
                endpoint, epoch, false, "ep-other", 45L, "evt_45",
                SyncEventKind.CREATED, makeEvent("evt_45", 45L, EventStatus.PENDING)
            )
        )
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(44L, state.currentLastSeenSeq)
    }

    @Test
    fun restSyncHeadersAreParsedCaseInsensitively() {
        val client = GateClient(
            transport = object : HttpTransport {
                override fun get(url: String, headers: Map<String, String>): HttpResponse = HttpResponse(
                    code = 200,
                    body = "[${eventJsonObj("e1", 10L)}]",
                    headers = mapOf(
                        "X-Sentinel-Sync-Epoch" to "ep-99",
                        "X-Sentinel-Sync-Seq" to "150",
                        "X-Sentinel-Oldest-Retained-Seq" to "25",
                        "X-Sentinel-Latest-Cursor" to "10",
                        "X-Sentinel-Instance-Id" to "inst-abc"
                    )
                )
                override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse =
                    throw UnsupportedOperationException()
                override fun delete(url: String, headers: Map<String, String>): HttpResponse =
                    throw UnsupportedOperationException()
            }
        )

        val snap = client.listEventsSnapshot("https://gate.example.com")
        assertEquals("ep-99", snap.syncEpoch)
        assertEquals(150L, snap.syncSeq)
        assertEquals(25L, snap.oldestRetainedSeq)
        assertEquals(10L, snap.latestCursor)
        assertEquals("inst-abc", snap.instanceId)
        assertFalse(snap.events.isEmpty())
    }

    @Test
    fun lateRestSnapshotCannotOverwriteActiveSyncStateOrRollBackSeq() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Apply authoritative sync snapshot at seq=10 with evt_10.
        assertTrue(
            state.applySyncSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshotEpoch = "ep-1",
                snapshotSeq = 10L,
                pending = listOf(makeEvent("evt_10", cursor = 10L))
            )
        )
        // Apply live sync event at seq=11 adding evt_11.
        assertEquals(
            SyncApplyResult.Applied,
            state.applySyncEvent(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                eventEpoch = "ep-1",
                seq = 11L,
                eventId = "evt_11",
                kind = SyncEventKind.CREATED,
                payload = makeEvent("evt_11", cursor = 11L, status = EventStatus.PENDING)
            )
        )
        assertEquals(listOf("evt_10", "evt_11"), state.currentEvents.map { it.id })
        assertEquals(11L, state.currentLastSeenSeq)

        // Inject a stale late REST response carrying an older/different card set.
        val restAccepted = state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(makeEvent("stale_rest_9", cursor = 9L)),
            snapshotStartSeq = 0L,
            previousCursor = 9L,
            latestCursor = 9L,
            instanceId = "inst-old"
        )
        assertFalse("Late REST reconcile must be rejected while sync protocol is active", restAccepted)
        assertEquals(listOf("evt_10", "evt_11"), state.currentEvents.map { it.id })
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(11L, state.currentLastSeenSeq)
    }

    @Test
    fun unknownEventStatusIsStrictAndNeverFailsOpenToPending() {
        assertEquals(EventStatus.UNKNOWN, EventStatus.fromWire("cancelled"))
        assertEquals(EventStatus.UNKNOWN, EventStatus.fromWire("future_terminal"))
        assertEquals(EventStatus.UNKNOWN, EventStatus.fromWire(""))
        assertEquals(EventStatus.PENDING, EventStatus.fromWire("pending"))
        assertEquals(EventStatus.SUPERSEDED, EventStatus.fromWire("SUPERSEDED"))

        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Snapshot containing an unknown-status card must drop it fail-closed.
        assertTrue(
            state.applySyncSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshotEpoch = "ep-1",
                snapshotSeq = 10L,
                pending = listOf(
                    makeEvent("evt_good", cursor = 10L, status = EventStatus.PENDING),
                    makeEvent("evt_unknown", cursor = 10L, status = EventStatus.UNKNOWN)
                )
            )
        )
        assertEquals(listOf("evt_good"), state.currentEvents.map { it.id })

        // Transitioning an existing pending card to an unknown status removes it fail-closed.
        val parsedUnknown = GateEvent.fromJson(JSONObject(eventJsonObj("evt_good", 11L, "cancelled")))
        assertEquals(EventStatus.UNKNOWN, parsedUnknown.status)
        assertEquals(
            SyncApplyResult.Applied,
            state.applySyncEvent(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                eventEpoch = "ep-1",
                seq = 11L,
                eventId = "evt_good",
                kind = SyncEventKind.TRANSITION,
                payload = parsedUnknown
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(11L, state.currentLastSeenSeq)
    }

    @Test
    fun socketWithAutoAckDisabledDefersAckUntilExplicitSendAckAfterApply() {
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()
        val snapshots = mutableListOf<ServerSyncMessage.Snapshot>()
        val events = mutableListOf<ServerSyncMessage.Event>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            autoAck = false,
            onSyncSnapshot = { snapshots.add(it) },
            onSyncEvent = { events.add(it) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], null, 0L)

        // Snapshot delivered -> NO Ack yet until caller applies & calls sendAck.
        listener.onMessage(ws, snapshotFrame("ep-1", 20L, pendingJson = listOf(eventJsonObj("e20", 20L))))
        assertEquals(1, snapshots.size)
        assertEquals(1, ws.sentMessages.size)
        assertTrue(socket.sendAck(20L))
        assertAckFrame(ws.sentMessages[1], 20L)

        // Event with unknown status triggers warning and defers Ack.
        listener.onMessage(ws, eventFrame("ep-1", 21L, "e20", "transition", "cancelled"))
        assertEquals(1, events.size)
        assertEquals(1, warnings.size)
        assertEquals(2, ws.sentMessages.size)
        assertTrue(socket.sendAck(21L))
        assertAckFrame(ws.sentMessages[2], 21L)

        socket.shutdown()
    }

    @Test
    fun replayCompleteWithSeqAheadTriggersResyncWithoutFastForwarding() {
        // B11-3: LiveFeedState must reject ReplayComplete when latestSeq > lastSeenSeq.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)
        assertTrue(
            state.applySyncSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshotEpoch = "ep-1",
                snapshotSeq = 10L,
                pending = listOf(makeEvent("evt_10", cursor = 10L))
            )
        )
        assertFalse(
            state.applyReplayComplete(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                eventEpoch = "ep-1",
                latestSeq = 12L
            )
        )
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)

        // B11-3: EventFeedSocket must trigger forced resync instead of fast-forwarding lastSeenSeq.
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()
        val replays = mutableListOf<ServerSyncMessage.ReplayComplete>()
        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            initialSyncEpoch = "ep-1",
            initialLastSeenSeq = 10L,
            onReplayComplete = { replays.add(it) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )
        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, """{"type":"replay_complete","epoch":"ep-1","latest_seq":12}""")
        assertTrue(replays.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)
        socket.shutdown()
    }

    @Test
    fun replayCompleteWithNullEpochTriggersResyncWithoutSettingEpochOrSeq() {
        // B10-4: LiveFeedState must reject ReplayComplete when syncEpoch == null.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)
        assertFalse(
            state.applyReplayComplete(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                eventEpoch = "ep-1",
                latestSeq = 5L
            )
        )
        assertNull(state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)
        assertFalse(state.isSyncCaughtUp)

        // B10-4: EventFeedSocket must force resync when ReplayComplete arrives before Snapshot establishes epoch.
        val transport = SyncScriptedTransport()
        val warnings = mutableListOf<String>()
        val replays = mutableListOf<ServerSyncMessage.ReplayComplete>()
        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            initialSyncEpoch = null,
            initialLastSeenSeq = 0L,
            onReplayComplete = { replays.add(it) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = SyncManualScheduler()
        )
        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, """{"type":"replay_complete","epoch":"ep-1","latest_seq":5}""")
        assertTrue(replays.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)
        socket.shutdown()
    }
}
