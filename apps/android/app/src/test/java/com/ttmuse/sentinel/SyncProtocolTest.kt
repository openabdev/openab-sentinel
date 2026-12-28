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
import com.ttmuse.sentinel.store.SyncCursorSnapshot
import com.ttmuse.sentinel.store.SyncTransitionOutcome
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
    var sendResult: Boolean = true
    var onSend: ((String) -> Boolean)? = null

    override fun request(): Request = Request.Builder().url("https://gate.example.com").build()
    override fun queueSize(): Long = 0L
    override fun send(text: String): Boolean {
        sentMessages.add(text)
        return onSend?.invoke(text) ?: sendResult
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
    val scheduledDelaysMs = mutableListOf<Long>()
    private var isShutdownFlag = false

    val pendingCount: Int get() = tasks.size

    fun runNext(): Boolean {
        if (tasks.isEmpty()) return false
        val task = tasks.removeAt(0)
        task.run()
        return true
    }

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
        scheduledDelaysMs.add(unit.toMillis(delay))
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
        assertFalse("Wire Hello must not include force_snapshot field", obj.has("force_snapshot"))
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

    private fun wireCoordinator(
        state: LiveFeedState,
        endpoint: String,
        sessionEpoch: Long,
        transport: SyncScriptedTransport,
        scheduler: SyncManualScheduler = SyncManualScheduler(),
        persisted: MutableList<SyncCursorSnapshot> = mutableListOf(),
        warnings: MutableList<String> = mutableListOf(),
        initialForceSnapshot: Boolean = false,
        onStateChange: (Boolean) -> Unit = {},
        onTransportError: (Throwable) -> Unit = {},
        onDisconnectDetail: (String) -> Unit = {},
        reconnectDelayMillis: (Int) -> Long = { 0L },
        maxSyncResyncAttempts: Int = EventFeedSocket.DEFAULT_MAX_SYNC_RESYNC_ATTEMPTS,
        lowFrequencyRetryDelayMillis: Long = EventFeedSocket.DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS,
        onReconnectExhausted: () -> Unit = {}
    ): EventFeedSocket {
        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            initialForceSnapshot = initialForceSnapshot,
            helloProvider = { state.syncCursorSnapshot.toHelloMessage() },
            onStateChange = onStateChange,
            onTransportError = onTransportError,
            onDisconnectDetail = onDisconnectDetail,
            onSyncMessage = { message, generation ->
                if (!socket.isCurrentGeneration(generation)) return@EventFeedSocket
                when (val outcome = state.applySyncMessage(endpoint, sessionEpoch, isDemoMode = false, message = message)) {
                    is SyncTransitionOutcome.Applied -> {
                        outcome.warning?.let { warnings.add(it) }
                        outcome.persistCursor?.let { persisted.add(it) }
                        outcome.ackSeq?.let { seq -> socket.sendAck(seq, expectedGeneration = generation) }
                        if (outcome.deckReplaced && message is ServerSyncMessage.Snapshot) {
                            socket.confirmSnapshotReceived(expectedGeneration = generation)
                        } else {
                            socket.recordSyncProgress(expectedGeneration = generation)
                        }
                    }
                    is SyncTransitionOutcome.RequestResync -> {
                        warnings.add(outcome.reason)
                        socket.requestResync(forceSnapshot = outcome.forceSnapshot, expectedGeneration = generation)
                    }
                    is SyncTransitionOutcome.Ignored, is SyncTransitionOutcome.Inactive -> Unit
                }
            },
            onProtocolWarning = { warnings.add(it) },
            reconnectDelayMillis = reconnectDelayMillis,
            maxSyncResyncAttempts = maxSyncResyncAttempts,
            lowFrequencyRetryDelayMillis = lowFrequencyRetryDelayMillis,
            onReconnectExhausted = onReconnectExhausted,
            scheduler = scheduler
        )
        return socket
    }

    @Test
    fun socketSendsHelloFromLiveFeedStateAndAcksAfterCommit() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val persisted = mutableListOf<SyncCursorSnapshot>()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, persisted = persisted)

        socket.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.urls[0])
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], null, 0L)

        listener.onMessage(ws, snapshotFrame("ep-1", 42L, pendingJson = listOf(eventJsonObj("evt_42", 42L))))
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(42L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot("ep-1", 42L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })
        assertAckFrame(ws.sentMessages[1], 42L)

        // Duplicate seq <= last_seen_seq is ignored idempotently in LiveFeedState (no ack, no extra persist).
        listener.onMessage(ws, eventFrame("ep-1", 42L, "evt_42", "created", "pending"))
        assertEquals(2, ws.sentMessages.size)
        assertEquals(1, persisted.size)

        // Contiguous seq == 43 applies, persists, and acks.
        listener.onMessage(ws, eventFrame("ep-1", 43L, "evt_42", "transition", "approved"))
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(43L, state.currentLastSeenSeq)
        assertAckFrame(ws.sentMessages[2], 43L)

        // ReplayComplete at contiguous latest_seq == 43 marks replay complete without skipping or acking.
        listener.onMessage(ws, """{"type":"replay_complete","epoch":"ep-1","latest_seq":43}""")
        assertTrue(state.isSyncCaughtUp)
        assertEquals(43L, state.currentLastSeenSeq)
        assertEquals(3, ws.sentMessages.size)

        socket.shutdown()
    }

    @Test
    fun sequenceGapTriggersResyncWithoutAdvancingOrMutatingStateEarly() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val warnings = mutableListOf<String>()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler, warnings = warnings)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], "ep-1", 10L)

        // B4-F3: seq 12 arrives when expected is 11 -> GAP! LiveFeedState must NOT advance or wipe cursor early;
        // EventFeedSocket schedules replay-first reconnect with Hello("ep-1", 10) (aligned with iOS #453).
        listener1.onMessage(ws1, eventFrame("ep-1", 12L, "evt_12", "created", "pending"))
        assertTrue(state.currentEvents.isEmpty())
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 10L)

        socket.shutdown()
    }

    @Test
    fun epochMismatchTriggersResyncWithoutMutatingStateEarly() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-old", initialLastSeenSeq = 5L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val warnings = mutableListOf<String>()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler, warnings = warnings)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], "ep-old", 5L)

        listener1.onMessage(ws1, eventFrame("ep-new", 6L, "evt_6", "created", "pending"))
        assertTrue(state.currentEvents.isEmpty())
        assertEquals("ep-old", state.currentSyncEpoch)
        assertEquals(5L, state.currentLastSeenSeq)
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        socket.shutdown()
    }

    @Test
    fun serverGapFrameTriggersResyncWithoutMutatingStateEarly() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val warnings = mutableListOf<String>()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler, warnings = warnings)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, """{"type":"gap","epoch":"ep-1","expected_seq":11,"received_seq":15}""")
        assertEquals(1, warnings.size)
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())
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

        val sim = makeEvent("sim_1", cursor = 0L, source = EventSource.LOCAL_SIMULATED)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(sim, makeEvent("stale_1", cursor = 1L)))
        assertEquals(listOf("sim_1", "stale_1"), state.currentEvents.map { it.id })

        val outcome = state.applySyncMessage(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            message = ServerSyncMessage.Snapshot(
                epoch = "ep-1",
                snapshotSeq = 10L,
                oldestRetainedSeq = 1L,
                reason = SnapshotReason.INITIAL,
                pending = listOf(makeEvent("fresh_10", cursor = 10L))
            )
        )
        assertEquals(
            SyncTransitionOutcome.Applied(
                persistCursor = SyncCursorSnapshot("ep-1", 10L),
                ackSeq = 10L,
                deckReplaced = true,
                warning = null
            ),
            outcome
        )
        assertEquals(listOf("sim_1", "fresh_10"), state.currentEvents.map { it.id })
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertTrue(state.isSyncCaughtUp)
    }

    @Test
    fun coldStart420BoundarySnapshotAtNAndTransitionAtNPlus1RemovesCardCleanly() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Cold-start snapshot at seq=42 with pending card evt_42.
        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-1",
                    snapshotSeq = 42L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.INITIAL,
                    pending = listOf(makeEvent("evt_42", cursor = 42L))
                )
            ) is SyncTransitionOutcome.Applied
        )
        assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })

        // Duplicate seq <= 42 is ignored idempotently.
        assertEquals(
            SyncTransitionOutcome.Ignored,
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-1", 42L, "evt_42", SyncEventKind.CREATED, makeEvent("evt_42", 42L))
            )
        )

        // Terminal transition arrives at seq=43 -> card removed cleanly & lastSeenSeq advances to 43.
        assertEquals(
            SyncTransitionOutcome.Applied(SyncCursorSnapshot("ep-1", 43L), ackSeq = 43L, deckReplaced = false),
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-1", 43L, "evt_42", SyncEventKind.TRANSITION, makeEvent("evt_42", 43L, EventStatus.APPROVED))
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(43L, state.currentLastSeenSeq)

        // Terminal transition for unseen event_id at seq=44 is clean no-op + advances seq.
        assertEquals(
            SyncTransitionOutcome.Applied(SyncCursorSnapshot("ep-1", 44L), ackSeq = 44L, deckReplaced = false),
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-1", 44L, "evt_never_seen", SyncEventKind.TRANSITION, makeEvent("evt_never_seen", 44L, EventStatus.SUPERSEDED))
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(44L, state.currentLastSeenSeq)

        // Gap at seq=46 returns replay-first RequestResync(forceSnapshot = false) without advancing lastSeenSeq.
        val gapOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Event("ep-1", 46L, "evt_46", SyncEventKind.CREATED, makeEvent("evt_46", 46L))
        )
        assertTrue(gapOutcome is SyncTransitionOutcome.RequestResync)
        assertFalse((gapOutcome as SyncTransitionOutcome.RequestResync).forceSnapshot)
        assertEquals(44L, state.currentLastSeenSeq)

        // Epoch mismatch returns RequestResync without advancing lastSeenSeq.
        val epochOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Event("ep-2", 45L, "evt_45", SyncEventKind.CREATED, makeEvent("evt_45", 45L))
        )
        assertTrue(epochOutcome is SyncTransitionOutcome.RequestResync)
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(44L, state.currentLastSeenSeq)
    }

    @Test
    fun eventBeforeEpochEstablishedAndEnvelopeIdMismatchAreRejectedFailClosed() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Event arriving when syncEpoch == null must force resync.
        val nullEpochOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Event("ep-1", 1L, "evt_1", SyncEventKind.CREATED, makeEvent("evt_1", 1L))
        )
        assertTrue(nullEpochOutcome is SyncTransitionOutcome.RequestResync)
        assertNull(state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)

        // Establish epoch via Snapshot.
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 10L, 1L, SnapshotReason.INITIAL, emptyList())
            ) is SyncTransitionOutcome.Applied
        )

        // Envelope eventId != payload.id must force resync without mutating deck or lastSeenSeq.
        val mismatchOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Event("ep-1", 11L, "evt_envelope", SyncEventKind.CREATED, makeEvent("evt_payload", 11L))
        )
        assertTrue(mismatchOutcome is SyncTransitionOutcome.RequestResync)
        assertEquals(10L, state.currentLastSeenSeq)
        assertTrue(state.currentEvents.isEmpty())
    }

    @Test
    fun sameEpochWsSnapshotRegressionRequestsResyncWhileEqualSeqWsSnapshotIsAccepted() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 20L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_20", 20L)))
            ) is SyncTransitionOutcome.Applied
        )

        // B4-F1: Same-epoch WS snapshot regression (snapshotSeq=15 < 20) must trigger forced-snapshot resync
        // without rolling back lastSeenSeq or mutating pending events.
        val rollbackOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 15L, 1L, SnapshotReason.REQUESTED, listOf(makeEvent("evt_stale", 15L)))
        )
        assertTrue(rollbackOutcome is SyncTransitionOutcome.RequestResync)
        val resync = rollbackOutcome as SyncTransitionOutcome.RequestResync
        assertTrue(resync.forceSnapshot)
        assertTrue(resync.reason.contains("snapshot_regression"))
        assertEquals(20L, state.currentLastSeenSeq)
        assertEquals(listOf("evt_20"), state.currentEvents.map { it.id })

        // Same-epoch WS Snapshot at equal seq (20 == 20, e.g. forced resync) MUST be accepted and acked.
        val equalOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 20L, 1L, SnapshotReason.REQUESTED, listOf(makeEvent("evt_20", 20L)))
        )
        assertEquals(
            SyncTransitionOutcome.Applied(SyncCursorSnapshot("ep-1", 20L), ackSeq = 20L, deckReplaced = true),
            equalOutcome
        )
    }

    @Test
    fun lateRestSnapshotAfterNewerWsEventIsIgnoredNoOp() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 10L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_10", 10L)))
            ) is SyncTransitionOutcome.Applied
        )
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-1", 11L, "evt_11", SyncEventKind.CREATED, makeEvent("evt_11", 11L))
            ) is SyncTransitionOutcome.Applied
        )

        // Late REST snapshot (seq=9 < 11) in same epoch -> Ignored no-op.
        assertEquals(
            SyncTransitionOutcome.Ignored,
            state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 9L,
                pending = listOf(makeEvent("stale_rest_9", 9L))
            )
        )
        // Equal REST snapshot (seq=11 == 11) in same epoch -> Ignored no-op.
        assertEquals(
            SyncTransitionOutcome.Ignored,
            state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 11L,
                pending = listOf(makeEvent("same_rest_11", 11L))
            )
        )
        // Headerless REST fallback once syncEpoch is established -> Ignored no-op.
        assertFalse(
            state.reconcileSnapshotIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                snapshot = listOf(makeEvent("headerless_rest", 9L)),
                latestCursor = 9L,
                instanceId = "inst-old"
            )
        )
        assertEquals(listOf("evt_10", "evt_11"), state.currentEvents.map { it.id })
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(11L, state.currentLastSeenSeq)
    }

    @Test
    fun fresherRestSnapshotWhileDisconnectedReplacesDeckAndAdvancesReconnectHello() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        listener1.onMessage(ws1, snapshotFrame("ep-1", 10L, pendingJson = listOf(eventJsonObj("evt_10", 10L))))
        listener1.onMessage(ws1, eventFrame("ep-1", 11L, "evt_11", "created", "pending"))
        assertEquals(11L, state.currentLastSeenSeq)

        // WS disconnects.
        listener1.onClosed(ws1, 1001, "going_away")

        // While WS is disconnected, a fresher REST snapshot arrives at (ep-1, seq=15).
        val restOutcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = false,
            syncEpoch = "ep-1",
            syncSeq = 15L,
            pending = listOf(makeEvent("evt_15", 15L))
        )
        assertEquals(
            SyncTransitionOutcome.Applied(
                persistCursor = SyncCursorSnapshot("ep-1", 15L),
                ackSeq = null,
                deckReplaced = true
            ),
            restOutcome
        )
        assertEquals(listOf("evt_15"), state.currentEvents.map { it.id })
        assertEquals(SyncCursorSnapshot("ep-1", 15L), state.syncCursorSnapshot)

        // Next WS reconnect MUST send Hello(epoch="ep-1", last_seen_seq=15).
        socket.resetReconnectBudgetAndReconnect()
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 15L)

        socket.shutdown()
    }

    @Test
    fun restSnapshotWithNewEpochReplacesDeckClearsDecidedIdsAndUpdatesHello() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)

        assertTrue(
            state.applySyncMessage(
                endpoint, sessionEpoch, false,
                ServerSyncMessage.Snapshot("ep-1", 10L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_1", 10L)))
            ) is SyncTransitionOutcome.Applied
        )
        // Locally decide evt_1 in ep-1 -> tombstoned in decidedIds.
        state.removeEvent("evt_1")
        assertTrue(state.currentEvents.isEmpty())

        // Same-epoch REST snapshot with newer seq=12 still respects decidedIds resurrection guard.
        assertTrue(
            state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = sessionEpoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 12L,
                pending = listOf(makeEvent("evt_1", 12L))
            ) is SyncTransitionOutcome.Applied
        )
        assertTrue(state.currentEvents.isEmpty())

        // New-epoch REST snapshot (ep-2, seq=1) clears decidedIds and replaces deck atomically.
        val newEpochOutcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = false,
            syncEpoch = "ep-2",
            syncSeq = 1L,
            pending = listOf(makeEvent("evt_1", 1L))
        )
        assertEquals(
            SyncTransitionOutcome.Applied(SyncCursorSnapshot("ep-2", 1L), ackSeq = null, deckReplaced = true),
            newEpochOutcome
        )
        assertEquals(listOf("evt_1"), state.currentEvents.map { it.id })
        assertEquals(SyncCursorSnapshot("ep-2", 1L), state.syncCursorSnapshot)
    }

    @Test
    fun rapidReconnectNeverSendsStaleHelloAndFencesStaleGenerationAck() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val receivedGenerations = mutableListOf<Long>()

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            helloProvider = { state.syncCursorSnapshot.toHelloMessage() },
            onSyncMessage = { message, generation ->
                receivedGenerations.add(generation)
                val outcome = state.applySyncMessage(endpoint, sessionEpoch, false, message)
                if (outcome is SyncTransitionOutcome.Applied) {
                    outcome.ackSeq?.let { socket.sendAck(it, expectedGeneration = generation) }
                }
            },
            scheduler = scheduler
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], null, 0L)

        listener1.onMessage(ws1, snapshotFrame("ep-1", 10L, pendingJson = listOf(eventJsonObj("evt_10", 10L))))
        listener1.onMessage(ws1, eventFrame("ep-1", 11L, "evt_11", "created", "pending"))
        val gen1 = receivedGenerations.last()

        // Rapid reconnect right after commit -> gen 2 MUST send Hello("ep-1", 11), never stale (null, 0) or (ep-1, 10).
        socket.resetReconnectBudgetAndReconnect()
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 11L)

        // Late Ack from superseded gen 1 MUST be fenced and never sent on ws2.
        assertFalse(socket.sendAck(11L, expectedGeneration = gen1))
        assertEquals(1, ws2.sentMessages.size)

        // Advance on gen 2, then rapid reconnect to gen 3 -> MUST send Hello("ep-1", 12).
        listener2.onMessage(ws2, eventFrame("ep-1", 12L, "evt_12", "created", "pending"))
        assertAckFrame(ws2.sentMessages[1], 12L)
        val gen2 = receivedGenerations.last()
        assertTrue(socket.requestResync(forceSnapshot = false, expectedGeneration = gen2))
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], "ep-1", 12L)

        socket.shutdown()
    }

    @Test
    fun forcedSnapshotResyncFlagSurvivesHandshakeFailureUntilFirstOpen() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], "ep-1", 20L)

        // Trigger forced snapshot resync; ws2 fails handshake BEFORE onOpen.
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.sockets.size)
        val (ws2, listener2) = transport.sockets[1]
        listener2.onFailure(ws2, RuntimeException("transient handshake error"), null)

        // Scheduled retry opens ws3 -> one-shot forceSnapshot flag must still send Hello(null, 0).
        // Simulate scheduler firing the scheduled reconnect task:
        val pending = scheduler.shutdownNow()
        assertEquals(1, pending.size)
        pending[0].run()

        assertEquals(3, transport.sockets.size)
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], null, 0L)

        // Authoritative Snapshot commits (ep-2, 5); subsequent reconnect sends Hello("ep-2", 5).
        listener3.onMessage(ws3, snapshotFrame("ep-2", 5L))
        socket.resetReconnectBudgetAndReconnect()
        val (ws4, listener4) = transport.sockets[3]
        listener4.onOpen(ws4, ok101())
        assertHelloFrame(ws4.sentMessages[0], "ep-2", 5L)

        socket.shutdown()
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

        // Snapshot containing an unknown-status card must drop it fail-closed and emit warning.
        val snapOutcome = state.applySyncMessage(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            message = ServerSyncMessage.Snapshot(
                epoch = "ep-1",
                snapshotSeq = 10L,
                oldestRetainedSeq = 1L,
                reason = SnapshotReason.INITIAL,
                pending = listOf(
                    makeEvent("evt_good", cursor = 10L, status = EventStatus.PENDING),
                    makeEvent("evt_unknown", cursor = 10L, status = EventStatus.UNKNOWN)
                )
            )
        )
        assertTrue(snapOutcome is SyncTransitionOutcome.Applied && snapOutcome.warning != null)
        assertEquals(listOf("evt_good"), state.currentEvents.map { it.id })

        // Transitioning an existing pending card to an unknown status removes it fail-closed.
        val parsedUnknown = GateEvent.fromJson(JSONObject(eventJsonObj("evt_good", 11L, "cancelled")))
        assertEquals(EventStatus.UNKNOWN, parsedUnknown.status)
        val evtOutcome = state.applySyncMessage(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            message = ServerSyncMessage.Event(
                epoch = "ep-1",
                seq = 11L,
                eventId = "evt_good",
                kind = SyncEventKind.TRANSITION,
                payload = parsedUnknown
            )
        )
        assertTrue(evtOutcome is SyncTransitionOutcome.Applied && evtOutcome.warning != null)
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(11L, state.currentLastSeenSeq)
    }

    @Test
    fun pureTransportSocketDefersAckUntilExplicitSendAckAfterApply() {
        val transport = SyncScriptedTransport()
        val received = mutableListOf<Pair<ServerSyncMessage, Long>>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            helloProvider = { ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L) },
            onSyncMessage = { msg, gen -> received.add(msg to gen) },
            scheduler = SyncManualScheduler()
        )

        socket.connect()
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], null, 0L)

        // Snapshot delivered -> NO Ack yet until caller applies & calls sendAck.
        listener.onMessage(ws, snapshotFrame("ep-1", 20L, pendingJson = listOf(eventJsonObj("e20", 20L))))
        assertEquals(1, received.size)
        assertTrue(received[0].first is ServerSyncMessage.Snapshot)
        assertEquals(1, ws.sentMessages.size)
        assertTrue(socket.sendAck(20L, expectedGeneration = received[0].second))
        assertAckFrame(ws.sentMessages[1], 20L)

        // Event delivered -> forwarded raw without socket-side validation or auto-Ack.
        listener.onMessage(ws, eventFrame("ep-1", 99L, "e99", "created", "pending"))
        assertEquals(2, received.size)
        assertTrue(received[1].first is ServerSyncMessage.Event)
        assertEquals(2, ws.sentMessages.size)

        socket.shutdown()
    }

    @Test
    fun replayCompleteWithSeqAheadTriggersResyncWithoutFastForwarding() {
        // B11-3: Single-owner LiveFeedState rejects ReplayComplete when latestSeq > lastSeenSeq
        // and triggers forced snapshot resync via EventFeedSocket.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val warnings = mutableListOf<String>()
        val socket = wireCoordinator(state, endpoint, epoch, transport, scheduler = scheduler, warnings = warnings)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        listener1.onMessage(ws1, snapshotFrame("ep-1", 10L, pendingJson = listOf(eventJsonObj("evt_10", 10L))))

        listener1.onMessage(ws1, """{"type":"replay_complete","epoch":"ep-1","latest_seq":12}""")
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)
        socket.shutdown()
    }

    @Test
    fun replayCompleteWithNullEpochTriggersResyncWithoutSettingEpochOrSeq() {
        // B10-4: Single-owner LiveFeedState rejects ReplayComplete when syncEpoch == null
        // and triggers forced snapshot resync via EventFeedSocket.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val warnings = mutableListOf<String>()
        val socket = wireCoordinator(state, endpoint, epoch, transport, scheduler = scheduler, warnings = warnings)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())

        listener1.onMessage(ws1, """{"type":"replay_complete","epoch":"ep-1","latest_seq":5}""")
        assertNull(state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)
        assertFalse(state.isSyncCaughtUp)
        assertEquals(1, warnings.size)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.sockets.size)

        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)
        socket.shutdown()
    }

    @Test
    fun sameEpochWsSnapshotRegressionTriggersForcedSnapshotResync() {
        // B4-F1: Same-epoch WS snapshot with snapshotSeq < lastSeenSeq must trigger
        // RequestResync(forceSnapshot = true, reason = "snapshot_regression...") rather than silent Ignored.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-1",
                    snapshotSeq = 10L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.INITIAL,
                    pending = listOf(makeEvent("evt_10", cursor = 10L))
                )
            ) is SyncTransitionOutcome.Applied
        )

        val regressedOutcome = state.applySyncMessage(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            message = ServerSyncMessage.Snapshot(
                epoch = "ep-1",
                snapshotSeq = 8L,
                oldestRetainedSeq = 1L,
                reason = SnapshotReason.INITIAL,
                pending = listOf(makeEvent("evt_8", cursor = 8L))
            )
        )
        assertTrue(regressedOutcome is SyncTransitionOutcome.RequestResync)
        val resync = regressedOutcome as SyncTransitionOutcome.RequestResync
        assertTrue(resync.forceSnapshot)
        assertTrue(resync.reason.contains("snapshot_regression"))
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        assertEquals(listOf("evt_10"), state.currentEvents.map { it.id })

        // Same-epoch equal-seq WS snapshot remains valid (Applied).
        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-1",
                    snapshotSeq = 10L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.INITIAL,
                    pending = listOf(makeEvent("evt_10", cursor = 10L))
                )
            ) is SyncTransitionOutcome.Applied
        )

        // Same-epoch regressed REST snapshot remains Ignored (never triggers WS resync).
        assertEquals(
            SyncTransitionOutcome.Ignored,
            state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 8L,
                pending = listOf(makeEvent("evt_8", cursor = 8L))
            )
        )
    }

    @Test
    fun staleGen1RequestResyncDoesNotTearDownOrArmForceSnapshotOnGen2() {
        // B5-F1: A stale gen-1 RequestResync executed after gen-2 is established and has applied
        // a valid snapshot must leave gen-2 uncancelled and must NOT arm forceSnapshot on gen-2.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val receivedGenerations = mutableListOf<Long>()

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            helloProvider = { state.syncCursorSnapshot.toHelloMessage() },
            onSyncMessage = { message, generation ->
                receivedGenerations.add(generation)
                when (val outcome = state.applySyncMessage(endpoint, sessionEpoch, false, message)) {
                    is SyncTransitionOutcome.Applied -> {
                        outcome.ackSeq?.let { socket.sendAck(it, expectedGeneration = generation) }
                    }
                    is SyncTransitionOutcome.RequestResync -> {
                        socket.requestResync(forceSnapshot = outcome.forceSnapshot, expectedGeneration = generation)
                    }
                    is SyncTransitionOutcome.Ignored, is SyncTransitionOutcome.Inactive -> Unit
                }
            },
            scheduler = scheduler
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        listener1.onMessage(ws1, snapshotFrame("ep-1", 10L, pendingJson = listOf(eventJsonObj("evt_10", 10L))))
        val gen1 = receivedGenerations.last()

        // Rotate to gen 2 and commit a valid snapshot at seq=12.
        socket.resetReconnectBudgetAndReconnect()
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 10L)
        listener2.onMessage(ws2, snapshotFrame("ep-1", 12L, pendingJson = listOf(eventJsonObj("evt_12", 12L))))
        val gen2 = receivedGenerations.last()
        assertTrue(gen2 > gen1)

        // Late gen-1 RequestResync executes after gen-2 is healthy -> MUST be ignored.
        assertFalse(socket.requestResync(forceSnapshot = true, expectedGeneration = gen1))
        assertFalse(ws2.cancelled)
        assertEquals(2, transport.sockets.size)

        // Verify forceSnapshotNextOpen was NOT armed on gen-2: normal reconnect sends Hello("ep-1", 12).
        socket.resetReconnectBudgetAndReconnect()
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], "ep-1", 12L)

        socket.shutdown()
    }

    @Test
    fun epochChangeClearsDecidedIdsExpiredTombstonesAndRetainedExpiredCards() {
        // B4-F2: Epoch transition must clear decidedIds, expiredEventIds, and retained expired cards
        // together (aligned with iOS #453 three-way cleanup).
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)
        val nowMs = 1_700_000_000_000L

        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-1",
                    snapshotSeq = 10L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.INITIAL,
                    pending = listOf(
                        makeEvent("evt_decided", cursor = 9L),
                        makeEvent("evt_expired", cursor = 10L)
                    )
                ),
                nowEpochMs = nowMs
            ) is SyncTransitionOutcome.Applied
        )

        // Record decided tombstone and expired tombstone + retained expired card in ep-1.
        state.removeEvent("evt_decided")
        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Event(
                    epoch = "ep-1",
                    seq = 11L,
                    eventId = "evt_expired",
                    kind = SyncEventKind.TRANSITION,
                    payload = makeEvent("evt_expired", cursor = 11L, status = EventStatus.EXPIRED)
                ),
                nowEpochMs = nowMs
            ) is SyncTransitionOutcome.Applied
        )
        assertTrue(state.isKnownExpired("evt_expired"))
        assertEquals(listOf("evt_expired"), state.retainedExpiredEvents.map { it.id })

        // Epoch rotates to ep-2 with fresh pending events carrying the same IDs.
        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-2",
                    snapshotSeq = 1L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.EPOCH_MISMATCH,
                    pending = listOf(
                        makeEvent("evt_decided", cursor = 1L),
                        makeEvent("evt_expired", cursor = 2L)
                    )
                ),
                nowEpochMs = nowMs + 1_000L
            ) is SyncTransitionOutcome.Applied
        )

        assertEquals("ep-2", state.currentSyncEpoch)
        assertEquals(1L, state.currentLastSeenSeq)
        assertFalse(state.isKnownExpired("evt_expired"))
        assertTrue(state.retainedExpiredEvents.isEmpty())
        assertEquals(listOf("evt_decided", "evt_expired"), state.currentEvents.map { it.id })
    }

    @Test
    fun applyRestSnapshotRejectsRetiredEpochAfterNewerEpochCommit() {
        // B11-F1 twin parity (#453): After ep-old -> ep-new, a delayed ep-old REST snapshot must be
        // ignored without clearing tombstones or regressing syncCursorSnapshot, while an authoritative
        // WS Snapshot can still recover after a legitimate server rollback/restore.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint)

        // Commit ep-old seq=100, then transition to ep-new seq=20.
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-old", 100L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_old", 100L)))
            ) is SyncTransitionOutcome.Applied
        )
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot(
                    "ep-new", 20L, 1L, SnapshotReason.EPOCH_MISMATCH,
                    listOf(makeEvent("evt_new", 20L), makeEvent("evt_decided", 19L))
                )
            ) is SyncTransitionOutcome.Applied
        )
        state.removeEvent("evt_decided")
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })

        // Delayed REST snapshot from retired ep-old seq=150 MUST be ignored.
        val restOutcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            syncEpoch = "ep-old",
            syncSeq = 150L,
            pending = listOf(makeEvent("evt_decided", 150L), makeEvent("evt_resurrect", 149L))
        )
        assertEquals(SyncTransitionOutcome.Ignored, restOutcome)
        assertEquals(SyncCursorSnapshot("ep-new", 20L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })

        // Verify decidedIds was NOT cleared by the rejected REST response.
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-new", 21L, "evt_decided", SyncEventKind.CREATED, makeEvent("evt_decided", 21L))
            ) is SyncTransitionOutcome.Applied
        )
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })

        // Authoritative WS Snapshot for ep-old (e.g. legitimate server rollback/restore) is still allowed.
        val wsRollbackOutcome = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-old", 50L, 1L, SnapshotReason.EPOCH_MISMATCH, listOf(makeEvent("evt_restored", 50L)))
        )
        assertTrue(wsRollbackOutcome is SyncTransitionOutcome.Applied)
        assertEquals(SyncCursorSnapshot("ep-old", 50L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_restored"), state.currentEvents.map { it.id })
    }

    @Test
    fun forcedSnapshotIntentSurvivesFailedHelloSend() {
        // B11-F2 twin parity (#453): If sending the forced Hello(null, 0) frame fails (or the socket
        // closes before an authoritative Snapshot arrives), the next open still sends Hello(null, 0).
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val socket = wireCoordinator(state, endpoint, sessionEpoch, transport, scheduler = scheduler)

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], "ep-1", 20L)

        // Arm forced snapshot resync -> ws2 opens, but send(Hello) returns false!
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.sockets[1]
        ws2.sendResult = false
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        // ws2 fails and reconnects to ws3 -> MUST still send Hello(null, 0).
        listener2.onFailure(ws2, RuntimeException("hello write failed"), null)
        val retry1 = scheduler.shutdownNow()
        assertEquals(1, retry1.size)
        retry1[0].run()

        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], null, 0L)

        // Even if ws3 closes BEFORE any Snapshot arrives, next reconnect ws4 MUST still send Hello(null, 0).
        listener3.onClosed(ws3, 1006, "dropped_before_snapshot")
        socket.resetReconnectBudgetAndReconnect()
        val (ws4, listener4) = transport.sockets[3]
        listener4.onOpen(ws4, ok101())
        assertHelloFrame(ws4.sentMessages[0], null, 0L)

        // Once authoritative Snapshot commits on ws4, subsequent reconnect ws5 resumes with ("ep-2", 5).
        listener4.onMessage(ws4, snapshotFrame("ep-2", 5L))
        socket.resetReconnectBudgetAndReconnect()
        val (ws5, listener5) = transport.sockets[4]
        listener5.onOpen(ws5, ok101())
        assertHelloFrame(ws5.sentMessages[0], "ep-2", 5L)

        socket.shutdown()
    }

    @Test
    fun snapshotRegressionResyncAppliesExponentialBackoffAndCircuitBreaker() {
        // B11-F1: Repeated same-epoch snapshot regressions MUST back off exponentially and trip
        // the circuit breaker to low-frequency retry instead of looping synchronously at 0ms.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        assertTrue(
            state.applySyncMessage(
                endpoint = endpoint,
                epoch = sessionEpoch,
                isDemoMode = false,
                message = ServerSyncMessage.Snapshot(
                    epoch = "ep-1",
                    snapshotSeq = 25L,
                    oldestRetainedSeq = 1L,
                    reason = SnapshotReason.INITIAL,
                    pending = emptyList()
                )
            ) is SyncTransitionOutcome.Applied
        )
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        var exhaustedCount = 0
        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            scheduler = scheduler,
            reconnectDelayMillis = EventFeedSocket::defaultReconnectDelayMillis,
            maxSyncResyncAttempts = 3,
            lowFrequencyRetryDelayMillis = 45_000L,
            onReconnectExhausted = { exhaustedCount += 1 }
        )

        socket.connect()
        // Repeatedly deliver regressed same-epoch snapshots (seq=10 < lastSeenSeq=25).
        // Attempts 0, 1, 2 should schedule 1s, 2s, 4s; attempt 3 trips the circuit breaker (45s).
        for (i in 0 until 4) {
            val (ws, listener) = transport.sockets[i]
            listener.onOpen(ws, ok101())
            if (i == 0) {
                assertHelloFrame(ws.sentMessages[0], "ep-1", 25L)
            } else {
                assertHelloFrame(ws.sentMessages[0], null, 0L)
            }
            val socketCountBefore = transport.sockets.size
            listener.onMessage(ws, snapshotFrame("ep-1", 10L))
            // Never opens synchronously in a tight 0ms loop.
            assertEquals(socketCountBefore, transport.sockets.size)
            assertEquals(i + 1, socket.syncResyncAttempts)
            assertEquals(1, scheduler.pendingCount)
            assertTrue(scheduler.runNext())
        }

        assertEquals(listOf(1_000L, 2_000L, 4_000L, 45_000L), scheduler.scheduledDelaysMs)
        assertEquals(1, exhaustedCount)
        assertEquals(4, socket.syncResyncAttempts)

        // Another regressed snapshot while tripped stays at low-frequency retry (45s).
        val (ws5, listener5) = transport.sockets[4]
        listener5.onOpen(ws5, ok101())
        assertHelloFrame(ws5.sentMessages[0], null, 0L)
        listener5.onMessage(ws5, snapshotFrame("ep-1", 10L))
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 45_000L, 45_000L), scheduler.scheduledDelaysMs)
        assertEquals(1, exhaustedCount)
        assertTrue(scheduler.runNext())

        // Once an authoritative snapshot finally commits (new epoch ep-2), confirmSnapshotReceived
        // resets consecutiveSyncResyncs back to 0 so future isolated resyncs start at 1s again.
        val (ws6, listener6) = transport.sockets[5]
        listener6.onOpen(ws6, ok101())
        assertHelloFrame(ws6.sentMessages[0], null, 0L)
        listener6.onMessage(ws6, snapshotFrame("ep-2", 5L, pendingJson = listOf(eventJsonObj("evt_5", 5L))))
        assertEquals(0, socket.syncResyncAttempts)
        assertEquals(SyncCursorSnapshot("ep-2", 5L), state.syncCursorSnapshot)

        socket.shutdown()
    }

    @Test
    fun forcedSnapshotIntentClearedOnlyAfterAuthoritativeCommitNotOnDecode() {
        // B11-F2: Decoding a Snapshot frame on WS MUST NOT clear forced-snapshot intent before
        // Main-thread LiveFeedState commits and calls confirmSnapshotReceived(expectedGeneration).
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val mainThreadQueue = mutableListOf<Pair<ServerSyncMessage, Long>>()

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            helloProvider = { state.syncCursorSnapshot.toHelloMessage() },
            onSyncMessage = { message, generation ->
                // Simulate posting to Main thread (queued, not yet committed).
                mainThreadQueue.add(message to generation)
            },
            reconnectDelayMillis = { 1_000L },
            scheduler = scheduler
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], "ep-1", 20L)

        // Arm forced snapshot resync -> ws2 sends Hello(null, 0).
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        // Snapshot frame is decoded on ws2 and queued to Main thread, NOT yet committed!
        listener2.onMessage(ws2, snapshotFrame("ep-2", 5L, pendingJson = listOf(eventJsonObj("evt_5", 5L))))
        assertEquals(1, mainThreadQueue.size)

        // Socket drops BEFORE Main thread commits the queued Snapshot -> forced-snapshot intent
        // MUST remain armed for ws3!
        listener2.onClosed(ws2, 1006, "drop_before_main_commit")
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], null, 0L)

        // Now deliver Snapshot on ws3, commit on LiveFeedState, and call confirmSnapshotReceived.
        listener3.onMessage(ws3, snapshotFrame("ep-2", 6L, pendingJson = listOf(eventJsonObj("evt_6", 6L))))
        val (msg3, gen3) = mainThreadQueue.last()
        assertTrue(socket.isCurrentGeneration(gen3))
        val outcome = state.applySyncMessage(endpoint, sessionEpoch, isDemoMode = false, message = msg3)
        assertTrue(outcome is SyncTransitionOutcome.Applied)
        assertTrue(socket.confirmSnapshotReceived(expectedGeneration = gen3))

        // Subsequent disconnect/reconnect MUST resume normally with Hello("ep-2", 6), not (null, 0).
        listener3.onClosed(ws3, 1006, "drop_after_commit")
        assertTrue(scheduler.runNext())
        val (ws4, listener4) = transport.sockets[3]
        listener4.onOpen(ws4, ok101())
        assertHelloFrame(ws4.sentMessages[0], "ep-2", 6L)

        socket.shutdown()
    }

    @Test
    fun staleGen1WsSnapshotAndEventAreGenerationFencedBeforeMutatingLiveFeedState() {
        // B11-F3: A queued gen1 WS Snapshot (even carrying a retired epoch that would otherwise
        // bypass retired-epoch checks on WS) or Event delivered after gen2 is active MUST be
        // dropped before LiveFeedState.applySyncMessage so gen2 state is never overwritten.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val queuedFrames = mutableListOf<Pair<ServerSyncMessage, Long>>()

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            helloProvider = { state.syncCursorSnapshot.toHelloMessage() },
            onSyncMessage = { message, generation ->
                queuedFrames.add(message to generation)
            },
            scheduler = scheduler
        )

        fun dispatchToMain(message: ServerSyncMessage, generation: Long): Boolean {
            if (!socket.isCurrentGeneration(generation)) return false
            val outcome = state.applySyncMessage(endpoint, sessionEpoch, isDemoMode = false, message = message)
            if (outcome is SyncTransitionOutcome.Applied) {
                outcome.ackSeq?.let { socket.sendAck(it, expectedGeneration = generation) }
                if (outcome.deckReplaced && message is ServerSyncMessage.Snapshot) {
                    socket.confirmSnapshotReceived(expectedGeneration = generation)
                } else {
                    socket.recordSyncProgress(expectedGeneration = generation)
                }
            }
            return true
        }

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        // Queue a gen1 Snapshot (ep-old) and a gen1 Event before rotating to gen2.
        listener1.onMessage(ws1, snapshotFrame("ep-old", 99L, pendingJson = listOf(eventJsonObj("evt_old", 99L))))
        listener1.onMessage(ws1, eventFrame("ep-new", 21L, "evt_stale_gen1", "created", "pending"))
        assertEquals(2, queuedFrames.size)
        val (staleSnapshot, gen1Snap) = queuedFrames[0]
        val (staleEvent, gen1Event) = queuedFrames[1]
        assertEquals(gen1Snap, gen1Event)

        // Rotate to gen2 and commit authoritative epoch ep-new seq=20.
        socket.resetReconnectBudgetAndReconnect()
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        listener2.onMessage(ws2, snapshotFrame("ep-new", 20L, pendingJson = listOf(eventJsonObj("evt_new", 20L))))
        val (gen2Snapshot, gen2) = queuedFrames[2]
        assertTrue(gen2 > gen1Snap)
        assertTrue(dispatchToMain(gen2Snapshot, gen2))
        assertEquals(SyncCursorSnapshot("ep-new", 20L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })
        val ws2SentCountBeforeStale = ws2.sentMessages.size

        // Now deliver the queued gen1 Snapshot and gen1 Event -> MUST be fenced before mutation!
        assertFalse(socket.isCurrentGeneration(gen1Snap))
        assertFalse(dispatchToMain(staleSnapshot, gen1Snap))
        assertFalse(dispatchToMain(staleEvent, gen1Event))

        // Verify LiveFeedState and ws2 are completely untouched.
        assertEquals(SyncCursorSnapshot("ep-new", 20L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_new"), state.currentEvents.map { it.id })
        assertEquals(ws2SentCountBeforeStale, ws2.sentMessages.size)

        socket.shutdown()
    }

    @Test
    fun applyRestSnapshotRejectsDelayedUnseenEpochWhenSyncEpochGenerationChanged() {
        // B11-F4 + B4: Exact A -> C (WS commits C first) vs delayed REST carrying unseen epoch B
        // (never local, so not in retiredEpochs). expectedSyncEpochGeneration rejects delayed B
        // without mutating cursor, tombstones, or deck.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint)

        // 1. Local epoch is A (seq=10).
        assertTrue(
            state.applySyncMessage(
                endpoint, sessionEpoch, isDemoMode = false,
                ServerSyncMessage.Snapshot("ep-A", 10L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_a", 10L)))
            ) is SyncTransitionOutcome.Applied
        )
        // Capture syncEpochGeneration right before async REST fetch begins.
        val capturedSyncEpochGen = state.syncEpochGeneration

        // 2. Server rotates A -> B -> C (client never sees B). WS commits C (seq=20).
        assertTrue(
            state.applySyncMessage(
                endpoint, sessionEpoch, isDemoMode = false,
                ServerSyncMessage.Snapshot(
                    "ep-C", 20L, 1L, SnapshotReason.EPOCH_MISMATCH,
                    listOf(makeEvent("evt_c", 20L), makeEvent("evt_c_decided", 19L))
                )
            ) is SyncTransitionOutcome.Applied
        )
        assertTrue(state.syncEpochGeneration > capturedSyncEpochGen)
        state.removeEvent("evt_c_decided")
        assertEquals(listOf("evt_c"), state.currentEvents.map { it.id })

        // 3. Delayed REST response carrying unseen epoch B arrives with capturedSyncEpochGen.
        // B is NOT in retiredEpochs (only A is), but syncEpochGeneration advanced -> MUST be Ignored.
        val delayedBOutcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = false,
            syncEpoch = "ep-B",
            syncSeq = 15L,
            pending = listOf(makeEvent("evt_b_stale", 15L), makeEvent("evt_c_decided", 14L)),
            expectedSyncEpochGeneration = capturedSyncEpochGen
        )
        assertEquals(SyncTransitionOutcome.Ignored, delayedBOutcome)
        assertEquals(SyncCursorSnapshot("ep-C", 20L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_c"), state.currentEvents.map { it.id })

        // Confirm tombstones (decidedIds) were NOT cleared by the rejected delayed REST response.
        assertTrue(
            state.applySyncMessage(
                endpoint, sessionEpoch, isDemoMode = false,
                ServerSyncMessage.Event("ep-C", 21L, "evt_c_decided", SyncEventKind.CREATED, makeEvent("evt_c_decided", 21L))
            ) is SyncTransitionOutcome.Applied
        )
        assertEquals(listOf("evt_c"), state.currentEvents.map { it.id })

        // 4. Legitimate REST epoch transition (C -> D) started at the current syncEpochGeneration IS accepted.
        val currentGen = state.syncEpochGeneration
        val legitDOutcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = false,
            syncEpoch = "ep-D",
            syncSeq = 5L,
            pending = listOf(makeEvent("evt_d", 5L)),
            expectedSyncEpochGeneration = currentGen
        )
        assertTrue(legitDOutcome is SyncTransitionOutcome.Applied)
        assertEquals(SyncCursorSnapshot("ep-D", 5L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_d"), state.currentEvents.map { it.id })
        assertTrue(state.syncEpochGeneration > currentGen)
    }

    @Test
    fun lifecycleRecoveryDoesNotResetConsecutiveSyncResyncsUntilAuthoritativeCommit() {
        val endpoint = "https://gate.example.com"
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = endpoint,
            helloProvider = { SyncCursorSnapshot("ep-1", 25L).toHelloMessage() },
            reconnectDelayMillis = { attempt -> 1_000L shl attempt },
            maxSyncResyncAttempts = 3,
            lowFrequencyRetryDelayMillis = 45_000L,
            scheduler = scheduler
        )

        // Attempt 0 -> schedules 1s backoff (consecutiveSyncResyncs = 1).
        socket.connect()
        val (ws0, listener0) = transport.sockets[0]
        listener0.onOpen(ws0, ok101())
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertEquals(1, socket.syncResyncAttempts)
        assertEquals(listOf(1_000L), scheduler.scheduledDelaysMs)

        // Foreground / network recovery MUST NOT reset consecutiveSyncResyncs or backoff sequence.
        socket.resetReconnectBudgetAndReconnect()
        assertEquals(1, socket.syncResyncAttempts)
        val (ws1, listener1) = transport.sockets[1]
        listener1.onOpen(ws1, ok101())
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertEquals(2, socket.syncResyncAttempts)
        assertEquals(listOf(1_000L, 2_000L), scheduler.scheduledDelaysMs)

        // Explicit disconnect + reconnect MUST NOT reset consecutiveSyncResyncs or backoff sequence.
        socket.disconnect()
        assertEquals(2, socket.syncResyncAttempts)
        socket.connect()
        assertEquals(2, socket.syncResyncAttempts)
        val (ws2, listener2) = transport.sockets[2]
        listener2.onOpen(ws2, ok101())
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertEquals(3, socket.syncResyncAttempts)
        assertEquals(listOf(1_000L, 2_000L, 4_000L), scheduler.scheduledDelaysMs)

        // Authoritative confirmSnapshotReceived resets consecutiveSyncResyncs and backoff sequence.
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.sockets[3]
        listener3.onOpen(ws3, ok101())
        assertTrue(socket.confirmSnapshotReceived(socket.currentGeneration))
        assertEquals(0, socket.syncResyncAttempts)

        // Next resync starts fresh at 1s backoff.
        assertTrue(socket.requestResync(forceSnapshot = true, expectedGeneration = socket.currentGeneration))
        assertEquals(1, socket.syncResyncAttempts)
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 1_000L), scheduler.scheduledDelaysMs)

        // Authoritative recordSyncProgress also resets consecutiveSyncResyncs.
        assertTrue(scheduler.runNext())
        val (ws4, listener4) = transport.sockets[4]
        listener4.onOpen(ws4, ok101())
        assertTrue(socket.recordSyncProgress(socket.currentGeneration))
        assertEquals(0, socket.syncResyncAttempts)

        socket.shutdown()
    }

    @Test
    fun coldStartFourStageReconnectSnapshotAndWarmDeltaLifecycle() {
        // Option A (#456 Part 2, twin of iOS #458 R3):
        // Stage 1: Cold start restoring persisted (syncEpoch="ep-1", lastSeenSeq=42) with empty deck
        //          arms needsColdStartSnapshot and sends Hello(epoch: null, last_seen_seq: 0).
        // Stage 2: Pre-snapshot disconnect preserves forced-snapshot intent on reconnect.
        // Stage 3: Authoritative Snapshot restores still-pending card at seq <= lastSeenSeq,
        //          omits already-resolved card (zero resurrection), sends Ack(42), clears flag,
        //          and N+1 transition removes card cleanly (#420) + sends Ack(43).
        // Stage 4: Subsequent warm reconnect sends delta Hello(epoch: "ep-1", last_seen_seq: 43).
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(
            endpoint = endpoint,
            initialSyncEpoch = "ep-1",
            initialLastSeenSeq = 42L
        )
        assertTrue(state.needsColdStartSnapshot)
        assertTrue(state.currentEvents.isEmpty())

        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val persisted = mutableListOf<SyncCursorSnapshot>()
        val initialForce = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
        assertTrue(initialForce)

        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            scheduler = scheduler,
            persisted = persisted,
            initialForceSnapshot = initialForce
        )

        // Stage 1: Initial cold-start WS open sends Hello(epoch: null, last_seen_seq: 0).
        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertEquals(1, ws1.sentMessages.size)
        assertHelloFrame(ws1.sentMessages[0], null, 0L)
        assertTrue(state.needsColdStartSnapshot)

        // Stage 2: Disconnect before Snapshot arrives -> reconnect STILL sends Hello(null, 0).
        listener1.onClosed(ws1, 1006, "dropped_before_snapshot")
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertEquals(1, ws2.sentMessages.size)
        assertHelloFrame(ws2.sentMessages[0], null, 0L)

        // Stage 3: Authoritative Snapshot at seq=42 rehydrates still-pending evt_10 (seq <= 42)
        // and omits resolved evt_resolved (zero resurrection).
        listener2.onMessage(
            ws2,
            snapshotFrame(
                epoch = "ep-1",
                snapshotSeq = 42L,
                pendingJson = listOf(eventJsonObj("evt_10_pending", cursor = 10L))
            )
        )
        assertFalse(state.needsColdStartSnapshot)
        assertEquals(listOf("evt_10_pending"), state.currentEvents.map { it.id })
        assertEquals(SyncCursorSnapshot("ep-1", 42L), state.syncCursorSnapshot)
        assertEquals(2, ws2.sentMessages.size)
        assertAckFrame(ws2.sentMessages[1], 42L)
        assertEquals(SyncCursorSnapshot("ep-1", 42L), persisted.last())

        // #420 boundary: N+1 transition removes card cleanly and sends Ack(43).
        listener2.onMessage(
            ws2,
            eventFrame(
                epoch = "ep-1",
                seq = 43L,
                eventId = "evt_10_pending",
                kind = "transition",
                status = "approved",
                cursor = 43L
            )
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(SyncCursorSnapshot("ep-1", 43L), state.syncCursorSnapshot)
        assertEquals(3, ws2.sentMessages.size)
        assertAckFrame(ws2.sentMessages[2], 43L)

        // Stage 4: Subsequent warm reconnect sends delta Hello("ep-1", 43).
        listener2.onClosed(ws2, 1001, "going_away")
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertEquals(1, ws3.sentMessages.size)
        assertHelloFrame(ws3.sentMessages[0], "ep-1", 43L)

        socket.shutdown()
    }

    @Test
    fun liveFeedStateResetForColdStartSnapshotFlagBranches() {
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"

        // Fresh install (null epoch, seq=0) -> disarmed.
        state.resetFor(endpoint)
        assertFalse(state.needsColdStartSnapshot)

        // Persisted epoch with seq=0 -> disarmed.
        state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 0L)
        assertFalse(state.needsColdStartSnapshot)

        // Missing or blank epoch even with seq>0 -> disarmed AND lastSeenSeq normalized to 0L (iOS parity #466).
        state.resetFor(endpoint, initialSyncEpoch = null, initialLastSeenSeq = 12L)
        assertFalse(state.needsColdStartSnapshot)
        assertEquals(0L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot(null, 0L), state.syncCursorSnapshot)
        state.resetFor(endpoint, initialSyncEpoch = "   ", initialLastSeenSeq = 12L)
        assertFalse(state.needsColdStartSnapshot)
        assertEquals(0L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot(null, 0L), state.syncCursorSnapshot)

        // Persisted non-empty epoch with seq>0 -> armed.
        state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 12L)
        assertTrue(state.needsColdStartSnapshot)

        // Resetting back to seq=0 disarms.
        state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 0L)
        assertFalse(state.needsColdStartSnapshot)

        // Resetting to seq>0 re-arms.
        state.resetFor(endpoint, initialSyncEpoch = "ep-2", initialLastSeenSeq = 5L)
        assertTrue(state.needsColdStartSnapshot)

        // Resetting to seq=0 preserves normal initial Hello(epoch: "ep-1", last_seen_seq: 0).
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 0L)
        assertFalse(state.needsColdStartSnapshot)
        val transport = SyncScriptedTransport()
        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            initialForceSnapshot = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
        )
        socket.connect()
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], "ep-1", 0L)
        socket.shutdown()
    }

    @Test
    fun restSnapshotCommitClearsForcedIntentForBothExistingAndRecreatedSockets() {
        // B11-F3: An authoritative sync-header REST snapshot commits the same snapshot state as WS
        // Snapshot, clearing both LiveFeedState.needsColdStartSnapshot and active socket forced intent.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        assertTrue(state.needsColdStartSnapshot)

        val transport1 = SyncScriptedTransport()
        val scheduler1 = SyncManualScheduler()
        val socket1 = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport1,
            scheduler = scheduler1,
            initialForceSnapshot = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
        )
        socket1.connect()
        val (ws1, listener1) = transport1.sockets[0]
        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], null, 0L)

        // Before WS Snapshot arrives, authoritative REST snapshot commits on MainActivity path.
        val outcome = state.applyRestSnapshot(
            endpoint = endpoint,
            epoch = sessionEpoch,
            isDemoMode = false,
            syncEpoch = "ep-1",
            syncSeq = 25L,
            pending = listOf(makeEvent("evt_25", cursor = 25L))
        )
        assertTrue(outcome is SyncTransitionOutcome.Applied)
        assertEquals("ep-1", (outcome as SyncTransitionOutcome.Applied).persistCursor?.epoch)
        assertTrue(socket1.confirmSnapshotReceived())
        assertFalse(state.needsColdStartSnapshot)

        // Existing socket1 reconnects -> sends delta Hello("ep-1", 25), NOT Hello(null, 0).
        listener1.onClosed(ws1, 1006, "dropped_after_rest_commit")
        assertTrue(scheduler1.runNext())
        val (ws2, listener2) = transport1.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 25L)
        socket1.shutdown()

        // Recreated socket2 computes initialForceSnapshot=false and sends delta Hello("ep-1", 25).
        val transport2 = SyncScriptedTransport()
        val initialForce2 = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
        assertFalse(initialForce2)
        val socket2 = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport2,
            initialForceSnapshot = initialForce2
        )
        socket2.connect()
        val (ws3, listener3) = transport2.sockets[0]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], "ep-1", 25L)
        socket2.shutdown()
    }

    @Test
    fun restSnapshotCommitDuringPendingForcedHelloStillRetiresSocketAndRetriesWithDeltaHello() {
        // B11 R2-F1 + B11-F2 composition test:
        // If an authoritative REST snapshot commits while forced Hello(null, 0) send is in flight
        // and the Hello write subsequently fails, EventFeedSocket MUST still retire the broken
        // socket and schedule a reconnect, but use snapshotCommitRevision to retry with a delta
        // Hello (NOT resurrecting forced-snapshot intent).
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        val stateChanges = mutableListOf<Boolean>()
        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            scheduler = scheduler,
            initialForceSnapshot = state.needsColdStartSnapshot && state.currentEvents.isEmpty(),
            onStateChange = { stateChanges.add(it) }
        )

        socket.connect()
        val (ws1, listener1) = transport.sockets[0]
        val genBefore = socket.currentGeneration
        ws1.onSend = {
            // Concurrent authoritative REST snapshot commits before Hello send returns false.
            val restOutcome = state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = sessionEpoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 28L,
                pending = listOf(makeEvent("evt_28", cursor = 28L))
            )
            assertTrue(restOutcome is SyncTransitionOutcome.Applied)
            assertTrue(socket.confirmSnapshotReceived())
            false
        }

        listener1.onOpen(ws1, ok101())
        assertHelloFrame(ws1.sentMessages[0], null, 0L)
        // Socket MUST still be retired and reconnect scheduled despite REST commit.
        assertTrue(ws1.cancelled)
        assertTrue(socket.currentGeneration > genBefore)
        assertEquals(listOf(false), stateChanges)
        assertEquals(1, scheduler.pendingCount)

        // Retry opens ws2 -> sends delta Hello("ep-1", 28) instead of forced Hello(null, 0).
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.sockets[1]
        listener2.onOpen(ws2, ok101())
        assertHelloFrame(ws2.sentMessages[0], "ep-1", 28L)

        socket.shutdown()
    }

    @Test
    fun acceptedSyncProgressClearsColdStartFlagSoWarmReconnectAfterDeckEmptiesUsesDeltaHello() {
        // B2-F2: ANY accepted sync progress clears needsColdStartSnapshot:
        // 1. applySyncMessage(Snapshot)
        // 2. applySyncMessage(Event) applied
        // 3. applySyncMessage(ReplayComplete) accepted
        // 4. applyRestSnapshot applied (both sync-header and nil-epoch legacy REST)
        val endpoint = "https://gate.example.com"

        // Path 1: Snapshot clears flag.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
            assertTrue(state.needsColdStartSnapshot)
            val outcome = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 10L, 1L, SnapshotReason.INITIAL, emptyList())
            )
            assertTrue(outcome is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
        }

        // Path 2: Accepted Event clears flag; after deck empties, recreated socket uses delta Hello.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
            assertTrue(state.needsColdStartSnapshot)
            val created = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event("ep-1", 11L, "evt_11", SyncEventKind.CREATED, makeEvent("evt_11", 11L))
            )
            assertTrue(created is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)

            val resolved = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Event(
                    "ep-1", 12L, "evt_11", SyncEventKind.TRANSITION,
                    makeEvent("evt_11", 12L, status = EventStatus.APPROVED)
                )
            )
            assertTrue(resolved is SyncTransitionOutcome.Applied)
            assertTrue(state.currentEvents.isEmpty())
            assertFalse(state.needsColdStartSnapshot)

            val transport = SyncScriptedTransport()
            val initialForce = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
            assertFalse(initialForce)
            val socket = wireCoordinator(
                state = state,
                endpoint = endpoint,
                sessionEpoch = epoch,
                transport = transport,
                initialForceSnapshot = initialForce
            )
            socket.connect()
            val (ws, listener) = transport.sockets[0]
            listener.onOpen(ws, ok101())
            assertHelloFrame(ws.sentMessages[0], "ep-1", 12L)
            socket.shutdown()
        }

        // Path 3: Accepted ReplayComplete clears flag.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
            assertTrue(state.needsColdStartSnapshot)
            val outcome = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.ReplayComplete("ep-1", latestSeq = 10L)
            )
            assertTrue(outcome is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
        }

        // Path 4a: Sync-header REST Applied clears flag; ignored headerless REST while syncEpoch!=null does not.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 10L)
            assertTrue(state.needsColdStartSnapshot)
            val ignoredLegacy = state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = null,
                syncSeq = null,
                pending = emptyList()
            )
            assertEquals(SyncTransitionOutcome.Ignored, ignoredLegacy)
            assertTrue(state.needsColdStartSnapshot)

            val appliedRest = state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 15L,
                pending = emptyList()
            )
            assertTrue(appliedRest is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
        }

        // Path 4b: Legacy nil-epoch REST Applied keeps needsColdStartSnapshot false.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = null, initialLastSeenSeq = 0L)
            val appliedLegacy = state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = null,
                syncSeq = null,
                pending = listOf(makeEvent("evt_legacy", 1L))
            )
            assertTrue(appliedLegacy is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
        }
    }

    @Test
    fun nonEmptyDeckWithColdStartFlagArmedDoesNotForceInitialSnapshot() {
        // Negative test: Even if needsColdStartSnapshot is true, when currentEvents is non-empty,
        // initialForceSnapshot MUST be false so the socket sends a normal delta Hello.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 20L)
        assertTrue(state.needsColdStartSnapshot)

        // Populate deck via legacy mergeIfActive (does not clear needsColdStartSnapshot).
        assertTrue(state.mergeIfActive(endpoint, sessionEpoch, isDemoMode = false, incoming = listOf(makeEvent("evt_live", 21L))))
        assertTrue(state.needsColdStartSnapshot)
        assertFalse(state.currentEvents.isEmpty())

        val shouldForceInitialSnapshot = state.needsColdStartSnapshot && state.currentEvents.isEmpty()
        assertFalse(shouldForceInitialSnapshot)

        val transport = SyncScriptedTransport()
        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            initialForceSnapshot = shouldForceInitialSnapshot
        )
        socket.connect()
        val (ws, listener) = transport.sockets[0]
        listener.onOpen(ws, ok101())
        assertHelloFrame(ws.sentMessages[0], "ep-1", 20L)
        socket.shutdown()
    }

    @Test
    fun resetForNormalizesNullOrBlankEpochAndClampsNegativeLastSeenSeq() {
        // #466 items 2 & 3: Negative initialLastSeenSeq must clamp to 0L (both with and without
        // a valid syncEpoch), and null/blank syncEpoch must always normalize lastSeenSeq to 0L
        // for parity with iOS LiveFeedState.reset.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"

        state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = -5L)
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot("ep-1", 0L), state.syncCursorSnapshot)
        assertFalse(state.needsColdStartSnapshot)

        state.resetFor(endpoint, initialSyncEpoch = null, initialLastSeenSeq = -10L)
        assertEquals(null, state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot(null, 0L), state.syncCursorSnapshot)
        assertFalse(state.needsColdStartSnapshot)

        state.resetFor(endpoint, initialSyncEpoch = "   ", initialLastSeenSeq = 99L)
        assertEquals(null, state.currentSyncEpoch)
        assertEquals(0L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot(null, 0L), state.syncCursorSnapshot)
        assertFalse(state.needsColdStartSnapshot)
    }

    @Test
    fun coldStartCorruptedPersistedCursorRecoversAfterConsecutiveAuthoritativeWsSnapshots() {
        // #466 item 1: When cold-starting with a corrupted persisted lastSeenSeq above the
        // server's snapshotSeq in the same epoch, the first (threshold - 1) WS snapshots
        // still request resync, and the threshold-th consecutive non-decreasing authoritative
        // WS snapshot re-anchors the cursor. Once confirmed, live-session anti-rollback is
        // strictly enforced indefinitely.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
        assertTrue(state.needsColdStartSnapshot)

        // Attempt 1 (seq=40 < 100): rejected -> RequestResync(forceSnapshot = true).
        val r1 = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_40", 40L)))
        )
        assertTrue(r1 is SyncTransitionOutcome.RequestResync)
        assertTrue((r1 as SyncTransitionOutcome.RequestResync).forceSnapshot)
        assertEquals(100L, state.currentLastSeenSeq)
        assertTrue(state.needsColdStartSnapshot)

        // Attempt 2 (seq=40 < 100): still rejected (transient stale replica cannot rewind).
        val r2 = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_40", 40L)))
        )
        assertTrue(r2 is SyncTransitionOutcome.RequestResync)
        assertEquals(100L, state.currentLastSeenSeq)
        assertTrue(state.needsColdStartSnapshot)

        // Attempt 3 (seq=42 >= 40, still < 100): threshold reached -> recovers & re-anchors!
        val r3 = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 42L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_42", 42L)))
        )
        assertTrue(r3 is SyncTransitionOutcome.Applied)
        val applied = r3 as SyncTransitionOutcome.Applied
        assertEquals(SyncCursorSnapshot("ep-1", 42L), applied.persistCursor)
        assertEquals(42L, applied.ackSeq)
        assertTrue(applied.deckReplaced)
        assertTrue(applied.warning?.contains("Recovered from corrupted persisted cursor") == true)
        assertEquals(42L, state.currentLastSeenSeq)
        assertEquals(SyncCursorSnapshot("ep-1", 42L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })
        assertFalse(state.needsColdStartSnapshot)

        // Post-recovery live-session anti-rollback: even 5 consecutive regressed snapshots
        // (seq=30 < 42) MUST be rejected indefinitely without rewinding.
        repeat(5) {
            val reg = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 30L, 1L, SnapshotReason.REQUESTED, emptyList())
            )
            assertTrue(reg is SyncTransitionOutcome.RequestResync)
            assertTrue((reg as SyncTransitionOutcome.RequestResync).forceSnapshot)
            assertEquals(42L, state.currentLastSeenSeq)
            assertEquals(listOf("evt_42"), state.currentEvents.map { it.id })
        }
    }

    @Test
    fun coldStartCorruptedPersistedCursorOscillatingSnapshotsAndStaleRestNeverRecover() {
        // #466 item 1: Oscillating/decreasing WS snapshots (40 -> 30 -> 40 -> 30) must re-seed
        // the consecutive counter to 1 on each new low and NEVER trigger recovery; stale REST
        // snapshots must remain Ignored and never contribute to cold-start recovery.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)

        // Stale REST snapshots are strictly Ignored and do not advance cold-start recovery count.
        repeat(5) {
            val restOutcome = state.applyRestSnapshot(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                syncEpoch = "ep-1",
                syncSeq = 40L,
                pending = listOf(makeEvent("evt_rest", 40L))
            )
            assertEquals(SyncTransitionOutcome.Ignored, restOutcome)
            assertEquals(100L, state.currentLastSeenSeq)
            assertTrue(state.needsColdStartSnapshot)
        }

        // Oscillating WS snapshots: 40 (count=1), 30 (resets to 1), 40 (count=2), 30 (resets to 1).
        for (seq in listOf(40L, 30L, 40L, 30L)) {
            val outcome = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", seq, 1L, SnapshotReason.INITIAL, emptyList())
            )
            assertTrue(outcome is SyncTransitionOutcome.RequestResync)
            assertEquals(100L, state.currentLastSeenSeq)
        }
    }

    @Test
    fun coldStartCorruptedPersistedCursorCoordinatorRecoversBeforeCircuitBreaker() {
        // #466 item 1 end-to-end: Cold-start coordinator with corrupted persisted seq=100
        // against a healthy server at seq=12 recovers on the 3rd forced-snapshot handshake
        // (1s + 2s backoff) without tripping the circuit breaker, then sends warm delta Hello.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val sessionEpoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
        val transport = SyncScriptedTransport()
        val scheduler = SyncManualScheduler()
        var exhaustedCount = 0

        val socket = wireCoordinator(
            state = state,
            endpoint = endpoint,
            sessionEpoch = sessionEpoch,
            transport = transport,
            scheduler = scheduler,
            initialForceSnapshot = state.needsColdStartSnapshot && state.currentEvents.isEmpty(),
            reconnectDelayMillis = EventFeedSocket::defaultReconnectDelayMillis,
            maxSyncResyncAttempts = 5,
            lowFrequencyRetryDelayMillis = 45_000L,
            onReconnectExhausted = { exhaustedCount += 1 }
        )

        socket.connect()
        // Attempts 0 and 1: forced Hello(null, 0) -> Snapshot(ep-1, 12) -> RequestResync (1s, 2s).
        for (i in 0 until 2) {
            val (ws, listener) = transport.sockets[i]
            listener.onOpen(ws, ok101())
            assertHelloFrame(ws.sentMessages[0], null, 0L)
            listener.onMessage(ws, snapshotFrame("ep-1", 12L, pendingJson = listOf(eventJsonObj("evt_12", 12L))))
            assertEquals(i + 1, socket.syncResyncAttempts)
            assertTrue(scheduler.runNext())
        }

        // Attempt 2 (3rd consecutive consistent snapshot): recovers, re-anchors to 12, resets backoff.
        val (ws3, listener3) = transport.sockets[2]
        listener3.onOpen(ws3, ok101())
        assertHelloFrame(ws3.sentMessages[0], null, 0L)
        listener3.onMessage(ws3, snapshotFrame("ep-1", 12L, pendingJson = listOf(eventJsonObj("evt_12", 12L))))
        assertEquals(0, exhaustedCount)
        assertEquals(0, socket.syncResyncAttempts)
        assertEquals(listOf(1_000L, 2_000L), scheduler.scheduledDelaysMs)
        assertEquals(SyncCursorSnapshot("ep-1", 12L), state.syncCursorSnapshot)
        assertEquals(listOf("evt_12"), state.currentEvents.map { it.id })
        assertFalse(state.needsColdStartSnapshot)

        // Subsequent warm reconnect uses normal delta Hello("ep-1", 12).
        listener3.onClosed(ws3, 1001, "idle")
        assertTrue(scheduler.runNext())
        val (ws4, listener4) = transport.sockets[3]
        listener4.onOpen(ws4, ok101())
        assertHelloFrame(ws4.sentMessages[0], "ep-1", 12L)

        socket.shutdown()
    }

    @Test
    fun malformedNegativeSeqAndBlankEpochFramesFailClosedWithoutDrivingRecovery() {
        // #468 R2 Finding 1 (B11 F1): Wire decode (ServerSyncMessage.fromJson) MUST reject
        // negative seq fields and blank/whitespace epochs on all sync frame types, and
        // LiveFeedState ingress MUST fail-closed on malformed frames without advancing the
        // cold-start recovery counter or confirming session state.
        val malformedPayloads = listOf(
            // Negative sequence fields
            "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":-1,\"oldest_retained_seq\":0,\"reason\":\"initial\",\"pending\":[]}",
            "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":0,\"oldest_retained_seq\":-1,\"reason\":\"initial\",\"pending\":[]}",
            "{\"type\":\"event\",\"epoch\":\"ep-1\",\"seq\":-1,\"event_id\":\"evt_1\",\"kind\":\"created\",\"payload\":${eventJsonObj("evt_1", 1L)}}",
            "{\"type\":\"replay_complete\",\"epoch\":\"ep-1\",\"latest_seq\":-1}",
            "{\"type\":\"gap\",\"epoch\":\"ep-1\",\"expected_seq\":-1,\"received_seq\":1}",
            "{\"type\":\"gap\",\"epoch\":\"ep-1\",\"expected_seq\":1,\"received_seq\":-1}",
            // Blank / whitespace epochs
            "{\"type\":\"snapshot\",\"epoch\":\"   \",\"snapshot_seq\":10,\"oldest_retained_seq\":0,\"reason\":\"initial\",\"pending\":[]}",
            "{\"type\":\"event\",\"epoch\":\"\",\"seq\":1,\"event_id\":\"evt_1\",\"kind\":\"created\",\"payload\":${eventJsonObj("evt_1", 1L)}}",
            "{\"type\":\"replay_complete\",\"epoch\":\"  \\t \",\"latest_seq\":10}",
            "{\"type\":\"gap\",\"epoch\":\"   \",\"expected_seq\":1,\"received_seq\":2}"
        )
        for (raw in malformedPayloads) {
            var threw = false
            try {
                ServerSyncMessage.fromJson(JSONObject(raw))
            } catch (_: IllegalArgumentException) {
                threw = true
            }
            assertTrue("Expected IllegalArgumentException for malformed frame: $raw", threw)
        }

        // Direct LiveFeedState ingress: 5 negative-seq snapshots MUST NOT re-anchor 100 -> 0.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
        repeat(5) {
            val out = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", -1L, 0L, SnapshotReason.INITIAL, emptyList())
            )
            assertTrue(out is SyncTransitionOutcome.RequestResync)
            assertTrue((out as SyncTransitionOutcome.RequestResync).forceSnapshot)
            assertEquals("ep-1", state.currentSyncEpoch)
            assertEquals(100L, state.currentLastSeenSeq)
            assertTrue(state.needsColdStartSnapshot)
        }

        // Direct LiveFeedState ingress: blank/whitespace epoch MUST NOT transition epoch or confirm state.
        repeat(5) {
            val out = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("   ", 40L, 0L, SnapshotReason.INITIAL, emptyList())
            )
            assertTrue(out is SyncTransitionOutcome.RequestResync)
            assertTrue((out as SyncTransitionOutcome.RequestResync).forceSnapshot)
            assertEquals("ep-1", state.currentSyncEpoch)
            assertEquals(100L, state.currentLastSeenSeq)
            assertTrue(state.needsColdStartSnapshot)
        }

        // Malformed frames interleaved after 2 valid regressed snapshots MUST NOT trigger recovery,
        // while the 3rd valid regressed snapshot still recovers cleanly.
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, emptyList())
            ) is SyncTransitionOutcome.RequestResync
        )
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, emptyList())
            ) is SyncTransitionOutcome.RequestResync
        )
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", -1L, 0L, SnapshotReason.INITIAL, emptyList())
            ) is SyncTransitionOutcome.RequestResync
        )
        assertTrue(
            state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("   ", 40L, 0L, SnapshotReason.INITIAL, emptyList())
            ) is SyncTransitionOutcome.RequestResync
        )
        assertEquals(100L, state.currentLastSeenSeq)
        val recovered = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_40", 40L)))
        )
        assertTrue(recovered is SyncTransitionOutcome.Applied)
        assertEquals(40L, state.currentLastSeenSeq)
    }

    @Test
    fun coldStartPartialRecoveryCountClearedOnEpochSwitchAndRetiredEpochRollback() {
        // #468 R2 Finding 1 (B11 F1 + B4 residual lock): Partial recovery count (2) in ep-1
        // followed by an epoch switch to ep-2 clears unconfirmed state & counter permanently;
        // neither ep-2 nor a subsequent WS rollback to ep-1 can re-enter the cold-start branch.
        val state = LiveFeedState()
        val endpoint = "https://gate.example.com"
        val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)

        repeat(2) {
            assertTrue(
                state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, emptyList())
                ) is SyncTransitionOutcome.RequestResync
            )
        }
        assertEquals(100L, state.currentLastSeenSeq)

        // Epoch switch to ep-2 applies immediately and confirms the session cursor.
        val switched = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-2", 5L, 1L, SnapshotReason.EPOCH_MISMATCH, emptyList())
        )
        assertTrue(switched is SyncTransitionOutcome.Applied)
        assertEquals("ep-2", state.currentSyncEpoch)
        assertEquals(5L, state.currentLastSeenSeq)
        assertFalse(state.needsColdStartSnapshot)

        // Regressions in ep-2 are rejected indefinitely (no carry-over from partial ep-1 count).
        repeat(5) {
            assertTrue(
                state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-2", 2L, 1L, SnapshotReason.REQUESTED, emptyList())
                ) is SyncTransitionOutcome.RequestResync
            )
            assertEquals(5L, state.currentLastSeenSeq)
        }

        // Even if server rolls back to ep-1 via WS Snapshot, regressions in ep-1 remain rejected indefinitely.
        val rolledBackToEp1 = state.applySyncMessage(
            endpoint, epoch, false,
            ServerSyncMessage.Snapshot("ep-1", 10L, 1L, SnapshotReason.EPOCH_MISMATCH, emptyList())
        )
        assertTrue(rolledBackToEp1 is SyncTransitionOutcome.Applied)
        assertEquals("ep-1", state.currentSyncEpoch)
        assertEquals(10L, state.currentLastSeenSeq)
        repeat(5) {
            assertTrue(
                state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", 4L, 1L, SnapshotReason.REQUESTED, emptyList())
                ) is SyncTransitionOutcome.RequestResync
            )
            assertEquals(10L, state.currentLastSeenSeq)
        }
    }

    @Test
    fun coldStartOscillationReseedAndInterleavedStaleRestSequenceSemantics() {
        // #468 R2 Finding 2 (B5 F1): Verify exact new-low re-seed semantics:
        // (a) 40 -> 40 -> 30 re-seeds count = 1 on 30 without recovering;
        // (b) 40 -> 30 -> 40 -> 50 recovers on the exact 4th sample (50);
        // (c) stale REST snapshots interleaved between WS regressions do not disturb WS count.
        val endpoint = "https://gate.example.com"

        // (a) 40 -> 40 -> 30 must NOT recover on 30.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
            for (seq in listOf(40L, 40L, 30L)) {
                val out = state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", seq, 1L, SnapshotReason.INITIAL, emptyList())
                )
                assertTrue("Expected RequestResync for seq=$seq", out is SyncTransitionOutcome.RequestResync)
                assertEquals(100L, state.currentLastSeenSeq)
            }
        }

        // (b) 40 -> 30 -> 40 -> 50: recovers on exact 4th sample (50).
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
            for (seq in listOf(40L, 30L, 40L)) {
                val out = state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", seq, 1L, SnapshotReason.INITIAL, emptyList())
                )
                assertTrue("Expected RequestResync before threshold for seq=$seq", out is SyncTransitionOutcome.RequestResync)
                assertEquals(100L, state.currentLastSeenSeq)
            }
            val recovered = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 50L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_50", 50L)))
            )
            assertTrue(recovered is SyncTransitionOutcome.Applied)
            assertEquals(50L, state.currentLastSeenSeq)
            assertEquals(listOf("evt_50"), state.currentEvents.map { it.id })
        }

        // (c) Stale REST interleaved between WS regressions does not disturb WS count.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
            assertTrue(
                state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, emptyList())
                ) is SyncTransitionOutcome.RequestResync
            )
            assertEquals(
                SyncTransitionOutcome.Ignored,
                state.applyRestSnapshot(endpoint, epoch, false, "ep-1", 40L, emptyList())
            )
            assertTrue(
                state.applySyncMessage(
                    endpoint, epoch, false,
                    ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, emptyList())
                ) is SyncTransitionOutcome.RequestResync
            )
            assertEquals(
                SyncTransitionOutcome.Ignored,
                state.applyRestSnapshot(endpoint, epoch, false, "ep-1", 30L, emptyList())
            )
            val recovered = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 40L, 1L, SnapshotReason.INITIAL, listOf(makeEvent("evt_40", 40L)))
            )
            assertTrue(recovered is SyncTransitionOutcome.Applied)
            assertEquals(40L, state.currentLastSeenSeq)
        }
    }

    @Test
    fun replayCompleteBoundaryLatestSeqLessThanVsEqualLastSeenSeq() {
        // #468 R2 Finding 3 (B5 F2):
        // - ReplayComplete(latestSeq < lastSeenSeq) keeps cursor unconfirmed (cold-start recovery remains available).
        // - ReplayComplete(latestSeq == lastSeenSeq) confirms session cursor (locks live-session anti-rollback).
        val endpoint = "https://gate.example.com"

        // Case 1: latestSeq < lastSeenSeq -> cursor stays unconfirmed.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
            val rc = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.ReplayComplete(epoch = "ep-1", latestSeq = 42L)
            )
            assertTrue(rc is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
            assertEquals(100L, state.currentLastSeenSeq)

            // 3 consecutive authoritative WS snapshots at 42 still recover because cursor was unconfirmed.
            repeat(2) {
                assertTrue(
                    state.applySyncMessage(
                        endpoint, epoch, false,
                        ServerSyncMessage.Snapshot("ep-1", 42L, 1L, SnapshotReason.REQUESTED, emptyList())
                    ) is SyncTransitionOutcome.RequestResync
                )
            }
            val recovered = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.Snapshot("ep-1", 42L, 1L, SnapshotReason.REQUESTED, listOf(makeEvent("evt_42", 42L)))
            )
            assertTrue(recovered is SyncTransitionOutcome.Applied)
            assertEquals(42L, state.currentLastSeenSeq)
        }

        // Case 2: latestSeq == lastSeenSeq -> cursor is confirmed; regressions rejected indefinitely.
        run {
            val state = LiveFeedState()
            val epoch = state.resetFor(endpoint, initialSyncEpoch = "ep-1", initialLastSeenSeq = 100L)
            val rc = state.applySyncMessage(
                endpoint, epoch, false,
                ServerSyncMessage.ReplayComplete(epoch = "ep-1", latestSeq = 100L)
            )
            assertTrue(rc is SyncTransitionOutcome.Applied)
            assertFalse(state.needsColdStartSnapshot)
            assertEquals(100L, state.currentLastSeenSeq)

            repeat(5) {
                assertTrue(
                    state.applySyncMessage(
                        endpoint, epoch, false,
                        ServerSyncMessage.Snapshot("ep-1", 42L, 1L, SnapshotReason.REQUESTED, emptyList())
                    ) is SyncTransitionOutcome.RequestResync
                )
                assertEquals(100L, state.currentLastSeenSeq)
            }
        }
    }
}
