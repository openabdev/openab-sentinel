package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.ClientSyncMessage
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.NetworkRecoveryGate
import com.ttmuse.sentinel.net.NetworkRecoveryMonitor
import com.ttmuse.sentinel.net.OkHttpTransport
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import okio.ByteString.Companion.encodeUtf8
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.IOException
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

private class RecordingFakeWebSocket : WebSocket {
    var closedCode: Int? = null
    var closedReason: String? = null
    var cancelled = false
    val sentTexts = mutableListOf<String>()
    var sendResult: Boolean = true
    var onSend: ((String) -> Boolean)? = null

    override fun request(): Request = Request.Builder().url("https://gate.example.com").build()
    override fun queueSize(): Long = 0L
    override fun send(text: String): Boolean {
        sentTexts.add(text)
        return onSend?.invoke(text) ?: sendResult
    }
    override fun send(bytes: ByteString): Boolean = true
    override fun close(code: Int, reason: String?): Boolean {
        closedCode = code
        closedReason = reason
        return true
    }
    override fun cancel() {
        cancelled = true
    }
}

private class ScriptedFeedTransport : EventFeedTransport {
    val openedSockets = mutableListOf<Pair<RecordingFakeWebSocket, WebSocketListener>>()
    val openedUrls = mutableListOf<String>()

    override fun openWebSocket(url: String, listener: WebSocketListener): WebSocket {
        val ws = RecordingFakeWebSocket()
        openedSockets.add(ws to listener)
        openedUrls.add(url)
        return ws
    }
}

private class ManualScheduledExecutor : AbstractExecutorService(), ScheduledExecutorService {
    private val tasks = mutableListOf<Runnable>()
    val scheduledDelaysMillis = mutableListOf<Long>()
    private var isShutdownFlag = false

    fun runNext(): Boolean {
        val next = tasks.removeFirstOrNull() ?: return false
        next.run()
        return true
    }

    fun pendingCount(): Int = tasks.size

    private class ImmediateFuture<V>(private val onCancel: () -> Unit) : ScheduledFuture<V> {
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
        scheduledDelaysMillis.add(unit.toMillis(delay))
        return ImmediateFuture<Unit> { tasks.remove(command) }
    }

    override fun <V> schedule(callable: Callable<V>, delay: Long, unit: TimeUnit): ScheduledFuture<V> =
        throw UnsupportedOperationException()

    override fun scheduleAtFixedRate(command: Runnable, initialDelay: Long, period: Long, unit: TimeUnit): ScheduledFuture<*> =
        throw UnsupportedOperationException()

    override fun scheduleWithFixedDelay(command: Runnable, initialDelay: Long, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
        throw UnsupportedOperationException()

    override fun shutdown() {
        isShutdownFlag = true
    }

    override fun shutdownNow(): List<Runnable> {
        isShutdownFlag = true
        val remaining = tasks.toList()
        tasks.clear()
        return remaining
    }

    override fun isShutdown(): Boolean = isShutdownFlag
    override fun isTerminated(): Boolean = isShutdownFlag
    override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = isShutdownFlag
    override fun execute(command: Runnable) {
        tasks.add(command)
    }
}

class EventFeedSocketTest {

    private fun assertHelloFrame(raw: String, expectedEpoch: String?, expectedSeq: Long) {
        val obj = JSONObject(raw)
        assertEquals("hello", obj.getString("type"))
        if (expectedEpoch == null) {
            assertTrue(obj.isNull("epoch"))
        } else {
            assertEquals(expectedEpoch, obj.getString("epoch"))
        }
        assertEquals(expectedSeq, obj.getLong("last_seen_seq"))
    }

    private fun ok101Response(): Response = Response.Builder()
        .request(Request.Builder().url("https://gate.example.com/api/v1/events/stream").build())
        .protocol(Protocol.HTTP_1_1)
        .code(101)
        .message("Switching Protocols")
        .build()

    private fun errorResponse(code: Int, message: String): Response = Response.Builder()
        .request(Request.Builder().url("https://gate.example.com/api/v1/events/stream").build())
        .protocol(Protocol.HTTP_1_1)
        .code(code)
        .message(message)
        .build()

    private fun eventJson(id: String, cursor: Long): String = """
        {
          "id": "$id",
          "cursor": $cursor,
          "caller": "tester",
          "target": "demo-org/demo-repo",
          "action": "approve",
          "title": "Test event $id",
          "reason": "test",
          "risk": "none",
          "expiry": "2026-12-26T00:00:00Z",
          "status": "pending"
        }
    """.trimIndent()

    @Test
    fun defaultWebSocketClientDisablesReadTimeoutAndSetsPingShorterThanServer() {
        val restClient = OkHttpTransport.defaultClient()
        val wsClient = EventFeedSocket.defaultWebSocketClient(restClient)

        assertEquals(20_000, restClient.readTimeoutMillis)
        assertEquals(0, restClient.pingIntervalMillis)

        assertEquals(0, wsClient.readTimeoutMillis)
        assertEquals(15_000, wsClient.pingIntervalMillis)
        assertTrue(wsClient.pingIntervalMillis in 1 until 30_000)
    }

    @Test
    fun cursorAdvancesOnlyAfterDeliveryAcceptsEventPreventingDisconnectLoss() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()
        val pendingUiQueue = mutableListOf<GateEvent>()
        lateinit var feed: EventFeedSocket

        feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 5L,
            // Simulate async UI dispatch: event is queued, cursor NOT yet accepted.
            onEvent = { evt -> pendingUiQueue.add(evt) },
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        // Event arrives on WS, but UI has NOT yet accepted it when socket disconnects.
        listener1.onMessage(ws1, eventJson("evt_12", 12L))
        assertEquals(1, pendingUiQueue.size)
        assertEquals(5L, feed.lastCursor)

        listener1.onClosed(ws1, 1001, "going_away")
        assertTrue(scheduler.runNext())

        // Reconnect must use ?protocol=sync and still send Hello with pre-advance state.
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertEquals(1, ws2.sentTexts.size)
        assertHelloFrame(ws2.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())

        // Once the delivery path accepts the event, cursor advances to 12.
        feed.updateCursor(pendingUiQueue.removeAt(0).cursor)
        assertEquals(12L, feed.lastCursor)

        feed.shutdown()
    }

    @Test
    fun staleOnMessageFromSupersededGenerationIsCompletelyIgnored() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val delivered = mutableListOf<GateEvent>()
        val resyncCursors = mutableListOf<Long>()
        val warnings = mutableListOf<String>()
        lateinit var feed: EventFeedSocket

        feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 3L,
            onEvent = { evt ->
                delivered.add(evt)
                feed.updateCursor(evt.cursor)
            },
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            onProtocolWarning = { warnings.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        // Supersede socket #1 with socket #2.
        feed.connect()
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())

        // Late valid event, resync frame, and malformed frame on superseded socket #1 must be dropped.
        listener1.onMessage(ws1, eventJson("evt_stale", 99L))
        listener1.onMessage(ws1, """{"type":"resync"}""")
        listener1.onMessage(ws1, "{bad-json")

        assertTrue(delivered.isEmpty())
        assertTrue(resyncCursors.isEmpty())
        assertTrue(warnings.isEmpty())
        assertEquals(3L, feed.lastCursor)

        // Active socket #2 continues to work normally.
        listener2.onMessage(ws2, eventJson("evt_live", 10L))
        assertEquals(listOf("evt_live"), delivered.map { it.id })
        assertEquals(10L, feed.lastCursor)

        feed.shutdown()
    }

    @Test
    fun reconnectTriggersResyncOnSubsequentOpenAndReportsDetails() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val resyncCursors = mutableListOf<Long>()
        val details = mutableListOf<String>()
        val errors = mutableListOf<Throwable>()
        val events = mutableListOf<GateEvent>()
        lateinit var feed: EventFeedSocket

        feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 5L,
            onEvent = { evt ->
                events.add(evt)
                feed.updateCursor(evt.cursor)
            },
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            onStateChange = { stateChanges.add(it) },
            onTransportError = { errors.add(it) },
            onDisconnectDetail = { details.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]

        // Initial open should connect without duplicating initial REST catch-up.
        listener1.onOpen(ws1, ok101Response())
        assertEquals(listOf(true), stateChanges)
        assertTrue(resyncCursors.isEmpty())

        listener1.onMessage(ws1, eventJson("evt_12", 12L))
        assertEquals(12L, feed.lastCursor)
        assertEquals(1, events.size)

        listener1.onClosed(ws1, 1001, "going_away")
        assertEquals(listOf(true, false), stateChanges)
        assertEquals(listOf("closed 1001: going_away"), details)
        assertEquals(1, scheduler.pendingCount())

        assertTrue(scheduler.runNext())
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]

        listener2.onOpen(ws2, ok101Response())
        assertEquals(listOf(true, false, true), stateChanges)
        assertEquals(1, ws2.sentTexts.size)
        assertHelloFrame(ws2.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())

        listener2.onFailure(ws2, IOException("handshake failed"), errorResponse(403, "Forbidden"))
        assertEquals(1, errors.size)
        assertEquals("HTTP 403 handshake failed", details.last())
        assertFalse(stateChanges.last())

        feed.shutdown()
    }

    @Test
    fun reconnectWithZeroCursorOmitsSinceParamAndRequestsResyncAtZero() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 0L,
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())
        assertEquals(1, ws1.sentTexts.size)
        assertHelloFrame(ws1.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())

        listener1.onClosed(ws1, 1006, "dropped")
        assertTrue(scheduler.runNext())
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())

        assertEquals(1, ws2.sentTexts.size)
        assertHelloFrame(ws2.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())
        feed.shutdown()
    }

    @Test
    fun needsResyncOnOpenSurvivesConsecutiveBackoffFailuresUntilOpen() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 7L,
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        // Disconnect, then fail twice before finally succeeding on socket #4.
        listener1.onFailure(ws1, IOException("drop 1"), null)
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onFailure(ws2, IOException("drop 2"), errorResponse(503, "Unavailable"))

        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.openedSockets[2]
        listener3.onFailure(ws3, IOException("drop 3"), errorResponse(503, "Unavailable"))
        assertTrue(resyncCursors.isEmpty())

        assertTrue(scheduler.runNext())
        val (ws4, listener4) = transport.openedSockets[3]
        listener4.onOpen(ws4, ok101Response())
        assertEquals(1, ws4.sentTexts.size)
        assertHelloFrame(ws4.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())

        // Reset cursor after daemon restart should also be reflected in subsequent reconnect URL.
        feed.setCursor(1L)
        assertEquals(1L, feed.lastCursor)

        feed.shutdown()
    }

    @Test
    fun staleSocketCallbacksAndDuplicateConnectDoNotRaceOrFlipState() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val details = mutableListOf<String>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            onEvent = {},
            onResyncRequested = { _, _ -> },
            onStateChange = { stateChanges.add(it) },
            onDisconnectDetail = { details.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        feed.connect()
        assertTrue("Previous socket must be cancelled on reconnect", ws1.cancelled)
        assertEquals(2, transport.openedSockets.size)
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())

        listener1.onFailure(ws1, IOException("stale socket error"), null)
        listener1.onClosed(ws1, 1006, "stale")

        assertEquals(listOf(true, true), stateChanges)
        assertTrue(details.isEmpty())
        assertEquals(0, scheduler.pendingCount())

        feed.disconnect()
        assertEquals(1000, ws2.closedCode)
        listener2.onClosed(ws2, 1000, "client_disconnect")
        assertEquals(0, scheduler.pendingCount())

        feed.shutdown()
    }

    @Test
    fun malformedMessageLogsWarningAndRequestsResync() {
        val transport = ScriptedFeedTransport()
        val resyncCursors = mutableListOf<Long>()
        val warnings = mutableListOf<String>()
        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 9L,
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            onProtocolWarning = { warnings.add(it) },
            scheduler = ManualScheduledExecutor()
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())
        listener1.onMessage(ws1, "{not-json")

        assertEquals(listOf(9L), resyncCursors)
        assertEquals(1, warnings.size)
        assertTrue(warnings[0].contains("Malformed WS frame"))
        feed.shutdown()
    }

    @Test
    fun resetCursorAndReconnectForcesFreshSocketWithResetSinceWithoutResyncLoop() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 50L,
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        feed.resetCursorAndReconnect(1L)
        assertTrue("Old socket must be cancelled on cursor reset reconnect", ws1.cancelled)
        assertEquals(1L, feed.lastCursor)
        assertEquals(2, transport.openedSockets.size)
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[1])

        // Opening the fresh socket after a snapshot-driven reset must not loop another resync.
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertTrue(resyncCursors.isEmpty())

        feed.shutdown()
    }

    @Test
    fun exhaustedBudgetCallsCallbackAndContinuesLowFrequencyRetryUntilDisconnect() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        var exhaustedCount = 0
        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate-a.example.test",
            onEvent = {},
            onResyncRequested = { _, _ -> },
            reconnectDelayMillis = { 1_000L },
            maxReconnectAttempts = 2,
            onReconnectExhausted = { exhaustedCount += 1 },
            scheduler = scheduler
        )
        feed.connect()
        assertEquals(1, transport.openedSockets.size)

        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onFailure(ws1, IOException("fail-1"), null)
        assertEquals(0, exhaustedCount)
        assertEquals(1_000L, scheduler.scheduledDelaysMillis.last())
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.openedSockets.size)

        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onFailure(ws2, IOException("fail-2"), null)
        assertEquals(0, exhaustedCount)
        assertEquals(1_000L, scheduler.scheduledDelaysMillis.last())
        assertTrue(scheduler.runNext())
        assertEquals(3, transport.openedSockets.size)

        // Budget exhausted: fires callback once AND schedules 45s low-frequency retry.
        val (ws3, listener3) = transport.openedSockets[2]
        listener3.onFailure(ws3, IOException("fail-3"), null)
        assertEquals(1, exhaustedCount)
        assertEquals(1, scheduler.pendingCount())
        assertEquals(EventFeedSocket.DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS, scheduler.scheduledDelaysMillis.last())

        // Low-frequency retry keeps firing until connected or disconnected.
        assertTrue(scheduler.runNext())
        assertEquals(4, transport.openedSockets.size)
        val (ws4, listener4) = transport.openedSockets[3]
        listener4.onFailure(ws4, IOException("fail-4"), null)
        assertEquals(1, exhaustedCount)
        assertEquals(1, scheduler.pendingCount())
        assertEquals(EventFeedSocket.DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS, scheduler.scheduledDelaysMillis.last())

        // Explicit disconnect cancels pending low-frequency retry.
        feed.disconnect()
        assertEquals(0, scheduler.pendingCount())
        assertFalse(scheduler.runNext())
        assertEquals(4, transport.openedSockets.size)

        feed.shutdown()
    }

    @Test
    fun lowFrequencyRetryStopsOn401AfterExhaustionAndBlocksBudgetReset() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        var exhaustedCount = 0
        var authFailureCount = 0
        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate-a.example.test",
            onEvent = {},
            onResyncRequested = { _, _ -> },
            reconnectDelayMillis = { 0L },
            maxReconnectAttempts = 1,
            onReconnectExhausted = { exhaustedCount += 1 },
            onAuthFailure = { authFailureCount += 1 },
            scheduler = scheduler
        )
        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onFailure(ws1, IOException("drop"), null)
        assertTrue(scheduler.runNext())

        // Enter low-frequency phase.
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onFailure(ws2, IOException("down"), null)
        assertEquals(1, exhaustedCount)
        assertEquals(0, authFailureCount)
        assertEquals(1, scheduler.pendingCount())

        // Low-frequency attempt gets 401: cancel retry, notify auth failure, stop looping.
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.openedSockets[2]
        listener3.onFailure(ws3, IOException("unauthorized"), errorResponse(401, "Unauthorized"))
        assertEquals(1, authFailureCount)
        assertEquals(1, exhaustedCount)
        assertEquals(0, scheduler.pendingCount())

        // Network recovery reset must NOT revive a 401-rejected socket.
        feed.resetReconnectBudgetAndReconnect()
        assertEquals(3, transport.openedSockets.size)

        // Cursor-regression reset must update the cursor without reviving a 401-rejected socket.
        feed.resetCursorAndReconnect(42L)
        assertEquals(42L, feed.lastCursor)
        assertEquals(3, transport.openedSockets.size)

        feed.shutdown()
    }

    @Test
    fun networkRecoveryResetsBudgetReconnectsImmediatelyAndResyncsOnOpen() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()
        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate-a.example.test",
            initialCursor = 11L,
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 1_000L },
            maxReconnectAttempts = 1,
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onFailure(ws1, IOException("offline-1"), null)
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onFailure(ws2, IOException("offline-2"), null)
        assertEquals(1, scheduler.pendingCount())
        assertEquals(EventFeedSocket.DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS, scheduler.scheduledDelaysMillis.last())

        // Network returns: cancel pending low-freq timer, reset budget, reconnect immediately.
        feed.resetReconnectBudgetAndReconnect()
        assertEquals(0, scheduler.pendingCount())
        assertEquals(3, transport.openedSockets.size)

        // Next open sends Hello for server-driven catch-up.
        val (ws3, listener3) = transport.openedSockets[2]
        listener3.onOpen(ws3, ok101Response())
        assertEquals(1, ws3.sentTexts.size)
        assertHelloFrame(ws3.sentTexts[0], null, 0L)
        assertTrue(resyncCursors.isEmpty())

        // Verify reconnect budget was reset: next failure uses fast delay, not 45s.
        listener3.onFailure(ws3, IOException("transient"), null)
        assertEquals(1_000L, scheduler.scheduledDelaysMillis.last())

        feed.shutdown()
    }

    @Test
    fun networkCallbackRacingScheduledLowFrequencyRetryDoesNotOpenDuplicateSockets() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val staleTasks = mutableListOf<Runnable>()
        val capturingScheduler = object : AbstractExecutorService(), ScheduledExecutorService {
            override fun schedule(command: Runnable, delay: Long, unit: TimeUnit): ScheduledFuture<*> {
                staleTasks.add(command)
                return scheduler.schedule(command, delay, unit)
            }
            override fun <V> schedule(callable: Callable<V>, delay: Long, unit: TimeUnit): ScheduledFuture<V> =
                throw UnsupportedOperationException()
            override fun scheduleAtFixedRate(command: Runnable, initialDelay: Long, period: Long, unit: TimeUnit): ScheduledFuture<*> =
                throw UnsupportedOperationException()
            override fun scheduleWithFixedDelay(command: Runnable, initialDelay: Long, delay: Long, unit: TimeUnit): ScheduledFuture<*> =
                throw UnsupportedOperationException()
            override fun shutdown() = scheduler.shutdown()
            override fun shutdownNow(): List<Runnable> = scheduler.shutdownNow()
            override fun isShutdown(): Boolean = scheduler.isShutdown
            override fun isTerminated(): Boolean = scheduler.isTerminated
            override fun awaitTermination(timeout: Long, unit: TimeUnit): Boolean = scheduler.awaitTermination(timeout, unit)
            override fun execute(command: Runnable) = scheduler.execute(command)
        }

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate-a.example.test",
            onEvent = {},
            onResyncRequested = { _, _ -> },
            reconnectDelayMillis = { 0L },
            maxReconnectAttempts = 1,
            scheduler = capturingScheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onFailure(ws1, IOException("fail-1"), null)
        assertTrue(scheduler.runNext())

        // Enter low-frequency phase; grab the runnable even if it races after cancel.
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onFailure(ws2, IOException("fail-2"), null)
        val racingLowFreqRunnable = staleTasks.last()
        assertEquals(2, transport.openedSockets.size)

        // Network recovery fires first and opens socket #3.
        feed.resetReconnectBudgetAndReconnect()
        assertEquals(3, transport.openedSockets.size)
        assertEquals(0, scheduler.pendingCount())

        // Stale low-frequency runnable executes anyway due to thread race: MUST be a no-op.
        racingLowFreqRunnable.run()
        assertEquals(3, transport.openedSockets.size)

        feed.shutdown()
    }

    @Test
    fun networkRecoveryGateIgnoresStaleCallbacksAfterUnregisterAndBlocksAuthFailures() {
        val gate = NetworkRecoveryGate()
        val gen1 = gate.beginSession()
        assertTrue(
            gate.canRecover(
                callbackGeneration = gen1,
                isForeground = true,
                isDemoMode = false,
                isAuthBlocked = false,
                isPaired = true
            )
        )

        // Auth-blocked or backgrounded or demo sessions cannot recover.
        assertFalse(gate.canRecover(gen1, isForeground = true, isDemoMode = false, isAuthBlocked = true, isPaired = true))
        assertFalse(gate.canRecover(gen1, isForeground = false, isDemoMode = false, isAuthBlocked = false, isPaired = true))
        assertFalse(gate.canRecover(gen1, isForeground = true, isDemoMode = true, isAuthBlocked = false, isPaired = true))
        assertFalse(gate.canRecover(gen1, isForeground = true, isDemoMode = false, isAuthBlocked = false, isPaired = false))

        // After stop/unregister, stale gen1 callback is rejected even if all flags look valid.
        gate.endSession()
        assertFalse(gate.canRecover(gen1, isForeground = true, isDemoMode = false, isAuthBlocked = false, isPaired = true))

        // Starting a new session rejects stale gen1 and only accepts gen2.
        val gen2 = gate.beginSession()
        assertFalse(gate.canRecover(gen1, isForeground = true, isDemoMode = false, isAuthBlocked = false, isPaired = true))
        assertTrue(gate.canRecover(gen2, isForeground = true, isDemoMode = false, isAuthBlocked = false, isPaired = true))
    }

    @Test
    fun networkTransitionPredicateOnlyFiresFromUnavailableToAvailable() {
        assertFalse(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = null, currentAvailable = true))
        assertFalse(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = null, currentAvailable = false))
        assertFalse(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = true, currentAvailable = true))
        assertFalse(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = true, currentAvailable = false))
        assertFalse(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = false, currentAvailable = false))
        assertTrue(NetworkRecoveryMonitor.shouldNotifyNetworkAvailable(previousAvailable = false, currentAvailable = true))
    }

    private fun gateEvent(id: String, cursor: Long, status: EventStatus = EventStatus.PENDING) = GateEvent(
        id = id,
        cursor = cursor,
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "approve",
        title = "Approval $id",
        reason = "test",
        risk = RiskLevel.NONE,
        expiry = "2099-01-01T00:00:00Z",
        status = status
    )

    @Test
    fun syncProtocolHelloReplacesLegacySinceCursorWorkaround() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 42L,
            helloProvider = { ClientSyncMessage.Hello(epoch = "epoch-alpha", lastSeenSeq = 17L) },
            onEvent = {},
            onResyncRequested = { cursor, _ -> resyncCursors.add(cursor) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?protocol=sync", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())
        assertEquals(1, ws1.sentTexts.size)
        assertHelloFrame(ws1.sentTexts[0], "epoch-alpha", 17L)
        assertTrue(resyncCursors.isEmpty())

        feed.shutdown()
    }

    @Test
    fun handshake403StopsReconnectLoopAndInvokesPairingRejected() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val rejected = mutableListOf<Pair<Int, String>>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 7L,
            onEvent = {},
            onResyncRequested = { _, _ -> },
            onStateChange = { stateChanges.add(it) },
            onPairingRejected = { code, detail -> rejected.add(code to detail) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals(1, transport.openedSockets.size)
        val (ws1, listener1) = transport.openedSockets[0]

        listener1.onFailure(ws1, IOException("handshake failed"), errorResponse(403, "Forbidden"))

        assertEquals(0, scheduler.pendingCount())
        assertEquals(listOf(false), stateChanges)
        assertEquals(1, rejected.size)
        assertEquals(403, rejected[0].first)
        assertEquals("HTTP 403 handshake failed", rejected[0].second)
        assertEquals(1, transport.openedSockets.size)

        // Calling runNext should have nothing queued.
        assertFalse(scheduler.runNext())
        feed.shutdown()
    }

    @Test
    fun clearPairingKeepEndpointClearsStaleCredentialsAndPreservesSavedEndpoint() {
        val store = com.ttmuse.sentinel.store.ProfileStore(
            com.ttmuse.sentinel.store.InMemoryPreferencesStore()
        )
        val original = com.ttmuse.sentinel.model.EndpointProfile(
            endpoint = "https://gate.example.com",
            rpId = "gate.example.com",
            rpName = "Sentinel Test",
            deviceId = "dev-stale-1",
            keyId = "key-stale-1",
            keyAlias = "alias-stale-1",
            tailnetIdentity = "alice@example.com",
            lastCursor = 42L,
            lastInstanceId = "inst-1"
        )
        store.saveProfile(original)
        store.activeEndpoint = original.endpoint
        assertTrue(store.getActiveProfile()!!.isPaired)

        val cleared = store.clearPairingKeepEndpoint(original.endpoint)
        assertEquals("https://gate.example.com", cleared?.endpoint)
        assertEquals("https://gate.example.com", store.activeEndpoint)

        val saved = store.getActiveProfile()!!
        assertEquals("https://gate.example.com", saved.endpoint)
        assertEquals("gate.example.com", saved.rpId)
        assertEquals("Sentinel Test", saved.rpName)
        assertFalse(saved.isPaired)
        assertEquals(null, saved.deviceId)
        assertEquals(null, saved.keyId)
        assertEquals(null, saved.keyAlias)
        assertEquals(null, saved.tailnetIdentity)
        assertEquals(0L, saved.lastCursor)
        assertEquals(null, saved.lastInstanceId)
        assertEquals(listOf("alias-stale-1"), store.getPendingCleanupAliases(original.endpoint))

        // Simulate re-pair completing with a brand-new alias: pending orphan alias must be deleted,
        // and the new active alias must NOT be deleted.
        val deletedAliases = mutableListOf<String>()
        val recordingProvider = object : com.ttmuse.sentinel.crypto.KeyStoreProvider {
            override fun forAlias(alias: String): com.ttmuse.sentinel.crypto.DeviceKeyStoring =
                object : com.ttmuse.sentinel.crypto.DeviceKeyStoring {
                    override fun peekExistingKeyInfo() = null
                    override fun loadExistingKeyInfo() = throw UnsupportedOperationException()
                    override fun enrollNewKey() = throw UnsupportedOperationException()
                    override fun sign(preimage: ByteArray) = throw UnsupportedOperationException()
                    override fun deleteKey() { deletedAliases.add(alias) }
                }
        }
        val cleaned = com.ttmuse.sentinel.store.cleanupPendingKeyAliases(
            endpoint = original.endpoint,
            activeAlias = "alias-new-2",
            previousAlias = null,
            store = store,
            keyStoreProvider = recordingProvider
        )
        assertEquals(listOf("alias-stale-1"), cleaned)
        assertEquals(listOf("alias-stale-1"), deletedAliases)
        assertTrue(store.getPendingCleanupAliases(original.endpoint).isEmpty())
    }

    @Test
    fun pairingRejectedInvalidatesLiveFeedEpochSoLateCallbacksAreIgnored() {
        val state = com.ttmuse.sentinel.store.LiveFeedState()
        val sessionEpoch = state.resetFor("https://gate.example.com")
        val snapSeq = state.markSnapshotStart()

        // HTTP 403 handler calls resetFor(null) before updating UI to "Pairing invalid — re-pair required".
        state.resetFor(null)
        assertTrue(state.currentEpoch != sessionEpoch)

        // Late snapshot reconcile carrying the pre-403 epoch must be ignored.
        val lateEvent = GateEvent(
            id = "evt-late",
            caller = "agent",
            target = "repo",
            action = "open_pr",
            title = "Late",
            payloadRef = "sha256:0",
            reason = "r",
            risk = com.ttmuse.sentinel.model.RiskLevel.ORANGE,
            expiry = "2026-12-31T00:00:00Z",
            cursor = 10L
        )
        val applied = state.reconcileSnapshotIfActive(
            endpoint = "https://gate.example.com",
            epoch = sessionEpoch,
            isDemoMode = false,
            snapshot = listOf(lateEvent),
            snapshotStartSeq = snapSeq,
            latestCursor = 10L
        )
        assertFalse(applied)
        assertTrue(state.currentEvents.isEmpty())
    }

    @Test
    fun settingsProfileUiStateExposesOnlySingleCurrentEndpoint() {
        val active = com.ttmuse.sentinel.model.EndpointProfile(
            endpoint = "https://primary.example.com",
            rpId = "primary.example.com",
            rpName = "Primary",
            deviceId = null,
            keyId = null
        )
        val leftover = com.ttmuse.sentinel.model.EndpointProfile(
            endpoint = "https://old.example.com",
            rpId = "old.example.com",
            rpName = "Old",
            deviceId = "dev-old",
            keyId = "key-old"
        )
        val state = com.ttmuse.sentinel.ui.SettingsProfileUiState(
            profiles = listOf(leftover, active),
            activeEndpoint = active.endpoint,
            keyInfo = null
        )
        assertEquals(active, state.currentEndpointProfile)
        assertEquals("https://primary.example.com", state.currentEndpointProfile?.endpoint)
    }
    @Test
    fun defaultMaxIncomingFrameBytesConstantIs8MiB() {
        assertEquals(8 * 1024 * 1024, EventFeedSocket.MAX_INCOMING_FRAME_BYTES)
    }

    @Test
    fun oversizedFrameLoopAdvancesBackoffAcrossReconnectOpensWithout1sStorm() {
        val validSnapshot = "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":5,\"oldest_retained_seq\":1,\"reason\":\"initial\",\"pending\":[]}"
        val exactLimit = validSnapshot.toByteArray(Charsets.UTF_8).size
        val oversizedSnapshot = "$validSnapshot "
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val warnings = mutableListOf<String>()
        val snapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            onSyncMessage = { message, gen ->
                if (message is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot) {
                    snapshots.add(message)
                    socket.confirmSnapshotReceived(gen)
                }
            },
            onProtocolWarning = { warnings.add(it) },
            maxIncomingFrameBytes = exactLimit,
            scheduler = scheduler
        )
        socket.connect()

        // 1st cycle: open -> oversized frame -> scheduled reconnect must use attempt 0 (1_000ms),
        // close with 1009 + immediate cancel, and arm force-snapshot semantics.
        val (ws0, listener0) = transport.openedSockets[0]
        listener0.onOpen(ws0, ok101Response())
        listener0.onMessage(ws0, oversizedSnapshot)
        assertEquals(listOf(1_000L), scheduler.scheduledDelaysMillis)
        assertEquals(1009, ws0.closedCode)
        assertTrue(ws0.cancelled)
        assertTrue(warnings[0].contains("> $exactLimit byte limit"))

        // Fire scheduled reconnect -> 2nd socket opens -> must request forced snapshot (epoch=null, last_seen=0)
        // and onOpen MUST NOT reset reconnectAttempt, so the 2nd delay must progress to 2_000ms.
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.openedSockets.size)
        val (ws1, listener1) = transport.openedSockets[1]
        listener1.onOpen(ws1, ok101Response())
        assertHelloFrame(ws1.sentTexts[0], null, 0L)
        listener1.onMessage(ws1, oversizedSnapshot)
        assertEquals(listOf(1_000L, 2_000L), scheduler.scheduledDelaysMillis)

        // Fire 2nd reconnect -> 3rd socket opens -> authoritative Snapshot arrives -> backoff resets!
        assertTrue(scheduler.runNext())
        assertEquals(3, transport.openedSockets.size)
        val (ws2, listener2) = transport.openedSockets[2]
        listener2.onOpen(ws2, ok101Response())
        assertHelloFrame(ws2.sentTexts[0], null, 0L)
        listener2.onMessage(ws2, validSnapshot)
        assertEquals(1, snapshots.size)

        // Subsequent oversized frame after authoritative progress starts fresh at 1_000ms.
        listener2.onMessage(ws2, oversizedSnapshot)
        assertEquals(listOf(1_000L, 2_000L, 1_000L), scheduler.scheduledDelaysMillis)

        socket.shutdown()
    }

    @Test
    fun oversizedEventArmsForceSnapshotAndRecoversViaBoundedSnapshot() {
        val initialSnapshot = "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":5,\"oldest_retained_seq\":1,\"reason\":\"initial\",\"pending\":[]}"
        val recoverySnapshot = "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":6,\"oldest_retained_seq\":1,\"reason\":\"initial\",\"pending\":[]}"
        val limit = recoverySnapshot.toByteArray(Charsets.UTF_8).size + 32
        val oversizedEvent = "{\"type\":\"event\",\"epoch\":\"ep-1\",\"seq\":6,\"event_id\":\"evt-6\",\"kind\":\"created\",\"payload\":{\"id\":\"evt-6\",\"pad\":\"${"A".repeat(limit)}\"}}"
        assertTrue(oversizedEvent.toByteArray(Charsets.UTF_8).size > limit)

        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val snapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()
        val syncEvents = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Event>()
        val warnings = mutableListOf<String>()
        var currentEpoch: String? = null
        var currentSeq = 0L

        lateinit var socket: EventFeedSocket
        socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            helloProvider = {
                com.ttmuse.sentinel.net.ClientSyncMessage.Hello(
                    epoch = currentEpoch,
                    lastSeenSeq = currentSeq
                )
            },
            onSyncMessage = { message, gen ->
                when (message) {
                    is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot -> {
                        snapshots.add(message)
                        currentEpoch = message.epoch
                        currentSeq = message.snapshotSeq
                        socket.confirmSnapshotReceived(gen)
                    }
                    is com.ttmuse.sentinel.net.ServerSyncMessage.Event -> {
                        syncEvents.add(message)
                        currentSeq = message.seq
                        socket.recordSyncProgress(gen)
                    }
                    else -> {}
                }
            },
            onProtocolWarning = { warnings.add(it) },
            maxIncomingFrameBytes = limit,
            scheduler = scheduler
        )
        socket.connect()

        // Establish cursor (ep-1, seq=5) via initial Snapshot.
        val (ws0, listener0) = transport.openedSockets[0]
        listener0.onOpen(ws0, ok101Response())
        listener0.onMessage(ws0, initialSnapshot)
        assertEquals("ep-1", currentEpoch)
        assertEquals(5L, currentSeq)

        // Single oversized Event arrives -> rejected pre-decode, closed 1009 + cancelled, force-snapshot armed.
        listener0.onMessage(ws0, oversizedEvent)
        assertTrue(syncEvents.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(warnings[0].contains("Oversized WS frame"))
        assertEquals(1009, ws0.closedCode)
        assertEquals("frame_too_large", ws0.closedReason)
        assertTrue(ws0.cancelled)
        assertEquals("ep-1", currentEpoch)
        assertEquals(5L, currentSeq)
        assertEquals(listOf(1_000L), scheduler.scheduledDelaysMillis)

        // 1st reconnect: Hello MUST send epoch=null, last_seen_seq=0 (never replay the oversized Event!).
        assertTrue(scheduler.runNext())
        val (ws1, listener1) = transport.openedSockets[1]
        listener1.onOpen(ws1, ok101Response())
        assertHelloFrame(ws1.sentTexts[0], null, 0L)

        // If ws1 drops before Snapshot commits, force-snapshot MUST survive to ws2.
        listener1.onFailure(ws1, IOException("transient drop"), null)
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.openedSockets[2]
        listener2.onOpen(ws2, ok101Response())
        assertHelloFrame(ws2.sentTexts[0], null, 0L)

        // Bounded recovery Snapshot arrives on ws2 -> commits (ep-1, seq=6) and clears force-snapshot.
        listener2.onMessage(ws2, recoverySnapshot)
        assertEquals(2, snapshots.size)
        assertEquals("ep-1", currentEpoch)
        assertEquals(6L, currentSeq)

        // Subsequent normal reconnect resumes from (ep-1, seq=6).
        listener2.onClosed(ws2, 1001, "going_away")
        assertTrue(scheduler.runNext())
        val (ws3, listener3) = transport.openedSockets[3]
        listener3.onOpen(ws3, ok101Response())
        assertHelloFrame(ws3.sentTexts[0], "ep-1", 6L)

        socket.shutdown()
    }

    @Test
    fun healthyLongLivedIdleConnectionResetsBackoffBudgetOnNormalDrop() {
        var nowMs = 1_000L
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        var exhaustedCount = 0

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            maxReconnectAttempts = 3,
            onReconnectExhausted = { exhaustedCount += 1 },
            scheduler = scheduler,
            healthyConnectionDurationMillis = 30_000L,
            monotonicClockMillis = { nowMs }
        )
        socket.connect()

        // First open fails immediately (< 30s) -> attempt advances (1_000ms).
        val (ws0, listener0) = transport.openedSockets[0]
        listener0.onOpen(ws0, ok101Response())
        nowMs += 500L
        listener0.onFailure(ws0, IOException("immediate blip"), null)
        assertEquals(listOf(1_000L), scheduler.scheduledDelaysMillis)

        // Subsequent 5 cycles each stay open and idle for 1 hour (no frames received) before dropping.
        // Backoff budget must reset on each healthy idle drop -> always 1_000ms, never exhausted!
        repeat(5) { idx ->
            assertTrue(scheduler.runNext())
            val (ws, listener) = transport.openedSockets[idx + 1]
            listener.onOpen(ws, ok101Response())
            nowMs += 3_600_000L
            if (idx % 2 == 0) {
                listener.onClosed(ws, 1001, "idle_restart")
            } else {
                listener.onFailure(ws, IOException("network_reset"), null)
            }
        }

        assertEquals(0, exhaustedCount)
        assertEquals(List(6) { 1_000L }, scheduler.scheduledDelaysMillis)

        // Immediate post-open failure (< 30s) still advances backoff (1_000ms -> 2_000ms).
        assertTrue(scheduler.runNext())
        val (wsShort, listenerShort) = transport.openedSockets.last()
        listenerShort.onOpen(wsShort, ok101Response())
        nowMs += 1_000L
        listenerShort.onFailure(wsShort, IOException("short_drop"), null)
        assertEquals(2_000L, scheduler.scheduledDelaysMillis.last())

        socket.shutdown()
    }

    @Test
    fun preDecodeFrameLimitAcceptsExactLimitAndRejectsLimitPlusOne() {
        val validSnapshot = "{\"type\":\"snapshot\",\"epoch\":\"ep-1\",\"snapshot_seq\":5,\"oldest_retained_seq\":1,\"reason\":\"initial\",\"pending\":[]}"
        val exactLimit = validSnapshot.toByteArray(Charsets.UTF_8).size
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val snapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()
        val events = mutableListOf<GateEvent>()
        val warnings = mutableListOf<String>()

        val socket = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            onEvent = { events.add(it) },
            onSyncMessage = { message, _ ->
                if (message is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot) {
                    snapshots.add(message)
                }
            },
            onProtocolWarning = { warnings.add(it) },
            maxIncomingFrameBytes = exactLimit,
            scheduler = scheduler
        )
        socket.connect()
        val (ws, listener) = transport.openedSockets[0]
        listener.onOpen(ws, ok101Response())

        // Exact limit (== maxIncomingFrameBytes) is accepted.
        listener.onMessage(ws, validSnapshot)
        assertEquals(1, snapshots.size)
        assertEquals("ep-1", snapshots[0].epoch)
        assertEquals(5L, snapshots[0].snapshotSeq)
        assertTrue(warnings.isEmpty())
        assertEquals(null, ws.closedCode)

        // Limit + 1 (still valid JSON with 1 trailing space) is rejected pre-decode.
        val oversizedSnapshot = "$validSnapshot "
        assertEquals(exactLimit + 1, oversizedSnapshot.toByteArray(Charsets.UTF_8).size)
        listener.onMessage(ws, oversizedSnapshot)

        assertEquals(1, snapshots.size)
        assertTrue(events.isEmpty())
        assertEquals(1, warnings.size)
        assertTrue(warnings[0].contains("Oversized WS frame"))
        assertEquals(1009, ws.closedCode)
        assertEquals("frame_too_large", ws.closedReason)
        assertEquals(1, scheduler.pendingCount())
        socket.shutdown()
    }

    @Test
    fun preDecodeFrameLimitEnforcesMultiByteUtf8AndBinaryFrames() {
        // Multi-byte UTF-8: each CJK char is 3 UTF-8 bytes and emoji is 4 UTF-8 bytes (2 UTF-16 code units).
        val multiByteSnapshot = "{\"type\":\"snapshot\",\"epoch\":\"你好🚀\",\"snapshot_seq\":9,\"oldest_retained_seq\":1,\"reason\":\"initial\",\"pending\":[]}"
        val exactUtf8Bytes = multiByteSnapshot.toByteArray(Charsets.UTF_8).size
        assertTrue(exactUtf8Bytes > multiByteSnapshot.length)

        // 1. Multi-byte UTF-8 frame at exact UTF-8 byte ceiling is accepted.
        val okTransport = ScriptedFeedTransport()
        val okSnapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()
        val okWarnings = mutableListOf<String>()
        val okSocket = EventFeedSocket(
            feedTransport = okTransport,
            baseUrl = "https://gate.example.com",
            onSyncMessage = { message, _ ->
                if (message is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot) {
                    okSnapshots.add(message)
                }
            },
            onProtocolWarning = { okWarnings.add(it) },
            maxIncomingFrameBytes = exactUtf8Bytes,
            scheduler = ManualScheduledExecutor()
        )
        okSocket.connect()
        val (okWs, okListener) = okTransport.openedSockets[0]
        okListener.onOpen(okWs, ok101Response())
        okListener.onMessage(okWs, multiByteSnapshot)
        assertEquals(1, okSnapshots.size)
        assertTrue(okWarnings.isEmpty())
        okSocket.shutdown()

        // 2. Multi-byte UTF-8 frame exceeding byte ceiling by 1 (even though text.length < limit) is rejected pre-decode.
        val rejectTransport = ScriptedFeedTransport()
        val rejectSnapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()
        val rejectWarnings = mutableListOf<String>()
        val rejectScheduler = ManualScheduledExecutor()
        val rejectSocket = EventFeedSocket(
            feedTransport = rejectTransport,
            baseUrl = "https://gate.example.com",
            onSyncMessage = { message, _ ->
                if (message is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot) {
                    rejectSnapshots.add(message)
                }
            },
            onProtocolWarning = { rejectWarnings.add(it) },
            maxIncomingFrameBytes = exactUtf8Bytes - 1,
            scheduler = rejectScheduler
        )
        rejectSocket.connect()
        val (rejectWs, rejectListener) = rejectTransport.openedSockets[0]
        rejectListener.onOpen(rejectWs, ok101Response())
        assertTrue(multiByteSnapshot.length < exactUtf8Bytes - 1)
        rejectListener.onMessage(rejectWs, multiByteSnapshot)
        assertTrue(rejectSnapshots.isEmpty())
        assertEquals(1, rejectWarnings.size)
        assertTrue(rejectWarnings[0].contains("Oversized WS frame"))
        assertEquals(1009, rejectWs.closedCode)
        assertEquals(1, rejectScheduler.pendingCount())
        rejectSocket.shutdown()

        // 3. Binary ByteString frames: exact limit accepted, limit + 1 rejected pre-decode.
        val binTransport = ScriptedFeedTransport()
        val binSnapshots = mutableListOf<com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot>()
        val binWarnings = mutableListOf<String>()
        val binSocket = EventFeedSocket(
            feedTransport = binTransport,
            baseUrl = "https://gate.example.com",
            onSyncMessage = { message, _ ->
                if (message is com.ttmuse.sentinel.net.ServerSyncMessage.Snapshot) {
                    binSnapshots.add(message)
                }
            },
            onProtocolWarning = { binWarnings.add(it) },
            maxIncomingFrameBytes = exactUtf8Bytes,
            scheduler = ManualScheduledExecutor()
        )
        binSocket.connect()
        val (binWs, binListener) = binTransport.openedSockets[0]
        binListener.onOpen(binWs, ok101Response())

        val exactBinary = multiByteSnapshot.encodeUtf8()
        assertEquals(exactUtf8Bytes, exactBinary.size)
        binListener.onMessage(binWs, exactBinary)
        assertEquals(1, binSnapshots.size)
        assertTrue(binWarnings.isEmpty())

        val oversizedBinary = "$multiByteSnapshot ".encodeUtf8()
        assertEquals(exactUtf8Bytes + 1, oversizedBinary.size)
        binListener.onMessage(binWs, oversizedBinary)
        assertEquals(1, binSnapshots.size)
        assertEquals(1, binWarnings.size)
        assertTrue(binWarnings[0].contains("Oversized WS frame"))
        assertEquals(1009, binWs.closedCode)
        binSocket.shutdown()
    }

    @Test
    fun helloSendFailureRetiresSocketAndSchedulesReconnectWithoutCloseCallback() {
        // B11-F1: If webSocket.send(helloJson) returns false on open, EventFeedSocket MUST treat
        // it as a transport failure immediately (cancel socket, advance generation, notify
        // disconnect/error, schedule reconnect) without waiting for onClosed/onFailure.
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val transportErrors = mutableListOf<Throwable>()
        val disconnectDetails = mutableListOf<String>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialForceSnapshot = true,
            helloProvider = { ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 17L) },
            onStateChange = { stateChanges.add(it) },
            onTransportError = { transportErrors.add(it) },
            onDisconnectDetail = { disconnectDetails.add(it) },
            reconnectDelayMillis = { 1_000L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        val gen1 = feed.currentGeneration
        ws1.sendResult = false

        listener1.onOpen(ws1, ok101Response())

        assertEquals(1, ws1.sentTexts.size)
        assertHelloFrame(ws1.sentTexts[0], null, 0L)
        assertTrue(ws1.cancelled)
        assertTrue(feed.currentGeneration > gen1)
        assertEquals(listOf(false), stateChanges)
        assertEquals(1, transportErrors.size)
        assertEquals(1, disconnectDetails.size)
        assertEquals(1, scheduler.pendingCount())
        assertEquals(1, feed.syncResyncAttempts)

        // Running scheduled reconnect opens ws2 which still sends forced Hello(null, 0).
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertEquals(1, ws2.sentTexts.size)
        assertHelloFrame(ws2.sentTexts[0], null, 0L)
        assertEquals(listOf(false, true), stateChanges)

        feed.shutdown()
    }

    @Test
    fun repeatedHelloSendFailuresAdvanceBackoffAndTripCircuitBreaker() {
        // B2-F1: Repeated Hello write failures MUST advance consecutiveSyncResyncs exponential
        // backoff and trip maxSyncResyncAttempts into low-frequency retry instead of resetting at 0.
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        var exhaustedCount = 0

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialForceSnapshot = true,
            helloProvider = { ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 17L) },
            reconnectDelayMillis = { attempt -> 1_000L shl attempt },
            maxSyncResyncAttempts = 3,
            lowFrequencyRetryDelayMillis = 45_000L,
            onReconnectExhausted = { exhaustedCount += 1 },
            scheduler = scheduler
        )

        feed.connect()
        for (i in 0 until 4) {
            val (ws, listener) = transport.openedSockets[i]
            ws.sendResult = false
            listener.onOpen(ws, ok101Response())
            assertTrue(ws.cancelled)
            assertEquals(i + 1, feed.syncResyncAttempts)
            assertEquals(1, scheduler.pendingCount())
            assertTrue(scheduler.runNext())
        }

        assertEquals(listOf(1_000L, 2_000L, 4_000L, 45_000L), scheduler.scheduledDelaysMillis)
        assertEquals(1, exhaustedCount)

        // Another failure while tripped stays at low-frequency retry without re-firing callback.
        val (ws5, listener5) = transport.openedSockets[4]
        ws5.sendResult = false
        listener5.onOpen(ws5, ok101Response())
        assertEquals(listOf(1_000L, 2_000L, 4_000L, 45_000L, 45_000L), scheduler.scheduledDelaysMillis)
        assertEquals(1, exhaustedCount)
        assertTrue(scheduler.runNext())

        // Once Hello succeeds and confirmSnapshotReceived commits, consecutiveSyncResyncs resets to 0.
        val (ws6, listener6) = transport.openedSockets[5]
        listener6.onOpen(ws6, ok101Response())
        assertHelloFrame(ws6.sentTexts[0], null, 0L)
        assertTrue(feed.confirmSnapshotReceived(feed.currentGeneration))
        assertEquals(0, feed.syncResyncAttempts)

        feed.shutdown()
    }

    @Test
    fun lateHelloSendFailureAfterSnapshotCommitDoesNotResurrectForcedSnapshot() {
        // B11-F2 + B11 R2-F1: If confirmSnapshotReceived() advances snapshotCommitRevision while
        // Hello send is failing, the socket is retired and retried, but forced-snapshot intent is
        // NOT resurrected — the retry sends delta Hello from helloProvider.
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        var currentHello = ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 17L)

        lateinit var feed: EventFeedSocket
        feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialForceSnapshot = true,
            helloProvider = { currentHello },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        ws1.onSend = {
            currentHello = ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 22L)
            assertTrue(feed.confirmSnapshotReceived())
            false
        }

        listener1.onOpen(ws1, ok101Response())
        assertHelloFrame(ws1.sentTexts[0], null, 0L)
        assertTrue(ws1.cancelled)
        assertTrue(scheduler.runNext())

        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertHelloFrame(ws2.sentTexts[0], "ep-1", 22L)

        feed.shutdown()
    }

    @Test
    fun deltaHelloSendFailureRetiresSocketAndRetriesSameDeltaHello() {
        // B4 pre-merge evidence: delta (non-forced) Hello send failure must route through
        // handleHelloSendFailure — cancelling the socket, advancing generation, notifying
        // disconnect/error, scheduling reconnect, and retrying with the same delta Hello.
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val transportErrors = mutableListOf<Throwable>()
        val disconnectDetails = mutableListOf<String>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialForceSnapshot = false,
            helloProvider = { ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 0L) },
            onStateChange = { stateChanges.add(it) },
            onTransportError = { transportErrors.add(it) },
            onDisconnectDetail = { disconnectDetails.add(it) },
            reconnectDelayMillis = { 1_000L },
            scheduler = scheduler
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        val gen1 = feed.currentGeneration
        ws1.sendResult = false

        listener1.onOpen(ws1, ok101Response())

        assertEquals(1, ws1.sentTexts.size)
        assertHelloFrame(ws1.sentTexts[0], "ep-1", 0L)
        assertTrue(ws1.cancelled)
        assertTrue(feed.currentGeneration > gen1)
        assertEquals(listOf(false), stateChanges)
        assertEquals(1, transportErrors.size)
        assertEquals(1, disconnectDetails.size)
        assertEquals(1, scheduler.pendingCount())
        assertEquals(1, feed.syncResyncAttempts)

        // Running scheduled reconnect opens ws2 which retries the same delta Hello("ep-1", 0).
        assertTrue(scheduler.runNext())
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertEquals(1, ws2.sentTexts.size)
        assertHelloFrame(ws2.sentTexts[0], "ep-1", 0L)
        assertEquals(listOf(false, true), stateChanges)

        feed.shutdown()
    }

    @Test
    fun helloSendExceptionRetiresSocketNotifiesErrorAndRetriesHello() {
        // #466 item 3: When webSocket.send(helloJson) throws a Throwable (catch (t: Throwable)
        // path in EventFeedSocket), handleHelloSendFailure must forward that exact throwable,
        // cancel the socket, advance generation, schedule reconnect, and retry the same Hello
        // for both forced-snapshot and delta-Hello modes.
        for (forceSnapshot in listOf(true, false)) {
            val transport = ScriptedFeedTransport()
            val scheduler = ManualScheduledExecutor()
            val stateChanges = mutableListOf<Boolean>()
            val transportErrors = mutableListOf<Throwable>()
            val disconnectDetails = mutableListOf<String>()

            val feed = EventFeedSocket(
                feedTransport = transport,
                baseUrl = "https://gate.example.com",
                initialForceSnapshot = forceSnapshot,
                helloProvider = { ClientSyncMessage.Hello(epoch = "ep-1", lastSeenSeq = 17L) },
                onStateChange = { stateChanges.add(it) },
                onTransportError = { transportErrors.add(it) },
                onDisconnectDetail = { disconnectDetails.add(it) },
                reconnectDelayMillis = { 1_000L },
                scheduler = scheduler
            )

            feed.connect()
            val (ws1, listener1) = transport.openedSockets[0]
            val gen1 = feed.currentGeneration
            val thrown = IllegalStateException("simulated webSocket.send failure (force=$forceSnapshot)")
            ws1.onSend = { throw thrown }

            listener1.onOpen(ws1, ok101Response())

            assertEquals(1, ws1.sentTexts.size)
            if (forceSnapshot) {
                assertHelloFrame(ws1.sentTexts[0], null, 0L)
            } else {
                assertHelloFrame(ws1.sentTexts[0], "ep-1", 17L)
            }
            assertTrue(ws1.cancelled)
            assertTrue(feed.currentGeneration > gen1)
            assertEquals(listOf(false), stateChanges)
            assertEquals(1, transportErrors.size)
            assertEquals(thrown, transportErrors[0])
            assertEquals(1, disconnectDetails.size)
            assertEquals(1, scheduler.pendingCount())
            assertEquals(1, feed.syncResyncAttempts)

            // Scheduled retry opens ws2 and sends the expected Hello cleanly.
            assertTrue(scheduler.runNext())
            val (ws2, listener2) = transport.openedSockets[1]
            listener2.onOpen(ws2, ok101Response())
            assertEquals(1, ws2.sentTexts.size)
            if (forceSnapshot) {
                assertHelloFrame(ws2.sentTexts[0], null, 0L)
            } else {
                assertHelloFrame(ws2.sentTexts[0], "ep-1", 17L)
            }
            assertEquals(listOf(false, true), stateChanges)

            feed.shutdown()
        }
    }
}
