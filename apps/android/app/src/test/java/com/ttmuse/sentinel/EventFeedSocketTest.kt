package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.NetworkRecoveryGate
import com.ttmuse.sentinel.net.NetworkRecoveryMonitor
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.net.effectiveWsSinceCursor
import okhttp3.Protocol
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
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

    override fun request(): Request = Request.Builder().url("https://gate.example.com").build()
    override fun queueSize(): Long = 0L
    override fun send(text: String): Boolean = true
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
            onResyncRequested = { resyncCursors.add(it) },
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

        // Reconnect must still use pre-advance cursor 5 so evt_12 is replayed/resynced.
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=5", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertEquals(listOf(5L), resyncCursors)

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
            onResyncRequested = { resyncCursors.add(it) },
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
            onResyncRequested = { resyncCursors.add(it) },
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
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=12", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]

        listener2.onOpen(ws2, ok101Response())
        assertEquals(listOf(true, false, true), stateChanges)
        assertEquals(listOf(12L), resyncCursors)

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
            onResyncRequested = { resyncCursors.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())
        assertTrue(resyncCursors.isEmpty())

        listener1.onClosed(ws1, 1006, "dropped")
        assertTrue(scheduler.runNext())
        assertEquals("wss://gate.example.com/api/v1/events/stream", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())

        assertEquals(listOf(0L), resyncCursors)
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
            onResyncRequested = { resyncCursors.add(it) },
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
        assertEquals(listOf(7L), resyncCursors)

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
            onResyncRequested = {},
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
            onResyncRequested = { resyncCursors.add(it) },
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
            onResyncRequested = { resyncCursors.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=50", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        // Daemon restart regressed cursor to 1 -> force reconnect with ?since=1.
        feed.resetCursorAndReconnect(1L)
        assertTrue("Old socket must be cancelled on cursor reset reconnect", ws1.cancelled)
        assertEquals(1L, feed.lastCursor)
        assertEquals(2, transport.openedSockets.size)
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=1", transport.openedUrls[1])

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
            onResyncRequested = {},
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
            onResyncRequested = {},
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
            onResyncRequested = { resyncCursors.add(it) },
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

        // Next open must trigger catch-up resync.
        val (ws3, listener3) = transport.openedSockets[2]
        listener3.onOpen(ws3, ok101Response())
        assertEquals(listOf(11L), resyncCursors)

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
            onResyncRequested = {},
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
    fun effectiveWsSinceCursorStaysBelowPendingCardsAndPreservesLastWhenEmpty() {
        // Exact #420 case: REST catch-up fetched pending cursor 42, advancing lastCursor to 42.
        assertEquals(41L, effectiveWsSinceCursor(42L, listOf(gateEvent("evt_42", 42L))))
        // Multiple pending cards: stay below the smallest positive pending cursor.
        assertEquals(
            39L,
            effectiveWsSinceCursor(
                45L,
                listOf(
                    gateEvent("evt_45", 45L),
                    gateEvent("evt_40", 40L),
                    gateEvent("evt_42", 42L)
                )
            )
        )
        // Minimum positive pending cursor == 1 clamps cleanly to 0.
        assertEquals(0L, effectiveWsSinceCursor(1L, listOf(gateEvent("evt_1", 1L))))
        // When lastCursor is already below minPending - 1, do not jump forward.
        assertEquals(10L, effectiveWsSinceCursor(10L, listOf(gateEvent("evt_42", 42L))))
        // No pending events -> preserve lastCursor unchanged (#395 AC3).
        assertEquals(42L, effectiveWsSinceCursor(42L, emptyList()))
        // Non-pending events do not pull since backwards.
        assertEquals(42L, effectiveWsSinceCursor(42L, listOf(gateEvent("evt_40", 40L, EventStatus.APPROVED))))
        // Zero/negative cursor pending events are ignored.
        assertEquals(42L, effectiveWsSinceCursor(42L, listOf(gateEvent("evt_0", 0L, EventStatus.PENDING))))
        // Negative lastCursor clamps to 0.
        assertEquals(0L, effectiveWsSinceCursor(-5L, emptyList()))
    }

    @Test
    fun coldStartPendingCursorReconnectsOnceBelowPendingWithoutResyncLoop() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val resyncCursors = mutableListOf<Long>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 42L,
            onEvent = {},
            onResyncRequested = { resyncCursors.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        // Cold start opened before REST catch-up finished with persisted lastCursor=42.
        feed.connect()
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=42", transport.openedUrls[0])
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())

        // REST catch-up returns pending card at cursor 42 -> must reconnect once with ?since=41.
        val pending42 = listOf(gateEvent("evt_42", 42L, EventStatus.PENDING))
        assertTrue(feed.ensureCursorCoversPending(42L, pending42))
        assertTrue("Old socket opened at since=42 must be cancelled", ws1.cancelled)
        assertEquals(41L, feed.lastCursor)
        assertEquals(2, transport.openedSockets.size)
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=41", transport.openedUrls[1])

        // Reconnect opened with since=41 does not trigger a resync loop.
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())
        assertTrue(resyncCursors.isEmpty())

        // Subsequent snapshot containing the same pending card does NOT reconnect again.
        assertFalse(feed.ensureCursorCoversPending(42L, pending42))
        assertEquals(2, transport.openedSockets.size)

        // Empty snapshot keeps lastCursor unchanged and does NOT reconnect (#395 AC3).
        assertFalse(feed.ensureCursorCoversPending(42L, emptyList()))
        assertEquals(42L, feed.lastCursor)
        assertEquals(2, transport.openedSockets.size)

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
            onResyncRequested = {},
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
}
