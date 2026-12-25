package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.net.EventFeedSocket
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.OkHttpTransport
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
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.AbstractExecutorService
import java.util.concurrent.Callable
import java.util.concurrent.Delayed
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
    fun reconnectTriggersResyncOnSubsequentOpenAndReportsDetails() {
        val transport = ScriptedFeedTransport()
        val scheduler = ManualScheduledExecutor()
        val stateChanges = mutableListOf<Boolean>()
        val resyncCursors = mutableListOf<Long>()
        val details = mutableListOf<String>()
        val errors = mutableListOf<Throwable>()
        val events = mutableListOf<GateEvent>()

        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 5L,
            onEvent = { events.add(it) },
            onResyncRequested = { resyncCursors.add(it) },
            onStateChange = { stateChanges.add(it) },
            onTransportError = { errors.add(it) },
            onDisconnectDetail = { details.add(it) },
            reconnectDelayMillis = { 0L },
            scheduler = scheduler
        )

        feed.connect()
        assertEquals(1, transport.openedSockets.size)
        val (ws1, listener1) = transport.openedSockets[0]

        // Initial open should connect without duplicating initial REST catch-up.
        listener1.onOpen(ws1, ok101Response())
        assertEquals(listOf(true), stateChanges)
        assertTrue(resyncCursors.isEmpty())

        // Simulate receiving an event that advances cursor to 12.
        val sampleJson = """
            {
              "id": "evt_12",
              "cursor": 12,
              "caller": "tester",
              "target": "demo-org/demo-repo",
              "action": "approve",
              "title": "Test event",
              "reason": "test",
              "risk": "none",
              "expiry": "2026-12-26T00:00:00Z",
              "status": "pending"
            }
        """.trimIndent()
        listener1.onMessage(ws1, sampleJson)
        assertEquals(12L, feed.lastCursor)
        assertEquals(1, events.size)

        // Simulate close -> state flips false, detail reported, reconnect scheduled.
        listener1.onClosed(ws1, 1001, "going_away")
        assertEquals(listOf(true, false), stateChanges)
        assertEquals(listOf("closed 1001: going_away"), details)
        assertEquals(1, scheduler.pendingCount())

        // Reconnect opens with updated cursor and triggers catch-up resync on open.
        assertTrue(scheduler.runNext())
        assertEquals(2, transport.openedSockets.size)
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=12", transport.openedUrls[1])
        val (ws2, listener2) = transport.openedSockets[1]

        listener2.onOpen(ws2, ok101Response())
        assertEquals(listOf(true, false, true), stateChanges)
        assertEquals(listOf(12L), resyncCursors)

        // Simulate HTTP 403 failure -> emits error + structured detail.
        listener2.onFailure(ws2, IOException("handshake failed"), errorResponse(403, "Forbidden"))
        assertEquals(1, errors.size)
        assertEquals("HTTP 403 handshake failed", details.last())
        assertFalse(stateChanges.last())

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

        // Calling connect() again cancels socket #1 and opens socket #2.
        feed.connect()
        assertTrue("Previous socket must be cancelled on reconnect", ws1.cancelled)
        assertEquals(2, transport.openedSockets.size)
        val (ws2, listener2) = transport.openedSockets[1]
        listener2.onOpen(ws2, ok101Response())

        // Late failure/close from stale socket #1 must be completely ignored.
        listener1.onFailure(ws1, IOException("stale socket error"), null)
        listener1.onClosed(ws1, 1006, "stale")

        assertEquals(listOf(true, true), stateChanges)
        assertTrue(details.isEmpty())
        assertEquals(0, scheduler.pendingCount())

        // Disconnect cancels socket #2 and ignores subsequent callbacks.
        feed.disconnect()
        assertEquals(1000, ws2.closedCode)
        listener2.onClosed(ws2, 1000, "client_disconnect")
        assertEquals(0, scheduler.pendingCount())

        feed.shutdown()
    }

    @Test
    fun malformedMessageRequestsResyncInsteadOfSilentlyDropping() {
        val transport = ScriptedFeedTransport()
        val resyncCursors = mutableListOf<Long>()
        val feed = EventFeedSocket(
            feedTransport = transport,
            baseUrl = "https://gate.example.com",
            initialCursor = 9L,
            onEvent = {},
            onResyncRequested = { resyncCursors.add(it) },
            scheduler = ManualScheduledExecutor()
        )

        feed.connect()
        val (ws1, listener1) = transport.openedSockets[0]
        listener1.onOpen(ws1, ok101Response())
        listener1.onMessage(ws1, "{not-json")

        assertEquals(listOf(9L), resyncCursors)
        feed.shutdown()
    }
}
