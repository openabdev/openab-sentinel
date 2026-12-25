package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.GateEvent
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlin.math.min

/**
 * WebSocket transport abstraction so Demo Mode and tests can enforce zero real egress
 * on the event stream path as well as HTTP calls.
 */
interface EventFeedTransport {
    fun openWebSocket(url: String, listener: WebSocketListener): WebSocket
}

class OkHttpFeedTransport(
    private val client: OkHttpClient
) : EventFeedTransport {
    override fun openWebSocket(url: String, listener: WebSocketListener): WebSocket {
        val req = Request.Builder().url(url).build()
        return client.newWebSocket(req, listener)
    }
}

/**
 * WebSocket event feed client for `/api/v1/events/stream?since=<cursor>`.
 * Tracks the highest seen event cursor for reconnect catch-up and handles
 * server `{"type":"resync",...}` notifications.
 */
class EventFeedSocket(
    private val feedTransport: EventFeedTransport,
    private val baseUrl: String,
    initialCursor: Long = 0L,
    private val onEvent: (GateEvent) -> Unit,
    private val onResyncRequested: (lastCursor: Long) -> Unit,
    private val onStateChange: (connected: Boolean) -> Unit = {},
    private val onTransportError: (Throwable) -> Unit = {}
) {
    @Volatile
    var lastCursor: Long = initialCursor
        private set

    @Volatile
    private var stopped = false

    @Volatile
    private var socket: WebSocket? = null

    private var reconnectAttempt = 0
    private val scheduler = Executors.newSingleThreadScheduledExecutor()
    private var reconnectFuture: ScheduledFuture<*>? = null

    fun connect() {
        stopped = false
        openSocket()
    }

    fun updateCursor(cursor: Long) {
        if (cursor > lastCursor) {
            lastCursor = cursor
        }
    }

    fun disconnect() {
        stopped = true
        reconnectFuture?.cancel(false)
        socket?.close(1000, "client_disconnect")
        socket = null
        onStateChange(false)
    }

    fun shutdown() {
        disconnect()
        scheduler.shutdownNow()
    }

    private fun openSocket() {
        if (stopped) return
        val wsUrl = UrlNormalizer.buildEventsStreamUrl(baseUrl, lastCursor)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                reconnectAttempt = 0
                onStateChange(true)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                try {
                    val obj = JSONObject(text)
                    if (obj.optString("type") == "resync") {
                        onResyncRequested(lastCursor)
                        return
                    }
                    val event = GateEvent.fromJson(obj)
                    updateCursor(event.cursor)
                    onEvent(event)
                } catch (_: Exception) {
                    // Ignore malformed frames; catch-up REST call keeps state consistent.
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                onStateChange(false)
                if (!stopped) scheduleReconnect()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                onStateChange(false)
                if (!stopped) scheduleReconnect()
            }
        }
        socket = try {
            feedTransport.openWebSocket(wsUrl, listener)
        } catch (t: Throwable) {
            onStateChange(false)
            onTransportError(t)
            null
        }
    }

    private fun scheduleReconnect() {
        if (stopped) return
        val delaySecs = min(30L, 1L shl min(reconnectAttempt, 5))
        reconnectAttempt += 1
        reconnectFuture?.cancel(false)
        reconnectFuture = scheduler.schedule({ openSocket() }, delaySecs, TimeUnit.SECONDS)
    }
}
