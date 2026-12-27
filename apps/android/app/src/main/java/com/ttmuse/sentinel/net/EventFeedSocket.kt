package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import kotlin.math.min

/**
 * Computes the WebSocket `?since=` cursor for `/api/v1/events/stream`.
 *
 * When any currently-pending live events exist with positive cursors, returns
 * `minOf(lastCursor, minPendingCursor - 1).coerceAtLeast(0L)` so the server's
 * `handle_ws` backlog includes every pending cursor, records it in
 * `sent_display_meta`, and forwards its terminal status transition.
 *
 * When there are no pending events, returns `lastCursor.coerceAtLeast(0L)` unchanged
 * (preserving the `#395` AC3 contract).
 */
fun effectiveWsSinceCursor(lastCursor: Long, pendingEvents: List<GateEvent>): Long {
    val safeLast = lastCursor.coerceAtLeast(0L)
    val minPendingCursor = pendingEvents
        .asSequence()
        .filter { it.status == EventStatus.PENDING && it.cursor > 0L }
        .minOfOrNull { it.cursor }
        ?: return safeLast
    return minOf(safeLast, minPendingCursor - 1L).coerceAtLeast(0L)
}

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
 * Tracks the highest accepted event cursor (updated by the delivery path via
 * [updateCursor] or reset on full snapshot reconcile via [setCursor]), handles
 * server `{"type":"resync",...}` notifications, and triggers catch-up on reconnect.
 */
class EventFeedSocket(
    private val feedTransport: EventFeedTransport,
    private val baseUrl: String,
    initialCursor: Long = 0L,
    private val onEvent: (GateEvent) -> Unit,
    private val onResyncRequested: (lastCursor: Long) -> Unit,
    private val onStateChange: (connected: Boolean) -> Unit = {},
    private val onTransportError: (Throwable) -> Unit = {},
    private val onDisconnectDetail: (detail: String) -> Unit = {},
    private val onPairingRejected: (statusCode: Int, detail: String) -> Unit = { _, _ -> },
    private val onProtocolWarning: (warning: String) -> Unit = {},
    private val reconnectDelayMillis: (attempt: Int) -> Long = ::defaultReconnectDelayMillis,
    private val maxReconnectAttempts: Int = DEFAULT_MAX_RECONNECT_ATTEMPTS,
    private val lowFrequencyRetryDelayMillis: Long = DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS,
    private val onReconnectExhausted: () -> Unit = {},
    private val onAuthFailure: () -> Unit = {},
    private val locale: String? = null,
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()
) {
    companion object {
        const val DEFAULT_MAX_RECONNECT_ATTEMPTS = 5
        const val DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS = 45_000L

        /**
         * Client WebSocket ping interval (seconds). Must stay shorter than the server
         * `WS_PING_INTERVAL` (30s) and `WS_IDLE_TIMEOUT` (90s) so idle links stay fresh
         * and dead peers are detected promptly.
         */
        const val DEFAULT_PING_INTERVAL_SECONDS = 15L

        /**
         * Builds a dedicated [OkHttpClient] for WebSocket event streaming:
         * - `readTimeout(0)` disables the REST read timeout so idle sockets are not dropped at 20s.
         * - `pingInterval(15s)` keeps the connection alive and detects silent drops.
         */
        fun defaultWebSocketClient(
            baseClient: OkHttpClient = OkHttpTransport.defaultClient()
        ): OkHttpClient = baseClient.newBuilder()
            .readTimeout(0, TimeUnit.MILLISECONDS)
            .pingInterval(DEFAULT_PING_INTERVAL_SECONDS, TimeUnit.SECONDS)
            .build()

        fun defaultReconnectDelayMillis(attempt: Int): Long =
            min(30L, 1L shl min(attempt, 5)) * 1000L

        internal fun formatCloseDetail(code: Int, reason: String): String {
            val cleanReason = reason.trim()
            return if (cleanReason.isNotEmpty()) "closed $code: $cleanReason" else "closed $code"
        }

        internal fun formatFailureDetail(t: Throwable, response: Response?): String {
            val httpPrefix = response?.let { "HTTP ${it.code}" }.orEmpty()
            val errMsg = t.message?.trim().takeUnless { it.isNullOrEmpty() }
                ?: t::class.simpleName.orEmpty()
            return listOf(httpPrefix, errMsg).filter { it.isNotEmpty() }.joinToString(" ")
        }
    }

    private val lock = Any()

    @Volatile
    var lastCursor: Long = initialCursor.coerceAtLeast(0L)
        private set

    @Volatile
    private var stopped = false

    @Volatile
    private var socket: WebSocket? = null

    private var socketGeneration = 0L
    private var reconnectAttempt = 0
    private var exhaustedNotified = false
    private var authFailed = false
    private var needsResyncOnOpen = false
    private var lastOpenedSinceCursor = 0L
    private var reconnectFuture: ScheduledFuture<*>? = null

    fun connect() {
        synchronized(lock) {
            stopped = false
            authFailed = false
            reconnectAttempt = 0
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
    }

    /**
     * Cancels any pending backoff or low-frequency retry timer, resets the reconnect
     * attempt budget, marks the next open for REST resync, and opens a fresh socket.
     * No-op if explicitly disconnected or blocked by a prior 401 auth failure.
     */
    fun resetReconnectBudgetAndReconnect() {
        synchronized(lock) {
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
            needsResyncOnOpen = true
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
    }

    /**
     * Advances [lastCursor] monotonically. Call only AFTER the delivery path has
     * accepted the event so a disconnect before UI dispatch cannot lose events.
     */
    fun updateCursor(cursor: Long) {
        synchronized(lock) {
            if (cursor > lastCursor) {
                lastCursor = cursor
            }
        }
    }

    /**
     * Sets [lastCursor] directly (for full `status=pending` snapshot reconciliation
     * after a daemon restart resets cursors).
     */
    fun setCursor(cursor: Long) {
        synchronized(lock) {
            lastCursor = cursor.coerceAtLeast(0L)
        }
    }

    /**
     * Updates [lastCursor] to the effective `since` cursor for [pendingEvents].
     * If the currently open socket was opened with `since >= minPendingCursor`
     * (so server `sent_display_meta` could not include that pending card), forces
     * a single fresh reconnect at the lower effective cursor without looping resync.
     * Returns `true` if a reconnect was triggered.
     */
    fun ensureCursorCoversPending(cursor: Long, pendingEvents: List<GateEvent>): Boolean {
        val effectiveSince = effectiveWsSinceCursor(cursor, pendingEvents)
        val minPendingCursor = pendingEvents
            .asSequence()
            .filter { it.status == EventStatus.PENDING && it.cursor > 0L }
            .minOfOrNull { it.cursor }
        synchronized(lock) {
            lastCursor = effectiveSince
            if (minPendingCursor == null || lastOpenedSinceCursor < minPendingCursor) {
                return false
            }
            if (stopped || authFailed) return false
            reconnectAttempt = 0
            exhaustedNotified = false
            needsResyncOnOpen = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
            return true
        }
    }

    /**
     * Resets [lastCursor] (for example, after a daemon restart regressed cursors)
     * and forces a fresh WebSocket reconnect using the reset `since` cursor so the
     * server stream does not remain stuck filtering against its old `last_sent_cursor`.
     */
    fun resetCursorAndReconnect(cursor: Long) {
        synchronized(lock) {
            lastCursor = cursor.coerceAtLeast(0L)
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
            needsResyncOnOpen = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
    }

    fun disconnect() {
        val toClose: WebSocket?
        synchronized(lock) {
            stopped = true
            socketGeneration += 1L
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            toClose = socket
            socket = null
            needsResyncOnOpen = false
        }
        toClose?.close(1000, "client_disconnect")
        onStateChange(false)
    }

    fun shutdown() {
        disconnect()
        scheduler.shutdownNow()
    }

    private fun openSocketLocked() {
        if (stopped) return
        val previous = socket
        socket = null
        val gen = ++socketGeneration
        previous?.cancel()

        lastOpenedSinceCursor = lastCursor
        val wsUrl = UrlNormalizer.buildEventsStreamUrl(baseUrl, lastCursor, locale)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val shouldResync: Boolean
                val resyncCursor: Long
                synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    reconnectAttempt = 0
                    exhaustedNotified = false
                    reconnectFuture?.cancel(false)
                    reconnectFuture = null
                    shouldResync = needsResyncOnOpen
                    needsResyncOnOpen = false
                    resyncCursor = lastCursor
                }
                onStateChange(true)
                if (shouldResync) {
                    onResyncRequested(resyncCursor)
                }
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                // Keep generation check, parse, and dispatch atomic with respect to
                // generation changes so a superseded socket can never emit events or
                // trigger resync (B4 F2). Do NOT advance lastCursor here: the delivery
                // path calls updateCursor() only after accepting the event (B4 F1).
                synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    try {
                        val obj = JSONObject(text)
                        if (obj.optString("type") == "resync") {
                            onResyncRequested(lastCursor)
                            return
                        }
                        val event = GateEvent.fromJson(obj)
                        onEvent(event)
                    } catch (e: Exception) {
                        val detail = e.message?.takeIf { it.isNotBlank() } ?: e::class.simpleName.orEmpty()
                        onProtocolWarning("Malformed WS frame ignored; requesting resync ($detail)")
                        onResyncRequested(lastCursor)
                    }
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                val shouldNotify = synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    socket = null
                    needsResyncOnOpen = true
                    true
                }
                if (shouldNotify) {
                    onDisconnectDetail(formatCloseDetail(code, reason))
                    onStateChange(false)
                    scheduleReconnect(gen)
                }
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val pairingRejected = response?.code == 403
                val detail = formatFailureDetail(t, response)
                val shouldNotify = synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    socket = null
                    if (pairingRejected) {
                        stopped = true
                        socketGeneration += 1L
                        reconnectFuture?.cancel(false)
                        reconnectFuture = null
                        needsResyncOnOpen = false
                    } else {
                        needsResyncOnOpen = true
                    }
                    true
                }
                if (shouldNotify) {
                    onTransportError(t)
                    onDisconnectDetail(detail)
                    onStateChange(false)
                    if (pairingRejected) {
                        onPairingRejected(403, detail)
                    } else {
                        scheduleReconnect(gen, response?.code)
                    }
                }
            }
        }

        val opened = try {
            feedTransport.openWebSocket(wsUrl, listener)
        } catch (t: Throwable) {
            synchronized(lock) {
                if (gen == socketGeneration) {
                    socket = null
                    needsResyncOnOpen = true
                }
            }
            onTransportError(t)
            onDisconnectDetail(formatFailureDetail(t, null))
            onStateChange(false)
            scheduleReconnect(gen)
            return
        }

        synchronized(lock) {
            if (stopped || gen != socketGeneration) {
                opened.cancel()
            } else {
                socket = opened
            }
        }
    }

    private fun scheduleReconnect(expectedGen: Long, responseCode: Int? = null) {
        var notifyExhausted = false
        var notifyAuthFailure = false
        synchronized(lock) {
            if (stopped || expectedGen != socketGeneration) return
            if (responseCode == 401) {
                authFailed = true
                reconnectFuture?.cancel(false)
                reconnectFuture = null
                notifyAuthFailure = true
                if (!exhaustedNotified) {
                    exhaustedNotified = true
                    notifyExhausted = true
                }
            } else {
                val limit = maxReconnectAttempts.coerceAtLeast(0)
                val delayMs = if (reconnectAttempt >= limit) {
                    if (!exhaustedNotified) {
                        exhaustedNotified = true
                        notifyExhausted = true
                    }
                    lowFrequencyRetryDelayMillis.coerceAtLeast(0L)
                } else {
                    val fastDelay = reconnectDelayMillis(reconnectAttempt).coerceAtLeast(0L)
                    reconnectAttempt += 1
                    fastDelay
                }
                reconnectFuture?.cancel(false)
                reconnectFuture = scheduler.schedule(
                    {
                        synchronized(lock) {
                            if (!stopped && !authFailed && expectedGen == socketGeneration) {
                                openSocketLocked()
                            }
                        }
                    },
                    delayMs,
                    TimeUnit.MILLISECONDS
                )
            }
        }
        if (notifyExhausted) {
            onReconnectExhausted()
        }
        if (notifyAuthFailure) {
            onAuthFailure()
        }
    }
}
