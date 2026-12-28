package com.ttmuse.sentinel.net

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
 * Pure WebSocket transport adapter for `/api/v1/events/stream?protocol=sync` (`#422`, `#441`).
 *
 * Holds zero authoritative sync cursor state and performs zero duplicate/gap/epoch/replay
 * validation. All sync state transitions are owned exclusively by `LiveFeedState`:
 * - On open/reconnect, calls [helloProvider] (reading `LiveFeedState.syncCursorSnapshot`)
 *   unless a one-shot [requestResync]`(forceSnapshot = true)` is pending, in which case it
 *   sends `Hello(epoch = null, last_seen_seq = 0)` without mutating `LiveFeedState` early.
 * - Decodes incoming sync JSON frames and forwards them to [onSyncMessage] with the active
 *   socket generation token.
 * - Sends `ClientSyncMessage` frames (e.g. `Ack`) strictly when instructed by the caller
 *   after `LiveFeedState` commits and persists state.
 */
class EventFeedSocket(
    private val feedTransport: EventFeedTransport,
    private val baseUrl: String,
    initialCursor: Long = 0L,
    private val helloProvider: () -> ClientSyncMessage.Hello = {
        ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L)
    },
    private val onSyncMessage: (message: ServerSyncMessage, generation: Long) -> Unit = { _, _ -> },
    private val onEvent: (GateEvent) -> Unit = {},
    private val onResyncRequested: (lastCursor: Long) -> Unit = {},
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
    private var forceSnapshotNextOpen = false
    private var reconnectAttempt = 0
    private var exhaustedNotified = false
    private var authFailed = false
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
     * attempt budget, and opens a fresh socket (which sends [helloProvider]).
     * No-op if explicitly disconnected or blocked by a prior 401 auth failure.
     */
    fun resetReconnectBudgetAndReconnect() {
        synchronized(lock) {
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
    }

    /**
     * Reconnects immediately for resync. When [forceSnapshot] is `true`, arms a one-shot
     * transport flag so the next open sends `Hello(epoch = null, last_seen_seq = 0)` without
     * mutating `LiveFeedState` early (state updates only when the authoritative `Snapshot` commits).
     */
    fun requestResync(forceSnapshot: Boolean = true) {
        synchronized(lock) {
            if (forceSnapshot) {
                forceSnapshotNextOpen = true
            }
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
    }

    /**
     * Advances [lastCursor] monotonically (legacy pre-sync cursor tracking).
     */
    fun updateCursor(cursor: Long) {
        synchronized(lock) {
            if (cursor > lastCursor) {
                lastCursor = cursor
            }
        }
    }

    /**
     * Sets [lastCursor] directly (legacy pre-sync cursor tracking).
     */
    fun setCursor(cursor: Long) {
        synchronized(lock) {
            lastCursor = cursor.coerceAtLeast(0L)
        }
    }

    /**
     * Sends a [ClientSyncMessage] on the currently open WebSocket.
     * When [expectedGeneration] is provided, drops the send if the socket has already
     * rotated to a newer generation so stale callbacks never send frames on a new session.
     */
    fun sendSyncMessage(message: ClientSyncMessage, expectedGeneration: Long? = null): Boolean {
        val activeSocket = synchronized(lock) {
            if (stopped) return false
            if (expectedGeneration != null && expectedGeneration != socketGeneration) return false
            socket
        } ?: return false
        return activeSocket.send(message.toWireJson())
    }

    /**
     * Sends a `ClientSyncMessage.Ack` frame for [seq] strictly AFTER `LiveFeedState` has
     * committed and persisted the corresponding `Snapshot` or `Event`.
     */
    fun sendAck(seq: Long, expectedGeneration: Long? = null): Boolean =
        sendSyncMessage(ClientSyncMessage.Ack(seq.coerceAtLeast(0L)), expectedGeneration)

    /**
     * Resets [lastCursor] and forces a fresh WebSocket reconnect (legacy pre-sync path).
     */
    fun resetCursorAndReconnect(cursor: Long) {
        synchronized(lock) {
            lastCursor = cursor.coerceAtLeast(0L)
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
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
            forceSnapshotNextOpen = false
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            toClose = socket
            socket = null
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

        val wsUrl = UrlNormalizer.buildSyncEventsStreamUrl(baseUrl, locale)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val helloJson: String
                synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    reconnectAttempt = 0
                    exhaustedNotified = false
                    reconnectFuture?.cancel(false)
                    reconnectFuture = null
                    val hello = if (forceSnapshotNextOpen) {
                        forceSnapshotNextOpen = false
                        ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L)
                    } else {
                        helloProvider()
                    }
                    helloJson = hello.toWireJson()
                }
                webSocket.send(helloJson)
                onStateChange(true)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val currentCursor = synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    lastCursor
                }
                try {
                    val obj = JSONObject(text)
                    if (ServerSyncMessage.isSyncFrame(obj)) {
                        onSyncMessage(ServerSyncMessage.fromJson(obj), gen)
                        return
                    }
                    if (obj.optString("type") == "resync") {
                        onResyncRequested(currentCursor)
                        return
                    }
                    val event = GateEvent.fromJson(obj)
                    onEvent(event)
                } catch (e: Exception) {
                    val detail = e.message?.takeIf { it.isNotBlank() } ?: e::class.simpleName.orEmpty()
                    onProtocolWarning("Malformed WS frame ignored; requesting resync ($detail)")
                    onResyncRequested(currentCursor)
                }
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                val shouldNotify = synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    socket = null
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
                        forceSnapshotNextOpen = false
                        reconnectFuture?.cancel(false)
                        reconnectFuture = null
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
