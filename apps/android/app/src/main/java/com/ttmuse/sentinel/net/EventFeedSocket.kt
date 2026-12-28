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
 * WebSocket event feed client for `/api/v1/events/stream?protocol=sync` (`#422`).
 *
 * Replaces the interim `#423` `?since=minPendingCursor-1` query-param workaround with
 * the explicit `Hello` / `Snapshot` / `Event` / `ReplayComplete` / `Gap` / `Ack` sync protocol:
 * - On open, immediately sends `Hello { epoch, last_seen_seq }`.
 * - On `Snapshot`, updates `(epoch, last_seen_seq)`, invokes [onSyncSnapshot], and sends `Ack { seq: snapshot_seq }`.
 * - On `Event`, enforces strict epoch match and `seq == last_seen_seq + 1` continuity:
 *   duplicates (`seq <= last_seen_seq`) are ignored idempotently; gaps (`seq > last_seen_seq + 1`)
 *   or epoch mismatches immediately trigger a clean reconnect with fresh `Hello { epoch: null, last_seen_seq: 0 }`.
 * - On `ReplayComplete`, advances `last_seen_seq = max(last_seen_seq, latest_seq)` and invokes [onReplayComplete].
 * - On server `Gap`, immediately triggers a clean resync reconnect.
 */
class EventFeedSocket(
    private val feedTransport: EventFeedTransport,
    private val baseUrl: String,
    initialCursor: Long = 0L,
    initialSyncEpoch: String? = null,
    initialLastSeenSeq: Long = 0L,
    private val onEvent: (GateEvent) -> Unit = {},
    private val onSyncSnapshot: (ServerSyncMessage.Snapshot) -> Unit = {},
    private val onSyncEvent: (ServerSyncMessage.Event) -> Unit = {},
    private val onReplayComplete: (ServerSyncMessage.ReplayComplete) -> Unit = {},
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
    private val autoAck: Boolean = true,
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
    var syncEpoch: String? = initialSyncEpoch?.trim()?.takeIf { it.isNotEmpty() }
        private set

    @Volatile
    var lastSeenSeq: Long = initialLastSeenSeq.coerceAtLeast(0L)
        private set

    @Volatile
    private var stopped = false

    @Volatile
    private var socket: WebSocket? = null

    private var socketGeneration = 0L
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
     * attempt budget, and opens a fresh socket (which sends `Hello { epoch, last_seen_seq }`).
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
     * Forces a fresh snapshot resync by resetting `(syncEpoch, lastSeenSeq)` to `(null, 0)`
     * and reconnecting immediately so the next `Hello` requests an authoritative `Snapshot`.
     */
    fun forceSyncSnapshotReconnect() {
        synchronized(lock) {
            syncEpoch = null
            lastSeenSeq = 0L
            if (stopped || authFailed) return
            reconnectAttempt = 0
            exhaustedNotified = false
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
     * Sets [lastCursor] directly (legacy cursor tracking).
     */
    fun setCursor(cursor: Long) {
        synchronized(lock) {
            lastCursor = cursor.coerceAtLeast(0L)
        }
    }

    /**
     * Updates the persisted sync state tuple `(syncEpoch, lastSeenSeq)`.
     */
    fun setSyncState(epoch: String?, seq: Long) {
        synchronized(lock) {
            syncEpoch = epoch?.trim()?.takeIf { it.isNotEmpty() }
            lastSeenSeq = seq.coerceAtLeast(0L)
        }
    }

    /**
     * Sends a `ClientSyncMessage.Ack` frame for [seq] on the currently open WebSocket.
     * Callers using `autoAck = false` invoke this strictly AFTER applying and persisting
     * the corresponding `Snapshot` or `Event`.
     */
    fun sendAck(seq: Long): Boolean {
        val activeSocket = synchronized(lock) {
            if (stopped) return false
            socket
        } ?: return false
        return activeSocket.send(ClientSyncMessage.Ack(seq.coerceAtLeast(0L)).toWireJson())
    }

    /**
     * Resets [lastCursor] and forces a fresh WebSocket reconnect.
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

    private fun triggerForcedResyncLocked(warning: String) {
        onProtocolWarning(warning)
        syncEpoch = null
        lastSeenSeq = 0L
        if (!stopped && !authFailed) {
            reconnectAttempt = 0
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openSocketLocked()
        }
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
                    helloJson = ClientSyncMessage.Hello(
                        epoch = syncEpoch,
                        lastSeenSeq = lastSeenSeq
                    ).toWireJson()
                }
                webSocket.send(helloJson)
                onStateChange(true)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    try {
                        val obj = JSONObject(text)
                        if (ServerSyncMessage.isSyncFrame(obj)) {
                            handleSyncMessageLocked(webSocket, ServerSyncMessage.fromJson(obj))
                            return
                        }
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

    private fun handleSyncMessageLocked(webSocket: WebSocket, message: ServerSyncMessage) {
        when (message) {
            is ServerSyncMessage.Snapshot -> {
                val seq = message.snapshotSeq.coerceAtLeast(0L)
                syncEpoch = message.epoch
                lastSeenSeq = seq
                if (message.pending.any { it.status == com.ttmuse.sentinel.model.EventStatus.UNKNOWN }) {
                    onProtocolWarning("Sync snapshot contained event(s) with unknown status; dropped fail-closed")
                }
                onSyncSnapshot(message)
                if (autoAck) {
                    webSocket.send(ClientSyncMessage.Ack(seq).toWireJson())
                }
            }
            is ServerSyncMessage.Event -> {
                if (syncEpoch == null || message.epoch != syncEpoch) {
                    triggerForcedResyncLocked(
                        "Sync epoch mismatch (expected=${syncEpoch ?: "none"}, got=${message.epoch}); forcing resync"
                    )
                    return
                }
                if (message.seq <= lastSeenSeq) {
                    // Duplicate event: ignore idempotently.
                    return
                }
                val expectedSeq = lastSeenSeq + 1L
                if (message.seq > expectedSeq) {
                    // Protocol gap: never silently skip! Immediately trigger resync.
                    triggerForcedResyncLocked(
                        "Sync sequence gap (expected=$expectedSeq, received=${message.seq}); forcing resync"
                    )
                    return
                }
                if (message.payload.status == com.ttmuse.sentinel.model.EventStatus.UNKNOWN) {
                    onProtocolWarning("Unknown event status for ${message.eventId}; dropping fail-closed")
                }
                lastSeenSeq = message.seq
                onSyncEvent(message)
                if (autoAck) {
                    webSocket.send(ClientSyncMessage.Ack(message.seq).toWireJson())
                }
            }
            is ServerSyncMessage.ReplayComplete -> {
                val expectedEpoch = syncEpoch
                // B10-4: Require an established epoch (from a prior Snapshot) before accepting ReplayComplete.
                if (expectedEpoch == null || message.epoch != expectedEpoch) {
                    triggerForcedResyncLocked(
                        "ReplayComplete epoch mismatch (expected=${expectedEpoch ?: "none"}, got=${message.epoch}); forcing resync"
                    )
                    return
                }
                val latestSeq = message.latestSeq.coerceAtLeast(0L)
                // B11-3: Never silently fast-forward lastSeenSeq across missed events; force resync on gap.
                if (latestSeq > lastSeenSeq) {
                    triggerForcedResyncLocked(
                        "ReplayComplete sequence gap (lastSeenSeq=$lastSeenSeq, latestSeq=$latestSeq); forcing resync"
                    )
                    return
                }
                onReplayComplete(message)
            }
            is ServerSyncMessage.Gap -> {
                triggerForcedResyncLocked(
                    "Server reported sync gap (epoch=${message.epoch}, expected=${message.expectedSeq}, received=${message.receivedSeq}); forcing resync"
                )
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
