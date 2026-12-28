package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.GateEvent
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.json.JSONObject
import java.io.IOException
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
    initialForceSnapshot: Boolean = false,
    private val helloProvider: () -> ClientSyncMessage.Hello = {
        ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L)
    },
    private val onSyncMessage: (message: ServerSyncMessage, generation: Long) -> Unit = { _, _ -> },
    private val onEvent: (GateEvent) -> Unit = {},
    private val onResyncRequested: (lastCursor: Long, generation: Long) -> Unit = { _, _ -> },
    private val onStateChange: (connected: Boolean) -> Unit = {},
    private val onTransportError: (Throwable) -> Unit = {},
    private val onDisconnectDetail: (detail: String) -> Unit = {},
    private val onPairingRejected: (statusCode: Int, detail: String) -> Unit = { _, _ -> },
    private val onProtocolWarning: (warning: String) -> Unit = {},
    private val reconnectDelayMillis: (attempt: Int) -> Long = ::defaultReconnectDelayMillis,
    private val maxReconnectAttempts: Int = DEFAULT_MAX_RECONNECT_ATTEMPTS,
    private val maxSyncResyncAttempts: Int = DEFAULT_MAX_SYNC_RESYNC_ATTEMPTS,
    private val lowFrequencyRetryDelayMillis: Long = DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS,
    private val onReconnectExhausted: () -> Unit = {},
    private val onAuthFailure: () -> Unit = {},
    private val locale: String? = null,
    private val maxIncomingFrameBytes: Int = MAX_INCOMING_FRAME_BYTES,
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor(),
    private val healthyConnectionDurationMillis: Long = DEFAULT_HEALTHY_CONNECTION_DURATION_MILLIS,
    private val monotonicClockMillis: () -> Long = { System.nanoTime() / 1_000_000L }
) {
    companion object {
        const val DEFAULT_MAX_RECONNECT_ATTEMPTS = 5
        const val DEFAULT_MAX_SYNC_RESYNC_ATTEMPTS = 5
        const val DEFAULT_LOW_FREQUENCY_RETRY_DELAY_MILLIS = 45_000L
        /**
         * Minimum continuous open duration (30s) after which a normal transport close/failure
         * resets the reconnect backoff budget so healthy long-lived idle connections never drain
         * into exhausted / 45s low-frequency retry (B2-F1). Immediate post-open failures (< 30s)
         * and oversized-frame rejections NEVER reset backoff.
         */
        const val DEFAULT_HEALTHY_CONNECTION_DURATION_MILLIS = 30_000L

        /**
         * Pre-JSON-parse incoming WebSocket frame byte-size ceiling (8 MiB = `8_388_608` bytes).
         *
         * Paired contract with server `MAX_SYNC_SNAPSHOT_FRAME_BYTES = 4 MiB` (`2x` headroom):
         * - Server worst-case legal pending count is `max_held_total = 1_024` (`ap-core/src/config.rs`).
         * - Decision-critical envelopes are `1_024 x ~2 KiB ~= 2 MiB`, leaving `~2 MiB` for
         *   non-critical detail fields before server-side snapshot compaction caps every legal
         *   `ServerSyncMessage::Snapshot` frame strictly `<= 4 MiB` — safely under this `8 MiB` cap.
         *
         * Note on OkHttp transport limitation (`Refs #455`): OkHttp buffers and UTF-8-decodes the
         * raw WebSocket frame before invoking `WebSocketListener.onMessage`, so Android enforces a
         * **pre-JSON-parse** bound here (whereas iOS enforces true transport-layer pre-allocation
         * via `URLSessionWebSocketTask.maximumMessageSize`).
         */
        const val MAX_INCOMING_FRAME_BYTES: Int = 8 * 1024 * 1024

        /**
         * Computes the UTF-8 byte length of [text], short-circuiting as soon as it exceeds [limit]
         * without allocating a full UTF-8 byte array.
         */
        internal fun utf8ByteLength(text: String, limit: Int): Int {
            // Every UTF-16 code unit encodes to at least 1 UTF-8 byte.
            if (text.length > limit) {
                return text.length
            }
            var bytes = 0
            var i = 0
            val len = text.length
            while (i < len) {
                val c = text[i]
                when {
                    c.code < 0x80 -> bytes += 1
                    c.code < 0x800 -> bytes += 2
                    Character.isHighSurrogate(c) && i + 1 < len && Character.isLowSurrogate(text[i + 1]) -> {
                        bytes += 4
                        i += 1
                    }
                    else -> bytes += 3
                }
                if (bytes > limit) {
                    return bytes
                }
                i += 1
            }
            return bytes
        }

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
    private var forceSnapshotNextOpen = initialForceSnapshot
    private var pendingForcedSnapshotGen: Long? = null
    private var snapshotCommitRevision = 0L

    val currentGeneration: Long
        get() = synchronized(lock) { socketGeneration }

    val syncResyncAttempts: Int
        get() = synchronized(lock) { consecutiveSyncResyncs }

    /**
     * Returns `true` iff the socket is active (not stopped) and [generation] matches the
     * currently active socket generation (B11-F3 ingress fence).
     */
    fun isCurrentGeneration(generation: Long): Boolean =
        synchronized(lock) { !stopped && socketGeneration == generation }

    private var reconnectAttempt = 0
    private var consecutiveSyncResyncs = 0
    private var exhaustedNotified = false
    private var authFailed = false
    private var openedAtMillis: Long? = null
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
     * Confirms an authoritative `Snapshot` (WS or sync-header REST) was committed on `LiveFeedState`,
     * clearing forced-snapshot intent (`Hello(epoch: null, last_seen_seq: 0)`), advancing
     * [snapshotCommitRevision] so late `Hello` write failures cannot resurrect it (B11-F2), and
     * resetting consecutive sync resync backoff (B11-F1).
     *
     * When [expectedGeneration] is non-null (WS path), fences against superseded generations.
     * When [expectedGeneration] is null (authoritative REST path, B11-F3), commits against the
     * active non-stopped socket atomically under [lock].
     */
    fun confirmSnapshotReceived(expectedGeneration: Long? = null): Boolean {
        synchronized(lock) {
            if (stopped) return false
            if (expectedGeneration != null && expectedGeneration != socketGeneration) return false
            forceSnapshotNextOpen = false
            if (expectedGeneration == null || pendingForcedSnapshotGen == expectedGeneration) {
                pendingForcedSnapshotGen = null
            }
            snapshotCommitRevision += 1L
            consecutiveSyncResyncs = 0
            resetReconnectBackoffLocked()
            return true
        }
    }

    /**
     * Records authoritative sync progress (`Event` or `ReplayComplete` committed on `LiveFeedState`)
     * for [expectedGeneration], resetting the consecutive sync resync backoff counter (B11-F1)
     * and transport reconnect backoff.
     */
    fun recordSyncProgress(expectedGeneration: Long): Boolean {
        synchronized(lock) {
            if (stopped || expectedGeneration != socketGeneration) return false
            consecutiveSyncResyncs = 0
            resetReconnectBackoffLocked()
            return true
        }
    }

    private data class SyncResyncScheduleResult(
        val previous: WebSocket?,
        val notifyExhausted: Boolean
    )

    /**
     * Must be called with [lock] held and `!stopped && !authFailed`.
     * Retires the active socket, advances [socketGeneration], cancels pending reconnect timers,
     * increments [consecutiveSyncResyncs], and schedules an exponential-backoff reconnect or
     * trips the sync resync circuit breaker into low-frequency retry (B11-F1, B2-F1).
     */
    private fun scheduleSyncResyncLocked(forceSnapshot: Boolean): SyncResyncScheduleResult {
        if (forceSnapshot) {
            forceSnapshotNextOpen = true
        }
        pendingForcedSnapshotGen = null
        reconnectFuture?.cancel(false)
        reconnectFuture = null
        val previous = socket
        socket = null
        socketGeneration += 1L
        val nextGen = socketGeneration

        val attempt = consecutiveSyncResyncs
        consecutiveSyncResyncs += 1
        val limit = maxSyncResyncAttempts.coerceAtLeast(0)
        var notifyExhausted = false
        val delayMs = if (attempt >= limit) {
            if (!exhaustedNotified) {
                exhaustedNotified = true
                notifyExhausted = true
            }
            lowFrequencyRetryDelayMillis.coerceAtLeast(0L)
        } else {
            reconnectDelayMillis(attempt).coerceAtLeast(0L)
        }
        reconnectFuture = scheduler.schedule(
            {
                synchronized(lock) {
                    if (!stopped && !authFailed && nextGen == socketGeneration) {
                        openSocketLocked()
                    }
                }
            },
            delayMs,
            TimeUnit.MILLISECONDS
        )
        return SyncResyncScheduleResult(previous = previous, notifyExhausted = notifyExhausted)
    }

    /**
     * Schedules a reconnect for resync with exponential backoff and a consecutive-failure circuit
     * breaker (B11-F1, aligned with iOS `#453`) when [expectedGeneration] matches the active socket
     * generation (B5-F1) — never a 0ms infinite reconnect loop. Stale callbacks from superseded
     * generations are ignored without tearing down the healthy socket or arming [forceSnapshotNextOpen].
     *
     * When [forceSnapshot] is `true`, arms a transport flag so the next open sends
     * `Hello(epoch: null, last_seen_seq: 0)` without mutating `LiveFeedState` early (state
     * updates only when the authoritative `Snapshot` commits and calls [confirmSnapshotReceived]).
     */
    fun requestResync(forceSnapshot: Boolean = true, expectedGeneration: Long): Boolean {
        val result: SyncResyncScheduleResult
        synchronized(lock) {
            if (expectedGeneration != socketGeneration) return false
            val shouldForceSnapshot = forceSnapshot || pendingForcedSnapshotGen == expectedGeneration
            if (stopped || authFailed) {
                if (shouldForceSnapshot) {
                    forceSnapshotNextOpen = true
                }
                pendingForcedSnapshotGen = null
                return false
            }
            result = scheduleSyncResyncLocked(forceSnapshot = shouldForceSnapshot)
        }
        result.previous?.cancel()
        if (result.notifyExhausted) {
            onReconnectExhausted()
        }
        return true
    }

    private fun handleHelloSendFailure(
        webSocket: WebSocket,
        error: Throwable,
        generation: Long,
        commitRevision: Long,
        forceSnapshot: Boolean
    ) {
        val detail = formatFailureDetail(error, null)
        val result: SyncResyncScheduleResult = synchronized(lock) {
            if (stopped || authFailed || generation != socketGeneration) return
            // B11 R2-F1 + B11-F2: Always retire and reconnect the active socket on a current-generation
            // Hello write error (a concurrent REST snapshot advancing snapshotCommitRevision does not
            // prove WS Hello delivery). Use snapshotCommitRevision == commitRevision solely to decide
            // whether forced-snapshot intent should be re-armed; if an authoritative Snapshot already
            // committed, the retry naturally sends a delta Hello.
            // B2-F1: Route through scheduleSyncResyncLocked so repeated Hello write failures advance
            // consecutiveSyncResyncs exponential backoff and trip maxSyncResyncAttempts.
            val shouldForceSnapshot = forceSnapshot && snapshotCommitRevision == commitRevision
            scheduleSyncResyncLocked(forceSnapshot = shouldForceSnapshot)
        }
        val failedSocket = result.previous ?: webSocket
        failedSocket.cancel()
        if (result.previous != null && result.previous !== webSocket) {
            webSocket.cancel()
        }
        onTransportError(error)
        onDisconnectDetail(detail)
        onStateChange(false)
        if (result.notifyExhausted) {
            onReconnectExhausted()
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
     * Sends a [ClientSyncMessage] on the currently open WebSocket only when [expectedGeneration]
     * matches the active socket generation, preventing stale callbacks from cross-talking on a
     * newer session.
     */
    fun sendSyncMessage(message: ClientSyncMessage, expectedGeneration: Long): Boolean {
        val activeSocket = synchronized(lock) {
            if (stopped) return false
            if (expectedGeneration != socketGeneration) return false
            socket
        } ?: return false
        return activeSocket.send(message.toWireJson())
    }

    /**
     * Sends a `ClientSyncMessage.Ack` frame for [seq] strictly AFTER `LiveFeedState` has
     * committed and persisted the corresponding `Snapshot` or `Event`.
     */
    fun sendAck(seq: Long, expectedGeneration: Long): Boolean =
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
            pendingForcedSnapshotGen = null
            exhaustedNotified = false
            reconnectFuture?.cancel(false)
            reconnectFuture = null
            openedAtMillis = null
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
        openedAtMillis = null
        val gen = ++socketGeneration
        previous?.cancel()

        val wsUrl = UrlNormalizer.buildSyncEventsStreamUrl(baseUrl, locale)
        val listener = object : WebSocketListener() {
            override fun onOpen(webSocket: WebSocket, response: Response) {
                val helloJson: String
                val usedForcedSnapshot: Boolean
                val commitRevision: Long
                synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    // Do NOT reset reconnectAttempt / exhaustedNotified on transport open alone:
                    // only authoritative sync progress (Snapshot / contiguous Event / ReplayComplete
                    // or valid legacy GateEvent) or a healthy long-lived idle connection (>= 30s)
                    // may reset backoff, preventing 1s reconnect storms on deterministic
                    // oversized-frame loops.
                    openedAtMillis = monotonicClockMillis()
                    reconnectFuture?.cancel(false)
                    reconnectFuture = null
                    usedForcedSnapshot = forceSnapshotNextOpen
                    commitRevision = snapshotCommitRevision
                    val hello = if (usedForcedSnapshot) {
                        forceSnapshotNextOpen = false
                        pendingForcedSnapshotGen = gen
                        ClientSyncMessage.Hello(epoch = null, lastSeenSeq = 0L)
                    } else {
                        helloProvider()
                    }
                    helloJson = hello.toWireJson()
                }
                // Keep forced-snapshot intent (Hello(epoch: null, last_seen_seq: 0)) armed until an
                // authoritative Snapshot commits via confirmSnapshotReceived(). Treat a Hello send
                // failure as a transport failure for this generation (B11-F1), fenced by generation
                // and snapshotCommitRevision so late write errors cannot resurrect the flag or leave
                // the socket stuck open without Hello delivery (B11-F2, B11 R2-F1).
                var sendError: Throwable? = null
                val sent = try {
                    webSocket.send(helloJson)
                } catch (t: Throwable) {
                    sendError = t
                    false
                }
                if (!sent) {
                    handleHelloSendFailure(
                        webSocket = webSocket,
                        error = sendError ?: IOException("WebSocket Hello send returned false"),
                        generation = gen,
                        commitRevision = commitRevision,
                        forceSnapshot = usedForcedSnapshot
                    )
                    return
                }
                onStateChange(true)
            }

            override fun onMessage(webSocket: WebSocket, text: String) {
                val limit = maxIncomingFrameBytes.coerceAtLeast(1)
                val frameBytes = utf8ByteLength(text, limit)
                if (frameBytes > limit) {
                    // utf8ByteLength short-circuits once > limit without scanning the full string,
                    // so pass exactByteCount = null rather than reporting a truncated lower bound.
                    handleOversizedFrame(webSocket, gen, exactByteCount = null, limit = limit)
                    return
                }
                handleTextMessage(gen, text)
            }

            override fun onMessage(webSocket: WebSocket, bytes: ByteString) {
                val limit = maxIncomingFrameBytes.coerceAtLeast(1)
                if (bytes.size > limit) {
                    handleOversizedFrame(webSocket, gen, exactByteCount = bytes.size, limit = limit)
                    return
                }
                handleTextMessage(gen, bytes.utf8())
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                val shouldNotify = synchronized(lock) {
                    if (stopped || gen != socketGeneration) return
                    socket = null
                    if (pendingForcedSnapshotGen == gen) {
                        forceSnapshotNextOpen = true
                        pendingForcedSnapshotGen = null
                    }
                    val openAt = openedAtMillis
                    openedAtMillis = null
                    if (code != 1009 &&
                        openAt != null &&
                        (monotonicClockMillis() - openAt) >= healthyConnectionDurationMillis
                    ) {
                        resetReconnectBackoffLocked()
                    }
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
                    val openAt = openedAtMillis
                    openedAtMillis = null
                    if (pairingRejected) {
                        stopped = true
                        socketGeneration += 1L
                        forceSnapshotNextOpen = false
                        pendingForcedSnapshotGen = null
                        reconnectFuture?.cancel(false)
                        reconnectFuture = null
                    } else {
                        if (pendingForcedSnapshotGen == gen) {
                            forceSnapshotNextOpen = true
                            pendingForcedSnapshotGen = null
                        }
                        if (response?.code != 401 &&
                            openAt != null &&
                            (monotonicClockMillis() - openAt) >= healthyConnectionDurationMillis
                        ) {
                            resetReconnectBackoffLocked()
                        }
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

    private fun handleOversizedFrame(
        webSocket: WebSocket,
        expectedGen: Long,
        exactByteCount: Int?,
        limit: Int
    ) {
        val nextGen: Long
        synchronized(lock) {
            if (stopped || expectedGen != socketGeneration) return
            nextGen = ++socketGeneration
            socket = null
            openedAtMillis = null
            // Arm force-snapshot semantics (B4-F1) so an oversized Event is never replayed
            // forever from the stale cursor; stays armed until an authoritative Snapshot commits.
            forceSnapshotNextOpen = true
            pendingForcedSnapshotGen = null
        }
        val sizeDetail = if (exactByteCount != null) {
            "$exactByteCount bytes > $limit byte limit"
        } else {
            "> $limit byte limit"
        }
        val warning = "Oversized WS frame rejected pre-decode ($sizeDetail)"
        onProtocolWarning(warning)
        // Send 1009 frame_too_large and immediately cancel the underlying transport (B11-F3)
        // so OkHttp buffers no further bytes on the oversized connection.
        webSocket.close(1009, "frame_too_large")
        webSocket.cancel()
        onStateChange(false)
        scheduleReconnect(nextGen)
    }

    private fun resetReconnectBackoffLocked() {
        reconnectAttempt = 0
        exhaustedNotified = false
    }

    private fun handleTextMessage(gen: Long, text: String) {
        val currentCursor = synchronized(lock) {
            if (stopped || gen != socketGeneration) return
            lastCursor
        }
        try {
            val obj = JSONObject(text)
            if (ServerSyncMessage.isSyncFrame(obj)) {
                val decoded = ServerSyncMessage.fromJson(obj)
                // B11-F2: Do NOT clear pendingForcedSnapshotGen on WS decode; clear only
                // via confirmSnapshotReceived(gen) after authoritative LiveFeedState commit.
                onSyncMessage(decoded, gen)
                return
            }
            if (obj.optString("type") == "resync") {
                onResyncRequested(currentCursor, gen)
                return
            }
            val event = GateEvent.fromJson(obj)
            synchronized(lock) {
                if (!stopped && gen == socketGeneration) {
                    resetReconnectBackoffLocked()
                }
            }
            onEvent(event)
        } catch (e: Exception) {
            val detail = e.message?.takeIf { it.isNotBlank() } ?: e::class.simpleName.orEmpty()
            onProtocolWarning("Malformed WS frame ignored; requesting resync ($detail)")
            onResyncRequested(currentCursor, gen)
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
