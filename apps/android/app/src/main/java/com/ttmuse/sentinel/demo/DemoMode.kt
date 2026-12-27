package com.ttmuse.sentinel.demo

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioManager
import android.os.Build
import android.os.VibrationEffect
import android.os.Vibrator
import android.os.VibratorManager
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.store.ProfileStore
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import java.time.Duration
import java.time.Instant
import java.util.Base64
import java.util.UUID
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.max
import kotlin.math.roundToInt
import kotlin.math.roundToLong
import kotlin.random.Random

class DemoNetworkDisabledException :
    IllegalStateException("Demo Mode is strictly offline and never makes network requests.")

/**
 * Strictly offline transport used in Demo Mode.
 * Any attempted HTTP call increments [attemptCount] and throws [DemoNetworkDisabledException].
 */
class DemoTransport : HttpTransport, EventFeedTransport {
    @Volatile
    var attemptCount: Int = 0
        private set

    override fun get(url: String, headers: Map<String, String>): HttpResponse {
        attemptCount += 1
        throw DemoNetworkDisabledException()
    }

    override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        attemptCount += 1
        throw DemoNetworkDisabledException()
    }

    override fun patchJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        attemptCount += 1
        throw DemoNetworkDisabledException()
    }

    override fun delete(url: String, headers: Map<String, String>): HttpResponse {
        attemptCount += 1
        throw DemoNetworkDisabledException()
    }

    override fun openWebSocket(url: String, listener: WebSocketListener): WebSocket {
        attemptCount += 1
        throw DemoNetworkDisabledException()
    }
}

/**
 * 3-tier vibration pattern metadata matching L1/L2/L3 risk tiers (#228).
 * Once #226/#242 merge, both real and demo paths can share ApprovalNotifier directly.
 */
data class DemoVibrationPattern(
    val tier: Int,
    val pulseCount: Int,
    val timingsMs: LongArray,
    val amplitudes: IntArray
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is DemoVibrationPattern) return false
        return tier == other.tier &&
            pulseCount == other.pulseCount &&
            timingsMs.contentEquals(other.timingsMs) &&
            amplitudes.contentEquals(other.amplitudes)
    }

    override fun hashCode(): Int {
        var result = tier
        result = 31 * result + pulseCount
        result = 31 * result + timingsMs.contentHashCode()
        result = 31 * result + amplitudes.contentHashCode()
        return result
    }
}

object DemoNotifier {
    const val CHANNEL_ID = "sentinel_approvals_demo"
    const val CHANNEL_NAME = "Approval Requests"
    const val NOTIFICATION_TITLE = "Sentinel"
    const val NOTIFICATION_GENERIC_TEXT = "New approval request"
    private val nextNotificationId = AtomicInteger(4000)

    fun patternFor(risk: RiskLevel): DemoVibrationPattern = when (risk) {
        RiskLevel.NONE -> DemoVibrationPattern(
            tier = 1,
            pulseCount = 1,
            timingsMs = longArrayOf(0L, 120L),
            amplitudes = intArrayOf(0, 180)
        )
        RiskLevel.ORANGE -> DemoVibrationPattern(
            tier = 2,
            pulseCount = 2,
            timingsMs = longArrayOf(0L, 150L, 100L, 150L),
            amplitudes = intArrayOf(0, 220, 0, 220)
        )
        RiskLevel.RED -> DemoVibrationPattern(
            tier = 3,
            pulseCount = 3,
            timingsMs = longArrayOf(0L, 200L, 100L, 200L, 100L, 200L),
            amplitudes = intArrayOf(0, 255, 0, 255, 0, 255)
        )
    }

    fun shouldVibrate(ringerMode: Int, audioMode: Int): Boolean {
        if (ringerMode == AudioManager.RINGER_MODE_SILENT) return false
        if (audioMode == AudioManager.MODE_IN_CALL || audioMode == AudioManager.MODE_IN_COMMUNICATION) return false
        return true
    }

    fun vibrate(context: Context, risk: RiskLevel) {
        val audioManager = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return
        if (!shouldVibrate(audioManager.ringerMode, audioManager.mode)) return
        val vibrator: Vibrator? = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            (context.getSystemService(Context.VIBRATOR_MANAGER_SERVICE) as? VibratorManager)?.defaultVibrator
        } else {
            @Suppress("DEPRECATION")
            context.getSystemService(Context.VIBRATOR_SERVICE) as? Vibrator
        }
        if (vibrator == null || !vibrator.hasVibrator()) return
        val pattern = patternFor(risk)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            vibrator.vibrate(VibrationEffect.createWaveform(pattern.timingsMs, pattern.amplitudes, -1))
        } else {
            @Suppress("DEPRECATION")
            vibrator.vibrate(pattern.timingsMs, -1)
        }
    }

    fun ensureChannel(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
            val channel = NotificationChannel(CHANNEL_ID, CHANNEL_NAME, NotificationManager.IMPORTANCE_HIGH).apply {
                description = "Generic approval notifications without leaking request contents."
                lockscreenVisibility = NotificationCompat.VISIBILITY_PUBLIC
            }
            manager.createNotificationChannel(channel)
        }
    }

    fun postGenericNotification(context: Context) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) return
        }
        ensureChannel(context)
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setContentTitle(NOTIFICATION_TITLE)
            .setContentText(NOTIFICATION_GENERIC_TEXT)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .build()
        NotificationManagerCompat.from(context).notify(nextNotificationId.incrementAndGet(), notification)
    }
}

/**
 * Fictional, local-only sample data matching iOS Demo Mode (#149/#228/#229).
 * Contains ONLY invented org/repo names and RFC 5737 documentation IPs.
 */
object DemoFixtures {
    const val DEMO_RP_ID = "demo.local"
    const val DEMO_DEVICE_ID = "demo-device-local"
    const val DEMO_REPOSITORY = "demo-org/demo-repo"

    val FICTIONAL_REPOS = listOf(
        "acme-widgets/checkout-api",
        "northwind-labs/billing-worker",
        "contoso-docs/handbook",
        "fabrikam-tools/cli-runner"
    )

    /** Closed 4-verb grammar enforced by #229. */
    val ALLOWED_VERBS = setOf("開", "改", "刪", "合併")

    /** Zero-information titles banned by #229. */
    val BANNED_VAGUE_TITLES = setOf("調整設定", "更新資源", "變更設定", "處理請求")

    fun events(now: Instant = Instant.now()): List<GateEvent> = listOf(
        GateEvent(
            id = "evt_demo_001",
            cursor = 1L,
            caller = "demo-bot",
            target = DEMO_REPOSITORY,
            action = "合併 PR #42",
            title = "Update README getting-started guide",
            reason = "Documentation-only merge with zero scan hits (fictional Demo Mode sample).",
            payloadRef = "demo://events/evt_demo_001/body",
            scan = ScanSummary(),
            risk = RiskLevel.NONE,
            expiry = CanonicalPayloads.formatRfc3339UtcSeconds(now.plus(Duration.ofMinutes(60))),
            status = EventStatus.PENDING
        ),
        GateEvent(
            id = "evt_demo_002",
            cursor = 2L,
            caller = "demo-ops",
            target = DEMO_REPOSITORY,
            action = "改 檔案 config/staging.toml",
            title = "Point staging fixture to 192.0.2.10",
            reason = "References RFC 5737 documentation IP 192.0.2.10 and placeholder host demo-node-01 (swipe-approvable).",
            payloadRef = "demo://events/evt_demo_002/body",
            scan = ScanSummary(hits = mapOf("infra" to 2L, "node_name" to 1L), escalated = false),
            risk = RiskLevel.ORANGE,
            expiry = CanonicalPayloads.formatRfc3339UtcSeconds(now.plus(Duration.ofMinutes(90))),
            status = EventStatus.PENDING
        ),
        GateEvent(
            id = "evt_demo_003",
            cursor = 3L,
            caller = "demo-ci",
            target = DEMO_REPOSITORY,
            action = "開 PR",
            title = "開 PR #42",
            reason = "Simulated credential hit in sample diff for 198.51.100.42. Swipe approval is locked; open detail view to decide.",
            payloadRef = "demo://events/evt_demo_003/body",
            scan = ScanSummary(hits = mapOf("credential" to 1L), escalated = true),
            risk = RiskLevel.RED,
            expiry = CanonicalPayloads.formatRfc3339UtcSeconds(now.plus(Duration.ofMinutes(30))),
            status = EventStatus.PENDING
        ),
        GateEvent(
            id = "evt_demo_004",
            cursor = 4L,
            caller = "demo-planner",
            target = DEMO_REPOSITORY,
            action = "開 issue",
            title = "開 issue #19",
            reason = "Fictional non-merge issue referencing documentation gateway 203.0.113.7 (no real secrets or hosts).",
            payloadRef = "demo://events/evt_demo_004/body",
            scan = ScanSummary(),
            risk = RiskLevel.NONE,
            expiry = CanonicalPayloads.formatRfc3339UtcSeconds(now.plus(Duration.ofMinutes(120))),
            status = EventStatus.PENDING
        )
    )
}

/**
 * Generates strictly local, fictional fake approval requests at a user-configured rate
 * of 1..=20 per hour with randomized arrival intervals (#228).
 * Uses injectable RNG and clock for deterministic unit tests.
 */
class DemoEventGenerator(
    private val nextUnitDouble: () -> Double = { Random.nextDouble() },
    private val clock: () -> Instant = { Instant.now() }
) {
    private data class Template(
        val caller: String,
        val target: String,
        val action: String,
        val title: String,
        val reason: String,
        val scan: ScanSummary,
        val risk: RiskLevel,
        val ttlMinutes: Long
    )

    companion object {
        const val MIN_RATE_PER_HOUR = ProfileStore.DEMO_RATE_MIN_PER_HOUR
        const val MAX_RATE_PER_HOUR = ProfileStore.DEMO_RATE_MAX_PER_HOUR
        const val DEFAULT_RATE_PER_HOUR = ProfileStore.DEMO_RATE_DEFAULT_PER_HOUR
        const val MIN_INTERVAL_SECONDS = 15L

        fun clampRatePerHour(rate: Int): Int =
            rate.coerceIn(MIN_RATE_PER_HOUR, MAX_RATE_PER_HOUR)

        fun avgMinutesPerRequest(ratePerHour: Int): Int {
            val clamped = clampRatePerHour(ratePerHour)
            return (60.0 / clamped.toDouble()).roundToInt().coerceAtLeast(1)
        }

        fun nextIntervalSeconds(ratePerHour: Int, randomUnit: Double): Long {
            val clamped = clampRatePerHour(ratePerHour)
            val meanSeconds = 3600.0 / clamped.toDouble()
            val u = randomUnit.coerceIn(0.0, 1.0)
            val jitterFactor = 0.5 + u // 0.5x .. 1.5x
            return max(MIN_INTERVAL_SECONDS, (meanSeconds * jitterFactor).roundToLong())
        }

        private val TEMPLATES = listOf(
            // L1 (NONE) - 1 short pulse
            Template(
                caller = "demo-reviewer",
                target = "contoso-docs/handbook",
                action = "開 評論",
                title = "開 issue #14 評論",
                reason = "Fictional documentation comment with zero scan hits (L1 demo request).",
                scan = ScanSummary(),
                risk = RiskLevel.NONE,
                ttlMinutes = 60
            ),
            Template(
                caller = "demo-planner",
                target = "acme-widgets/checkout-api",
                action = "開 issue",
                title = "開 issue #29",
                reason = "Fictional bug triage issue referencing RFC 5737 host 203.0.113.12 (L1 demo request).",
                scan = ScanSummary(),
                risk = RiskLevel.NONE,
                ttlMinutes = 90
            ),
            Template(
                caller = "demo-bot",
                target = "fabrikam-tools/cli-runner",
                action = "開 PR",
                title = "開 PR #18",
                reason = "Fictional CLI formatting pull request with zero scan hits (L1 demo request).",
                scan = ScanSummary(),
                risk = RiskLevel.NONE,
                ttlMinutes = 60
            ),
            // L2 (ORANGE) - 2 pulses
            Template(
                caller = "demo-ops",
                target = "northwind-labs/billing-worker",
                action = "刪 label",
                title = "刪 issue #27 label triage",
                reason = "Fictional label removal touching workflow rule on 192.0.2.24 (L2 demo request).",
                scan = ScanSummary(hits = mapOf("infra" to 1L), escalated = false),
                risk = RiskLevel.ORANGE,
                ttlMinutes = 45
            ),
            Template(
                caller = "demo-ops",
                target = "acme-widgets/checkout-api",
                action = "改 檔案",
                title = "改 檔案 config/staging.toml",
                reason = "Fictional staging config change referencing RFC 5737 IP 192.0.2.15 (L2 demo request).",
                scan = ScanSummary(hits = mapOf("infra" to 2L, "node_name" to 1L), escalated = false),
                risk = RiskLevel.ORANGE,
                ttlMinutes = 60
            ),
            Template(
                caller = "demo-ci",
                target = "fabrikam-tools/cli-runner",
                action = "改 label",
                title = "改 issue #33 label staging",
                reason = "Fictional release label update for demo-node-02 (L2 demo request).",
                scan = ScanSummary(hits = mapOf("node_name" to 1L), escalated = false),
                risk = RiskLevel.ORANGE,
                ttlMinutes = 45
            ),
            // L3 (RED) - 3 pulses, locked on deck
            Template(
                caller = "demo-release",
                target = "acme-widgets/checkout-api",
                action = "合併 PR",
                title = "合併 PR #42",
                reason = "Fictional high-risk merge with simulated credential hit on 198.51.100.42 (L3 demo request).",
                scan = ScanSummary(hits = mapOf("credential" to 1L), escalated = true),
                risk = RiskLevel.RED,
                ttlMinutes = 30
            ),
            Template(
                caller = "demo-ci",
                target = "northwind-labs/billing-worker",
                action = "改 檔案",
                title = "改 檔案 config/secrets.example",
                reason = "Fictional secret template edit with simulated credential hit on 198.51.100.77 (L3 demo request).",
                scan = ScanSummary(hits = mapOf("credential" to 1L), escalated = true),
                risk = RiskLevel.RED,
                ttlMinutes = 30
            ),
            Template(
                caller = "demo-release",
                target = "northwind-labs/billing-worker",
                action = "合併 PR",
                title = "合併 PR #58",
                reason = "Fictional production worker merge requiring detail-view biometric approval (L3 demo request).",
                scan = ScanSummary(hits = mapOf("credential" to 1L, "infra" to 1L), escalated = true),
                risk = RiskLevel.RED,
                ttlMinutes = 30
            )
        )
    }

    private val seq = AtomicLong(100L)
    private val templateCursor = AtomicInteger(0)

    fun nextDelaySeconds(ratePerHour: Int): Long =
        nextIntervalSeconds(ratePerHour, nextUnitDouble())

    fun nextEvent(now: Instant = clock()): GateEvent {
        // Round-robin across the 9 templates so every 3 cards cycle cleanly through L1/L2/L3.
        val index = (templateCursor.getAndIncrement() and Int.MAX_VALUE) % TEMPLATES.size
        val template = TEMPLATES[index]
        val cursor = seq.incrementAndGet()
        val id = "evt_demo_gen_$cursor"
        return GateEvent(
            id = id,
            cursor = cursor,
            caller = template.caller,
            target = template.target,
            action = template.action,
            title = template.title,
            reason = template.reason,
            payloadRef = "demo://events/$id/body",
            scan = template.scan,
            risk = template.risk,
            expiry = CanonicalPayloads.formatRfc3339UtcSeconds(now.plus(Duration.ofMinutes(template.ttlMinutes))),
            status = EventStatus.PENDING,
            source = EventSource.LOCAL_SIMULATED
        )
    }
}

/**
 * Isolated Demo Mode controller. Never touches real Keystore keys, real profiles, or network.
 */
class DemoSession(
    val transport: DemoTransport = DemoTransport(),
    now: Instant = Instant.now()
) {
    private val keyStore = EphemeralSoftwareKeyStore(
        keySource = DeviceKeySource.DEMO_LOCAL_KEY,
        keyIdPrefix = "demo-key-"
    )
    private val keyInfo = keyStore.enrollNewKey()

    private val _events = DemoFixtures.events(now).toMutableList()
    private val _decisions = mutableListOf<SignedDecisionRequest>()

    val keyId: String get() = keyInfo.keyId
    val pendingEvents: List<GateEvent> get() = _events.toList()
    val recordedDecisions: List<SignedDecisionRequest> get() = _decisions.toList()

    fun addEvent(event: GateEvent) {
        _events.add(0, event)
    }

    fun recordDecision(
        eventId: String,
        decision: DecisionKind,
        ownerPresenceVerified: Boolean
    ): SignedDecisionRequest {
        val decisionId = UUID.randomUUID().toString().lowercase()
        val signedAt = CanonicalPayloads.formatRfc3339UtcSeconds()
        val preimage = CanonicalPayloads.buildDecisionPreimage(
            rpId = DemoFixtures.DEMO_RP_ID,
            deviceId = DemoFixtures.DEMO_DEVICE_ID,
            keyId = keyInfo.keyId,
            decisionId = decisionId,
            eventId = eventId,
            decision = decision,
            signedAt = signedAt
        )
        val sigB64 = Base64.getEncoder().encodeToString(keyStore.sign(preimage))
        val req = SignedDecisionRequest(
            rpId = DemoFixtures.DEMO_RP_ID,
            deviceId = DemoFixtures.DEMO_DEVICE_ID,
            keyId = keyInfo.keyId,
            decisionId = decisionId,
            eventId = eventId,
            decision = decision,
            signedAt = signedAt,
            signatureDerB64 = sigB64,
            ownerPresenceVerified = ownerPresenceVerified,
            simulated = true
        )
        _decisions.add(req)
        _events.removeAll { it.id == eventId }
        return req
    }

    fun clearHistory() {
        _decisions.clear()
    }

    fun clear() {
        _events.clear()
        _decisions.clear()
    }

    fun reset(now: Instant = Instant.now()) {
        _events.clear()
        _events.addAll(DemoFixtures.events(now))
        _decisions.clear()
    }
}

/**
 * Single mode-gated transport/client router guaranteeing zero real HTTP or WebSocket
 * egress while Demo Mode is active. Switching Demo ON -> OFF -> ON routes all calls
 * dynamically through either [demoTransport] or the live transports.
 */
class SentinelSessionRouter(
    private val store: ProfileStore,
    private val liveHttpTransport: HttpTransport,
    private val liveFeedTransport: EventFeedTransport,
    private val keyStoreProvider: KeyStoreProvider,
    val demoTransport: DemoTransport = DemoTransport(),
    private val allowSimulatedKey: Boolean = false,
    private val allowDebugLoopbackHttp: Boolean = false
) {
    fun isDemoActive(): Boolean = store.demoModeEnabled

    fun activeHttpTransport(): HttpTransport =
        if (isDemoActive()) demoTransport else liveHttpTransport

    fun activeFeedTransport(): EventFeedTransport =
        if (isDemoActive()) demoTransport else liveFeedTransport

    fun activeGateClient(): GateClient =
        GateClient(activeHttpTransport(), allowDebugLoopbackHttp = allowDebugLoopbackHttp)

    fun activePairingClient(): PairingClient =
        PairingClient(
            transport = activeHttpTransport(),
            keyStoreProvider = keyStoreProvider,
            allowSimulatedKey = allowSimulatedKey,
            allowDebugLoopbackHttp = allowDebugLoopbackHttp
        )
}
