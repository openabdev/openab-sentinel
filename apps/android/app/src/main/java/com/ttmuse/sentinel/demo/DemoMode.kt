package com.ttmuse.sentinel.demo

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.crypto.KeyStoreProvider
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
 * Fictional, local-only sample data matching iOS Demo Mode (#149).
 * Contains ONLY placeholder names (`demo-org/demo-repo`) and RFC 5737 documentation IPs.
 */
object DemoFixtures {
    const val DEMO_RP_ID = "demo.local"
    const val DEMO_DEVICE_ID = "demo-device-local"
    const val DEMO_REPOSITORY = "demo-org/demo-repo"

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
            title = "Rotate placeholder token fixture (locked)",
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
            title = "Track quarterly demo checklist",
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
