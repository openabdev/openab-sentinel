package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.demo.DemoEventGenerator
import com.ttmuse.sentinel.demo.DemoFixtures
import com.ttmuse.sentinel.demo.DemoNotifier
import com.ttmuse.sentinel.demo.DemoNetworkDisabledException
import com.ttmuse.sentinel.demo.DemoSession
import com.ttmuse.sentinel.demo.DemoTransport
import com.ttmuse.sentinel.demo.SentinelSessionRouter
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.EventFeedTransport
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import okio.ByteString
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private class CountingHttpTransport : HttpTransport {
    var calls = 0
    override fun get(url: String, headers: Map<String, String>): HttpResponse {
        calls += 1
        return HttpResponse(200, "[]")
    }
    override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        calls += 1
        return HttpResponse(200, "{}")
    }
    override fun delete(url: String, headers: Map<String, String>): HttpResponse {
        calls += 1
        return HttpResponse(200, "{}")
    }
}

private class FakeWebSocket : WebSocket {
    override fun request() = throw UnsupportedOperationException()
    override fun queueSize(): Long = 0L
    override fun send(text: String): Boolean = true
    override fun send(bytes: ByteString): Boolean = true
    override fun close(code: Int, reason: String?): Boolean = true
    override fun cancel() {}
}

private class CountingFeedTransport : EventFeedTransport {
    var wsCalls = 0
    override fun openWebSocket(url: String, listener: WebSocketListener): WebSocket {
        wsCalls += 1
        return FakeWebSocket()
    }
}

class DemoModeTest {

    @Test
    fun demoFixturesMatchFourCanonicalEvents() {
        val events = DemoFixtures.events()
        assertEquals(4, events.size)
        assertEquals(RiskLevel.NONE, events[0].risk)
        assertEquals(RiskLevel.ORANGE, events[1].risk)
        assertEquals(RiskLevel.RED, events[2].risk)
        assertFalse("Red demo card must not allow swipe approve", events[2].canSwipeApprove)
        assertEquals(RiskLevel.NONE, events[3].risk)
        val banned = listOf("調整設定", "更新資源", "執行操作", "修改設定", "一般操作", "其他操作", "未知操作")
        val allowedVerbs = listOf("開", "改", "刪", "合併")
        for (event in events) {
            assertFalse("Action '${event.action}' must not be vague", banned.any { event.action.contains(it) })
            val firstWord = event.action.trim().split(" ").firstOrNull() ?: ""
            assertTrue("Action '${event.action}' must start with allowed verb", allowedVerbs.contains(firstWord))
        }
    }

    @Test
    fun demoDecisionsStayLocalWithZeroNetworkCalls() {
        val transport = DemoTransport()
        val session = DemoSession(transport = transport)

        val d1 = session.recordDecision("evt_demo_001", DecisionKind.APPROVE, ownerPresenceVerified = false)
        assertTrue(d1.simulated)
        assertEquals("demo.local", d1.rpId)
        assertEquals("demo-device-local", d1.deviceId)
        assertTrue(d1.keyId.startsWith("demo-key-"))
        assertEquals(3, session.pendingEvents.size)
        assertEquals(1, session.recordedDecisions.size)
        assertEquals(0, transport.attemptCount)

        session.reset()
        assertEquals(4, session.pendingEvents.size)
        assertEquals(0, session.recordedDecisions.size)
        assertEquals(0, transport.attemptCount)
    }

    @Test
    fun demoTransportAlwaysBlocksEgress() {
        val transport = DemoTransport()
        try {
            transport.get("https://example.com/.well-known/sentinel-gate")
            fail("Expected DemoNetworkDisabledException")
        } catch (_: DemoNetworkDisabledException) {
            assertEquals(1, transport.attemptCount)
        }
    }

    @Test
    fun demoModeOnOffOnEnforcesZeroEgressAcrossHttpAndWebSocket() {
        val realPrefs = InMemoryPreferencesStore()
        val demoPrefs = InMemoryPreferencesStore()
        val store = ProfileStore(prefs = realPrefs, demoPrefs = demoPrefs)
        val liveHttp = CountingHttpTransport()
        val liveFeed = CountingFeedTransport()
        val demoTransport = DemoTransport()
        val router = SentinelSessionRouter(
            store = store,
            liveHttpTransport = liveHttp,
            liveFeedTransport = liveFeed,
            keyStoreProvider = InMemoryKeyStoreProvider(),
            demoTransport = demoTransport
        )

        // Phase 1: Demo ON -> HTTP, pairing, and WebSocket ALL blocked by DemoTransport.
        store.demoModeEnabled = true
        assertTrue("Demo flag must persist in isolated demoPrefs", demoPrefs.getBoolean("demo_mode_enabled", false))
        assertFalse("Real prefs must not store demo flag", realPrefs.getBoolean("demo_mode_enabled", false))

        try {
            router.activeGateClient().listEvents("https://gate.example.com")
            fail("Expected DemoNetworkDisabledException for listEvents")
        } catch (_: DemoNetworkDisabledException) {}
        assertEquals(1, demoTransport.attemptCount)

        try {
            router.activePairingClient().pair("https://gate.example.com")
            fail("Expected DemoNetworkDisabledException for pair")
        } catch (_: DemoNetworkDisabledException) {}
        assertEquals(2, demoTransport.attemptCount)

        try {
            router.activeFeedTransport().openWebSocket("wss://gate.example.com/api/v1/events/stream", object : WebSocketListener() {})
            fail("Expected DemoNetworkDisabledException for openWebSocket")
        } catch (_: DemoNetworkDisabledException) {}
        assertEquals(3, demoTransport.attemptCount)
        assertEquals(0, liveHttp.calls)
        assertEquals(0, liveFeed.wsCalls)

        // Phase 2: Demo OFF -> live HTTP and WS reachable; DemoTransport count unchanged.
        store.demoModeEnabled = false
        router.activeGateClient().listEvents("https://gate.example.com")
        router.activeFeedTransport().openWebSocket("wss://gate.example.com/api/v1/events/stream", object : WebSocketListener() {})
        assertEquals(1, liveHttp.calls)
        assertEquals(1, liveFeed.wsCalls)
        assertEquals(3, demoTransport.attemptCount)

        // Phase 3: Demo ON again -> zero real egress restored immediately.
        store.demoModeEnabled = true
        try {
            router.activeGateClient().listEvents("https://gate.example.com")
            fail("Expected DemoNetworkDisabledException after toggling Demo back ON")
        } catch (_: DemoNetworkDisabledException) {}
        try {
            router.activeFeedTransport().openWebSocket("wss://gate.example.com/api/v1/events/stream", object : WebSocketListener() {})
            fail("Expected DemoNetworkDisabledException for WS after toggling Demo back ON")
        } catch (_: DemoNetworkDisabledException) {}
        assertEquals(5, demoTransport.attemptCount)
        assertEquals(1, liveHttp.calls)
        assertEquals(1, liveFeed.wsCalls)
    }

    @Test
    fun demoRateClampingAndRandomizedIntervalBounds() {
        assertEquals(1, DemoEventGenerator.clampRatePerHour(0))
        assertEquals(1, DemoEventGenerator.clampRatePerHour(-5))
        assertEquals(20, DemoEventGenerator.clampRatePerHour(21))
        assertEquals(20, DemoEventGenerator.clampRatePerHour(999))
        assertEquals(6, DemoEventGenerator.clampRatePerHour(6))

        // At 1/hr: mean = 3600s, range = 1800s..5400s
        assertEquals(1800L, DemoEventGenerator.nextIntervalSeconds(1, 0.0))
        assertEquals(3600L, DemoEventGenerator.nextIntervalSeconds(1, 0.5))
        assertEquals(5400L, DemoEventGenerator.nextIntervalSeconds(1, 1.0))

        // At 20/hr: mean = 180s, range = 90s..270s
        assertEquals(90L, DemoEventGenerator.nextIntervalSeconds(20, 0.0))
        assertEquals(180L, DemoEventGenerator.nextIntervalSeconds(20, 0.5))
        assertEquals(270L, DemoEventGenerator.nextIntervalSeconds(20, 1.0))

        // ProfileStore persists and clamps demoRatePerHour in demoPrefs only
        val realPrefs = InMemoryPreferencesStore()
        val demoPrefs = InMemoryPreferencesStore()
        val store = ProfileStore(prefs = realPrefs, demoPrefs = demoPrefs)
        assertEquals(6, store.demoRatePerHour)
        store.demoRatePerHour = 99
        assertEquals(20, store.demoRatePerHour)
        store.demoRatePerHour = 0
        assertEquals(1, store.demoRatePerHour)
        assertEquals(1, demoPrefs.getInt("demo_rate_per_hour", -1))
        assertEquals(-1, realPrefs.getInt("demo_rate_per_hour", -1))
    }

    @Test
    fun generatedDemoEventsCoverAllThreeTiersWithFictionalReposAndClosedGrammar() {
        val generator = DemoEventGenerator(nextUnitDouble = { 0.5 })
        val generated = (1..9).map { generator.nextEvent() }

        val risks = generated.map { it.risk }.toSet()
        assertEquals(setOf(RiskLevel.NONE, RiskLevel.ORANGE, RiskLevel.RED), risks)

        val allEvents = DemoFixtures.events() + generated
        for (evt in allEvents) {
            assertTrue("Event ID must start with evt_demo_: ${evt.id}", evt.id.startsWith("evt_demo_"))
            assertTrue(
                "Target must be fictional repo: ${evt.target}",
                evt.target == DemoFixtures.DEMO_REPOSITORY || evt.target in DemoFixtures.FICTIONAL_REPOS
            )
            val actionVerb = evt.action.split(" ").first()
            assertTrue("Action must use closed 4-verb grammar: ${evt.action}", actionVerb in DemoFixtures.ALLOWED_VERBS)
            for (banned in DemoFixtures.BANNED_VAGUE_TITLES) {
                assertFalse("Banned vague action found: ${evt.action}", evt.action.contains(banned))
                assertFalse("Banned vague title found: ${evt.title}", evt.title.contains(banned))
            }
            if (evt.risk == RiskLevel.RED) {
                assertFalse("Red card must lock swipe approve: ${evt.id}", evt.canSwipeApprove)
            }
        }
    }

    @Test
    fun clearingDemoSessionRemovesAllCardsAndUsesZeroNetworkCalls() {
        val transport = DemoTransport()
        val session = DemoSession(transport = transport)
        val generator = DemoEventGenerator(nextUnitDouble = { 0.25 })
        session.addEvent(generator.nextEvent())
        assertEquals(5, session.pendingEvents.size)

        session.clear()
        assertTrue("Disabling Demo mode must remove all demo cards", session.pendingEvents.isEmpty())
        assertTrue(session.recordedDecisions.isEmpty())
        assertEquals(0, transport.attemptCount)
    }

    @Test
    fun vibrationTierMappingProducesOneTwoThreePulsesAndRespectsSilent() {
        val l1 = DemoNotifier.patternFor(RiskLevel.NONE)
        val l2 = DemoNotifier.patternFor(RiskLevel.ORANGE)
        val l3 = DemoNotifier.patternFor(RiskLevel.RED)

        assertEquals(1, l1.tier)
        assertEquals(1, l1.pulseCount)
        assertEquals(2, l2.tier)
        assertEquals(2, l2.pulseCount)
        assertEquals(3, l3.tier)
        assertEquals(3, l3.pulseCount)

        assertTrue(DemoNotifier.shouldVibrate(android.media.AudioManager.RINGER_MODE_NORMAL, android.media.AudioManager.MODE_NORMAL))
        assertTrue(DemoNotifier.shouldVibrate(android.media.AudioManager.RINGER_MODE_VIBRATE, android.media.AudioManager.MODE_NORMAL))
        assertFalse(DemoNotifier.shouldVibrate(android.media.AudioManager.RINGER_MODE_SILENT, android.media.AudioManager.MODE_NORMAL))
        assertFalse(DemoNotifier.shouldVibrate(android.media.AudioManager.RINGER_MODE_NORMAL, android.media.AudioManager.MODE_IN_CALL))
        assertFalse(DemoNotifier.shouldVibrate(android.media.AudioManager.RINGER_MODE_NORMAL, android.media.AudioManager.MODE_IN_COMMUNICATION))
    }

    @Test
    fun avgMinutesPerRequestMatchesIosRoundingForAllSupportedRates() {
        val expected = mapOf(
            1 to 60,
            2 to 30,
            3 to 20,
            4 to 15,
            5 to 12,
            6 to 10,
            7 to 9,
            8 to 8,
            9 to 7,
            10 to 6,
            11 to 5,
            12 to 5,
            13 to 5,
            14 to 4,
            15 to 4,
            16 to 4,
            17 to 4,
            18 to 3,
            19 to 3,
            20 to 3
        )
        for (rate in 1..20) {
            assertEquals(
                "Mismatch for rate=$rate/hr",
                expected.getValue(rate),
                DemoEventGenerator.avgMinutesPerRequest(rate)
            )
        }
        // Out-of-range inputs are clamped to 1..20
        assertEquals(60, DemoEventGenerator.avgMinutesPerRequest(0))
        assertEquals(3, DemoEventGenerator.avgMinutesPerRequest(99))
    }
}
