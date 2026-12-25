package com.ttmuse.sentinel

import com.ttmuse.sentinel.demo.DemoFixtures
import com.ttmuse.sentinel.demo.DemoNetworkDisabledException
import com.ttmuse.sentinel.demo.DemoSession
import com.ttmuse.sentinel.demo.DemoTransport
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.RiskLevel
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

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
}
