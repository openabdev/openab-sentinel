package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.ConnectionIndicatorTone
import com.ttmuse.sentinel.model.ConnectionPhase
import com.ttmuse.sentinel.model.ConnectionStatusFormatter
import com.ttmuse.sentinel.model.ConnectionStatusSnapshot
import com.ttmuse.sentinel.model.ConnectionTransportMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ConnectionStatusTest {

    @Test
    fun `present maps all connection phases to expected tones and labels`() {
        val connected = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.CONNECTED,
                transportMode = ConnectionTransportMode.WEBSOCKET,
                endpointUrl = "https://gate-a.example.test",
                lastConnectedAtMillis = 1_700_000_000_000L
            )
        )
        assertEquals(ConnectionIndicatorTone.GREEN, connected.tone)
        assertEquals("#22C55E", connected.colorHex)
        assertEquals("Connected", connected.statusLabel)
        assertEquals("gate-a.example.test", connected.endpointShortLabel)
        assertEquals("gate-a.example.test · Connected", connected.chipText)
        assertEquals("WebSocket", connected.transportLabel)
        assertEquals("https://gate-a.example.test", connected.endpointDisplayUrl)
        assertNull(connected.lastErrorText)

        val connecting = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.CONNECTING,
                transportMode = ConnectionTransportMode.WEBSOCKET,
                endpointUrl = "https://gate-a.example.test"
            )
        )
        assertEquals(ConnectionIndicatorTone.AMBER, connecting.tone)
        assertEquals("Connecting…", connecting.statusLabel)
        assertEquals("Never", connecting.lastConnectedText)

        val reconnecting = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.RECONNECTING,
                transportMode = ConnectionTransportMode.WEBSOCKET,
                endpointUrl = "https://gate-b.example.test",
                lastError = "closed 1006"
            )
        )
        assertEquals(ConnectionIndicatorTone.AMBER, reconnecting.tone)
        assertEquals("Reconnecting…", reconnecting.statusLabel)
        assertEquals("gate-b.example.test", reconnecting.endpointShortLabel)
        assertEquals("closed 1006", reconnecting.lastErrorText)

        val disconnected = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.DISCONNECTED,
                transportMode = ConnectionTransportMode.APNS,
                endpointUrl = "https://gate-b.example.test",
                lastError = "APNs denied"
            )
        )
        assertEquals(ConnectionIndicatorTone.RED, disconnected.tone)
        assertEquals("Disconnected", disconnected.statusLabel)
        assertEquals("APNs", disconnected.transportLabel)
        assertEquals("APNs denied", disconnected.lastErrorText)

        val noProfile = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.NO_PROFILE,
                transportMode = ConnectionTransportMode.WEBSOCKET
            )
        )
        assertEquals(ConnectionIndicatorTone.GREY, noProfile.tone)
        assertEquals("No profile", noProfile.statusLabel)
        assertEquals("Not paired", noProfile.chipText)
        assertEquals("None", noProfile.endpointDisplayUrl)

        val demo = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = ConnectionPhase.DEMO,
                transportMode = ConnectionTransportMode.DEMO
            )
        )
        assertEquals(ConnectionIndicatorTone.GREY, demo.tone)
        assertEquals("Demo (Offline)", demo.statusLabel)
        assertEquals("Demo (Offline)", demo.chipText)
        assertEquals("Demo", demo.transportLabel)
        assertEquals("Demo (local only)", demo.endpointDisplayUrl)
    }

    @Test
    fun `shortEndpointLabel formats hosts ports paths and fallbacks`() {
        assertEquals(
            "gate-a.example.test",
            ConnectionStatusFormatter.shortEndpointLabel("https://gate-a.example.test/api/v1?x=1")
        )
        assertEquals(
            "gate-a.example.test",
            ConnectionStatusFormatter.shortEndpointLabel("https://gate-a.example.test:443/")
        )
        assertEquals(
            "gate-b.example.test:8443",
            ConnectionStatusFormatter.shortEndpointLabel("https://gate-b.example.test:8443/events")
        )
        assertEquals(
            "primary-gate",
            ConnectionStatusFormatter.shortEndpointLabel(null, profileLabel = "primary-gate")
        )
        assertEquals(
            "Not paired",
            ConnectionStatusFormatter.shortEndpointLabel("   ", profileLabel = "  ")
        )
        val longHost = "very-long-subdomain-name-for-testing.example.test"
        val shortened = ConnectionStatusFormatter.shortEndpointLabel("https://$longHost")
        assertTrue(shortened.endsWith("…"))
        assertTrue(shortened.length <= 26)
    }

    @Test
    fun `formatTimestamp returns Never for null or non-positive values`() {
        assertEquals("Never", ConnectionStatusFormatter.formatTimestamp(null))
        assertEquals("Never", ConnectionStatusFormatter.formatTimestamp(0L))
        assertEquals("Never", ConnectionStatusFormatter.formatTimestamp(-10L))
    }
}
