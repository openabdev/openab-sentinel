package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.ConnectionIndicatorTone
import com.ttmuse.sentinel.model.ConnectionPhase
import com.ttmuse.sentinel.model.ConnectionStatusFormatter
import com.ttmuse.sentinel.model.ConnectionStatusSnapshot
import com.ttmuse.sentinel.model.ConnectionTransportMode
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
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

    @Test
    fun `resolvePhase blocks green WS when device key is missing`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = false,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = true,
            wsConnecting = false,
            wsHasConnectedInSession = true
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("Device key missing — re-pair required", resolved.lastError)
        val presented = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = resolved.phase,
                transportMode = ConnectionTransportMode.WEBSOCKET,
                endpointUrl = "https://gate-a.example.test",
                lastError = resolved.lastError
            )
        )
        assertEquals(ConnectionIndicatorTone.RED, presented.tone)
    }

    @Test
    fun `resolvePhase blocks green WS when transport is not bound to active endpoint`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = false,
            wsConnected = true,
            wsConnecting = false,
            wsHasConnectedInSession = true
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("Transport endpoint mismatch", resolved.lastError)
    }

    @Test
    fun `resolvePhase returns disconnected with retrying detail when WS retries are exhausted`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = true,
            wsDisconnectDetail = "HTTP 502 Bad Gateway"
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("HTTP 502 Bad Gateway — Retrying automatically…", resolved.lastError)

        val noDetail = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = true,
            wsDisconnectDetail = null
        )
        assertEquals(ConnectionPhase.DISCONNECTED, noDetail.phase)
        assertEquals("Connection failed — Retrying automatically…", noDetail.lastError)
    }

    @Test
    fun `resolvePhase reports auth failure without retrying message`() {
        val withDetail = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = true,
            wsAuthFailed = true,
            wsDisconnectDetail = "HTTP 401 Unauthorized"
        )
        assertEquals(ConnectionPhase.DISCONNECTED, withDetail.phase)
        assertEquals("HTTP 401 Unauthorized — Re-pair required", withDetail.lastError)

        val noDetail = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = true,
            wsAuthFailed = true,
            wsDisconnectDetail = null
        )
        assertEquals(ConnectionPhase.DISCONNECTED, noDetail.phase)
        assertEquals("Authentication failed — re-pair required", noDetail.lastError)
    }

    @Test
    fun `resolvePhase returns disconnected on first-connection failure when not retrying`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = false,
            wsDisconnectDetail = "ConnectException"
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("ConnectException", resolved.lastError)
    }

    @Test
    fun `resolvePhase reports APNs unavailable on Android instead of fabricated green`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.APNS,
            transportBoundToActiveEndpoint = true,
            wsConnected = true
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("APNs unavailable on this platform", resolved.lastError)
    }

    @Test
    fun `pairing rejected 403 clears connecting state and lands on NO_PROFILE indicator`() {
        val prefs = InMemoryPreferencesStore()
        val store = ProfileStore(prefs)
        val endpoint = "https://gate-a.example.test"
        store.saveProfile(
            EndpointProfile(
                endpoint = endpoint,
                rpId = "gate-a.example.test",
                rpName = "Gate A",
                deviceId = "dev-1",
                keyId = "key-1",
                keyAlias = "alias-1"
            )
        )
        store.activeEndpoint = endpoint

        // Step 1: onFailure(403) invokes onDisconnectDetail then onStateChange(false) first,
        // which leaves wsConnecting = true and paints the indicator amber (reconnecting).
        val midFailure = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = store.getActiveProfile()?.isPaired == true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = true,
            wsConnected = false,
            wsConnecting = true,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = false,
            wsDisconnectDetail = "HTTP 403 Forbidden"
        )
        assertEquals(ConnectionPhase.RECONNECTING, midFailure.phase)
        assertEquals(
            ConnectionIndicatorTone.AMBER,
            ConnectionStatusFormatter.present(
                ConnectionStatusSnapshot(
                    phase = midFailure.phase,
                    transportMode = ConnectionTransportMode.WEBSOCKET,
                    endpointUrl = endpoint,
                    lastError = midFailure.lastError
                )
            ).tone
        )

        // Step 2: onPairingRejected clears wsConnecting/transport binding and clears pairing creds
        // while keeping the endpoint URL saved for one-tap re-pairing.
        val cleared = store.clearPairingKeepEndpoint(endpoint)
        assertNotNull(cleared)
        assertFalse(store.getActiveProfile()?.isPaired == true)

        val afterRejection = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = store.getActiveProfile()?.isPaired == true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = false,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = false,
            wsDisconnectDetail = "HTTP 403 Forbidden"
        )
        assertEquals(ConnectionPhase.NO_PROFILE, afterRejection.phase)
        val presented = ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase = afterRejection.phase,
                transportMode = ConnectionTransportMode.WEBSOCKET,
                endpointUrl = endpoint,
                lastError = afterRejection.lastError
            )
        )
        assertEquals(ConnectionIndicatorTone.GREY, presented.tone)
        assertEquals("Not paired", presented.chipText)
    }

    @Test
    fun `pairing rejected flags never resolve to connecting or connected even if still paired`() {
        val resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode = false,
            isPaired = true,
            keyPresent = true,
            transportMode = ConnectionTransportMode.WEBSOCKET,
            transportBoundToActiveEndpoint = false,
            wsConnected = false,
            wsConnecting = false,
            wsHasConnectedInSession = false,
            wsReconnectExhausted = false,
            wsDisconnectDetail = "HTTP 403 Forbidden"
        )
        assertEquals(ConnectionPhase.DISCONNECTED, resolved.phase)
        assertEquals("HTTP 403 Forbidden", resolved.lastError)
    }
}
