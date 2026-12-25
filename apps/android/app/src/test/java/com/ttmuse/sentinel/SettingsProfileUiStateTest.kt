package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.ui.SettingsProfileUiState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsProfileUiStateTest {

    private val profileA = EndpointProfile(
        endpoint = "https://gate-a.example.com",
        rpId = "gate-a.example.com",
        deviceId = "android-a",
        keyId = "pk_a"
    )
    private val profileB = EndpointProfile(
        endpoint = "https://gate-b.example.com",
        rpId = "gate-b.example.com",
        deviceId = "android-b",
        keyId = "pk_b"
    )
    private val keyInfoA = DeviceKeyInfo(
        keyId = "pk_a",
        publicKeyX963B64 = "B64_A",
        keySource = DeviceKeySource.STRONGBOX,
        insideSecureHardware = true,
        securityLevelLabel = "StrongBox"
    )
    private val keyInfoB = DeviceKeyInfo(
        keyId = "pk_b",
        publicKeyX963B64 = "B64_B",
        keySource = DeviceKeySource.TEE,
        insideSecureHardware = true,
        securityLevelLabel = "TEE"
    )

    @Test
    fun unpairSuccessClearsActiveRowAndKeyDiagnosticsImmediately() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val inFlight = initial.withUnpairStarted(profileA.endpoint)
        assertTrue(inFlight.isUnpairing(profileA.endpoint))
        assertNull(inFlight.unpairError)

        val done = inFlight.withUnpairSucceeded(
            remainingProfiles = emptyList(),
            newActiveEndpoint = null,
            newKeyInfo = null,
            unpairedEndpoint = profileA.endpoint
        )
        assertTrue(done.isEmpty)
        assertNull(done.activeEndpoint)
        assertNull(done.keyInfo)
        assertFalse(done.isUnpairing(profileA.endpoint))
        assertNull(done.unpairError)
        assertEquals("No hardware device key enrolled yet.", done.formatKeyDiagnostics())
    }

    @Test
    fun unpairSuccessWithRemainingProfileUpdatesActiveEndpointAndKeyInfo() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA, profileB),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val done = initial
            .withUnpairStarted(profileA.endpoint)
            .withUnpairSucceeded(
                remainingProfiles = listOf(profileB),
                newActiveEndpoint = profileB.endpoint,
                newKeyInfo = keyInfoB,
                unpairedEndpoint = profileA.endpoint
            )

        assertEquals(listOf(profileB), done.profiles)
        assertEquals(profileB.endpoint, done.activeEndpoint)
        assertEquals("pk_b", done.keyInfo?.keyId)
        assertTrue(done.formatKeyDiagnostics().contains("Key ID: pk_b"))
        assertFalse(done.isUnpairing(profileA.endpoint))
    }

    @Test
    fun unpairFailureKeepsActiveRowReenablesButtonAndSurfacesRetryableError() {
        val initial = SettingsProfileUiState(
            profiles = listOf(profileA),
            activeEndpoint = profileA.endpoint,
            keyInfo = keyInfoA
        )

        val inFlight = initial.withUnpairStarted(profileA.endpoint)
        assertTrue(inFlight.isUnpairing(profileA.endpoint))

        val errorMsg = "Unpair failed — server did not revoke device (HTTP 500). Local key kept; please retry."
        val failed = inFlight.withUnpairFailed(profileA.endpoint, errorMsg)

        assertEquals(listOf(profileA), failed.profiles)
        assertEquals(profileA.endpoint, failed.activeEndpoint)
        assertEquals(keyInfoA, failed.keyInfo)
        assertFalse("Button must be re-enabled after failure", failed.isUnpairing(profileA.endpoint))
        assertEquals(errorMsg, failed.unpairError)
    }
}
