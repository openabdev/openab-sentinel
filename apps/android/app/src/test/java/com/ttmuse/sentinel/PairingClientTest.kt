package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.InMemoryKeyStoreProvider
import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreError
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

private class FakePairingTransport(
    var failCompleteStatus: Int? = null
) : HttpTransport {
    var optionsCalls = 0
    var completeCalls = 0
    var lastCompleteBody: JSONObject? = null

    override fun get(url: String, headers: Map<String, String>): HttpResponse =
        HttpResponse(404, "{}")

    override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        return when {
            url.endsWith("/api/v1/pairing/options") -> {
                optionsCalls += 1
                HttpResponse(
                    200,
                    JSONObject()
                        .put("rp_id", "gate.example.com")
                        .put("rp_name", "Example Gate")
                        .put("challenge", "chal-abc-123")
                        .put("tailnet_identity", "owner.example.test")
                        .put("expires_at", "2026-12-25T07:00:00Z")
                        .toString()
                )
            }
            url.endsWith("/api/v1/pairing/complete") -> {
                completeCalls += 1
                val errStatus = failCompleteStatus
                if (errStatus != null) {
                    return HttpResponse(
                        errStatus,
                        JSONObject()
                            .put("error", JSONObject().put("code", "server_error").put("message", "Rejected"))
                            .toString()
                    )
                }
                val req = JSONObject(jsonBody)
                lastCompleteBody = req
                HttpResponse(
                    201,
                    JSONObject()
                        .put("device_id", req.getString("device_id"))
                        .put("tailnet_identity", "owner.example.test")
                        .put("key_id", req.getString("key_id"))
                        .put("public_key_x963_b64", req.getString("public_key_x963_b64"))
                        .put("enrolled_at", "2026-12-25T06:30:00Z")
                        .put("revoked", false)
                        .toString()
                )
            }
            else -> HttpResponse(404, "{}")
        }
    }

    override fun delete(url: String, headers: Map<String, String>): HttpResponse =
        HttpResponse(200, JSONObject().put("device_id", "android-1").put("revoked", true).toString())
}

class PairingClientTest {

    private fun hardwareProvider() = InMemoryKeyStoreProvider {
        EphemeralSoftwareKeyStore(
            keySource = DeviceKeySource.STRONGBOX,
            simulatedInsideHardware = true
        )
    }

    @Test
    fun pairingRoundTripSignsProofOfPossessionAndVerifiesEcho() {
        val transport = FakePairingTransport()
        val provider = hardwareProvider()
        val client = PairingClient(transport, provider, allowSimulatedKey = false)

        val result = client.pair("https://gate.example.com///", deviceName = "Pixel Test")
        assertEquals("https://gate.example.com", result.normalizedEndpoint)
        assertEquals("gate.example.com", result.rpId)
        assertEquals(1, transport.optionsCalls)
        assertEquals(1, transport.completeCalls)
        assertFalse(transport.lastCompleteBody!!.getBoolean("simulated"))
        assertTrue(transport.lastCompleteBody!!.getString("challenge_signature_der_b64").isNotBlank())
        assertTrue(result.keyAlias.startsWith(KeyAliasPolicy.aliasForEndpoint("https://gate.example.com") + ".pending."))
    }

    @Test
    fun productionPairingFailsClosedOnSoftwareKeyBeforeComplete() {
        val transport = FakePairingTransport()
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(
                keySource = DeviceKeySource.SOFTWARE_TEST,
                simulatedInsideHardware = false
            )
        }
        val client = PairingClient(transport, provider, allowSimulatedKey = false)

        try {
            client.pair("https://gate.example.com", deviceName = "Software Device")
            fail("Expected HardwareKeyRequired")
        } catch (_: KeyStoreError.HardwareKeyRequired) {
            // expected
        }
        assertEquals(1, transport.optionsCalls)
        assertEquals("Must fail closed BEFORE /pairing/complete", 0, transport.completeCalls)
        assertTrue("Candidate key must be cleaned up on rejection", provider.aliasesWithKeys().isEmpty())
    }

    @Test
    fun productionPairingFailsClosedOnUnknownKeyInfoBeforeComplete() {
        val transport = FakePairingTransport()
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(
                keySource = DeviceKeySource.UNKNOWN,
                simulatedInsideHardware = false
            )
        }
        val client = PairingClient(transport, provider, allowSimulatedKey = false)

        try {
            client.pair("https://gate.example.com", deviceName = "Unknown Device")
            fail("Expected HardwareKeyRequired")
        } catch (_: KeyStoreError.HardwareKeyRequired) {
            // expected
        }
        assertEquals(0, transport.completeCalls)
        assertTrue(provider.aliasesWithKeys().isEmpty())
    }

    @Test
    fun debugSimulatedPairingExplicitlySendsSimulatedTrue() {
        val transport = FakePairingTransport()
        val provider = InMemoryKeyStoreProvider {
            EphemeralSoftwareKeyStore(
                keySource = DeviceKeySource.SOFTWARE_TEST,
                simulatedInsideHardware = false
            )
        }
        val client = PairingClient(transport, provider, allowSimulatedKey = true)

        val result = client.pair("https://gate.example.com", deviceName = "Debug Emu", simulated = true)
        assertEquals(1, transport.completeCalls)
        assertTrue(transport.lastCompleteBody!!.getBoolean("simulated"))
        assertNotNull(result.profile.deviceId)
    }

    @Test
    fun productionPairingRejectsSimulatedFlag() {
        val transport = FakePairingTransport()
        val client = PairingClient(transport, hardwareProvider(), allowSimulatedKey = false)

        try {
            client.pair("https://gate.example.com", simulated = true)
            fail("Expected IllegalStateException")
        } catch (_: IllegalStateException) {
            // expected
        }
        assertEquals(0, transport.optionsCalls)
        assertEquals(0, transport.completeCalls)
    }

    @Test
    fun perEndpointKeyAliasesIsolatePairUnpairAndFailedRePair() {
        val transport = FakePairingTransport()
        val provider = hardwareProvider()
        val client = PairingClient(transport, provider, allowSimulatedKey = false)

        val endpointA = "https://gate-a.example.com"
        val endpointB = "https://gate-b.example.com"
        assertNotEquals(
            KeyAliasPolicy.aliasForEndpoint(endpointA),
            KeyAliasPolicy.aliasForEndpoint(endpointB)
        )

        // Pair A, then pair B: B must not invalidate A.
        val pairA = client.pair(endpointA)
        val pairB = client.pair(endpointB)
        assertNotEquals(pairA.keyAlias, pairB.keyAlias)
        assertNotNull(provider.forAlias(pairA.keyAlias).peekExistingKeyInfo())
        assertNotNull(provider.forAlias(pairB.keyAlias).peekExistingKeyInfo())

        // Failed re-pair of A must keep A's previous working key intact and clean up candidate alias.
        transport.failCompleteStatus = 500
        try {
            client.pair(endpointA)
            fail("Expected GateHttpException")
        } catch (_: Exception) {
            // expected
        }
        assertEquals(
            "Only original A and B aliases should remain after failed re-pair",
            setOf(pairA.keyAlias, pairB.keyAlias),
            provider.aliasesWithKeys()
        )
        assertEquals(pairA.keyInfo.keyId, provider.forAlias(pairA.keyAlias).loadExistingKeyInfo().keyId)
        assertTrue(provider.forAlias(pairA.keyAlias).sign("still-working".toByteArray()).isNotEmpty())

        // Unpair A must delete only A's alias; B remains valid.
        provider.forAlias(pairA.keyAlias).deleteKey()
        assertNull(provider.forAlias(pairA.keyAlias).peekExistingKeyInfo())
        assertEquals(pairB.keyInfo.keyId, provider.forAlias(pairB.keyAlias).loadExistingKeyInfo().keyId)
        assertTrue(provider.forAlias(pairB.keyAlias).sign("b-still-working".toByteArray()).isNotEmpty())
    }

    @Test
    fun profileStoreKeysByNormalizedEndpointUrlAndPersistsKeyAlias() {
        val store = ProfileStore(InMemoryPreferencesStore())
        store.saveProfile(
            EndpointProfile(
                endpoint = "https://gate.example.com/?foo=bar#frag",
                rpId = "gate.example.com",
                deviceId = "android-1",
                keyId = "pk_abc",
                keyAlias = "com.ttmuse.sentinel.device-signing-key.v2.test.pending.01"
            )
        )
        val fetched = store.getProfile("https://gate.example.com/")
        assertEquals("https://gate.example.com", fetched?.endpoint)
        assertEquals("pk_abc", fetched?.keyId)
        assertEquals("com.ttmuse.sentinel.device-signing-key.v2.test.pending.01", fetched?.keyAlias)
    }
}
