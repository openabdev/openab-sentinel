package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakePairingTransport : HttpTransport {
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
                        .put("tailnet_identity", "owner@example.com")
                        .put("expires_at", "2026-12-25T07:00:00Z")
                        .toString()
                )
            }
            url.endsWith("/api/v1/pairing/complete") -> {
                completeCalls += 1
                val req = JSONObject(jsonBody)
                lastCompleteBody = req
                HttpResponse(
                    201,
                    JSONObject()
                        .put("device_id", req.getString("device_id"))
                        .put("tailnet_identity", "owner@example.com")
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

    @Test
    fun pairingRoundTripSignsProofOfPossessionAndVerifiesEcho() {
        val transport = FakePairingTransport()
        val keyStore = EphemeralSoftwareKeyStore()
        val client = PairingClient(transport, keyStore)

        val result = client.pair("https://gate.example.com///", deviceName = "Pixel Test")
        assertEquals("https://gate.example.com", result.normalizedEndpoint)
        assertEquals("gate.example.com", result.rpId)
        assertEquals(1, transport.optionsCalls)
        assertEquals(1, transport.completeCalls)
        assertTrue(transport.lastCompleteBody!!.getString("challenge_signature_der_b64").isNotBlank())
    }

    @Test
    fun profileStoreKeysByNormalizedEndpointUrl() {
        val store = ProfileStore(InMemoryPreferencesStore())
        store.saveProfile(
            EndpointProfile(
                endpoint = "https://gate.example.com/?foo=bar#frag",
                rpId = "gate.example.com",
                deviceId = "android-1",
                keyId = "pk_abc"
            )
        )
        val fetched = store.getProfile("https://gate.example.com/")
        assertEquals("https://gate.example.com", fetched?.endpoint)
        assertEquals("pk_abc", fetched?.keyId)
    }
}
