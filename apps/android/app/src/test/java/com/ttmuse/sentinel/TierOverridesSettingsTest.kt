package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridesResponse
import com.ttmuse.sentinel.model.UpdateTierOverrideRequest
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import com.ttmuse.sentinel.ui.TierOverridesUiState
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TierOverridesSettingsTest {
    private class FakeTransport(
        private val getHandler: (String, Map<String, String>) -> HttpResponse,
        private val putHandler: (String, String, Map<String, String>) -> HttpResponse
    ) : HttpTransport {
        var lastPutUrl: String? = null
        var lastPutBody: String? = null
        var lastPutHeaders: Map<String, String> = emptyMap()

        override fun get(url: String, headers: Map<String, String>): HttpResponse = getHandler(url, headers)
        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse = error("unused")
        override fun putJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            lastPutUrl = url
            lastPutBody = jsonBody
            lastPutHeaders = headers
            return putHandler(url, jsonBody, headers)
        }
        override fun delete(url: String, headers: Map<String, String>): HttpResponse = error("unused")
    }

    private class FakeAuthenticator(
        private val available: Boolean = true,
        private val promptResult: BiometricGateResult = BiometricGateResult.Allowed(true, "Fingerprint")
    ) : BiometricAuthenticator {
        var promptCalls = 0
        override fun isAvailable(): Pair<Boolean, String?> = available to if (available) null else "Unavailable"
        override suspend fun prompt(title: String, subtitle: String): BiometricGateResult {
            promptCalls += 1
            return promptResult
        }
    }

    private val sampleResponseJson = """
        {
          "schema_version": "tier_overrides_v1",
          "policy_generation": 7,
          "categories": [
            {"category": "merge", "effective_tier": "orange", "seeded_default": "orange", "overridden": false},
            {"category": "delete", "effective_tier": "red", "seeded_default": "red", "overridden": false},
            {"category": "comment", "effective_tier": "orange", "seeded_default": "green", "overridden": true}
          ],
          "effective": {"merge": "orange", "delete": "red", "comment": "orange"},
          "seeded_defaults": {"merge": "orange", "delete": "red", "comment": "green"},
          "broadcast_push_count": 2
        }
    """.trimIndent()

    @Test
    fun downgradeDetectionCoversAllPairs() {
        assertTrue(TierOverrideLevel.RED.isDowngradeTo(TierOverrideLevel.ORANGE))
        assertTrue(TierOverrideLevel.RED.isDowngradeTo(TierOverrideLevel.GREEN))
        assertTrue(TierOverrideLevel.ORANGE.isDowngradeTo(TierOverrideLevel.GREEN))

        assertFalse(TierOverrideLevel.GREEN.isDowngradeTo(TierOverrideLevel.ORANGE))
        assertFalse(TierOverrideLevel.GREEN.isDowngradeTo(TierOverrideLevel.RED))
        assertFalse(TierOverrideLevel.ORANGE.isDowngradeTo(TierOverrideLevel.RED))
        assertFalse(TierOverrideLevel.ORANGE.isDowngradeTo(TierOverrideLevel.ORANGE))
    }

    @Test
    fun biometricGatePromptsOnDowngradeAndBypassesOnUpgrade() = runBlocking {
        val auth = FakeAuthenticator()
        val gate = BiometricPolicyGate(auth)

        val upgrade = gate.authorizeTierChange("comment", TierOverrideLevel.GREEN, TierOverrideLevel.ORANGE)
        assertTrue(upgrade is BiometricGateResult.Allowed && !upgrade.verified)
        assertEquals(0, auth.promptCalls)

        val downgrade = gate.authorizeTierChange("merge", TierOverrideLevel.ORANGE, TierOverrideLevel.GREEN)
        assertTrue(downgrade is BiometricGateResult.Allowed && downgrade.verified)
        assertEquals(1, auth.promptCalls)
    }

    @Test
    fun biometricGateFailsClosedWhenUnavailableOrCancelledOnDowngrade() = runBlocking {
        val unavailableGate = BiometricPolicyGate(FakeAuthenticator(available = false))
        val res1 = unavailableGate.authorizeTierChange("delete", TierOverrideLevel.RED, TierOverrideLevel.ORANGE)
        assertTrue(res1 is BiometricGateResult.Denied && res1.unavailable)

        val cancelledGate = BiometricPolicyGate(
            FakeAuthenticator(available = true, promptResult = BiometricGateResult.Denied("User cancelled"))
        )
        val res2 = cancelledGate.authorizeTierChange("delete", TierOverrideLevel.RED, TierOverrideLevel.GREEN)
        assertTrue(res2 is BiometricGateResult.Denied && !res2.unavailable)
    }

    @Test
    fun canonicalPreimageMatchesServerContract() {
        val preimage = String(
            CanonicalPayloads.buildTierOverridePreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                keyId = "pk_abc",
                changeId = "chg-1",
                category = "merge",
                target = "red",
                signedAt = "2026-12-28T18:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-tier-override-v1\ngate.example.test\ndev-1\npk_abc\nchg-1\nmerge\nred\n2026-12-28T18:00:00Z\n",
            preimage
        )
    }

    @Test
    fun gateClientFetchesAndUpdatesTierOverridesAndUiStateDetectsResetDowngrade() {
        val transport = FakeTransport(
            getHandler = { url, _ ->
                assertTrue(url.endsWith("/api/v1/tier-overrides"))
                HttpResponse(200, sampleResponseJson)
            },
            putHandler = { url, _, _ ->
                assertTrue(url.endsWith("/api/v1/tier-overrides"))
                HttpResponse(200, sampleResponseJson)
            }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val fetched = client.getTierOverrides("http://127.0.0.1:8443")
        assertEquals("tier_overrides_v1", fetched.schemaVersion)
        assertEquals(7L, fetched.policyGeneration)
        assertEquals(3, fetched.categories.size)
        assertEquals(2, fetched.broadcastPushCount)

        val ui = TierOverridesUiState(response = fetched)
        assertTrue(ui.isDowngrade("merge", TierOverrideLevel.GREEN))
        assertFalse(ui.isDowngrade("merge", TierOverrideLevel.RED))
        assertTrue(ui.isResetDowngrade("comment"))
        assertFalse(ui.isResetDowngrade("merge"))

        val req = UpdateTierOverrideRequest(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_abc",
            changeId = "chg-2",
            category = "merge",
            tier = TierOverrideLevel.RED,
            resetToDefault = false,
            signedAt = "2026-12-28T18:00:00Z",
            signatureDerB64 = "AAAA"
        )
        val updated = client.updateTierOverride("http://127.0.0.1:8443", req, bearerToken = "tok-1")
        assertEquals(7L, updated.policyGeneration)
        assertEquals("Bearer tok-1", transport.lastPutHeaders["Authorization"])
        val sentJson = JSONObject(transport.lastPutBody!!)
        assertEquals("merge", sentJson.getString("category"))
        assertEquals("red", sentJson.getString("tier"))
        assertFalse(sentJson.getBoolean("reset_to_default"))
    }

    @Test
    fun gateClientThrowsStructuredErrorOnBiometricStepUpRejection() {
        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            putHandler = { _, _, _ ->
                HttpResponse(
                    403,
                    """{"error":{"code":"biometric_step_up_required","message":"step-up required"}}"""
                )
            }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val req = UpdateTierOverrideRequest(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_abc",
            changeId = "chg-3",
            category = "merge",
            tier = TierOverrideLevel.GREEN,
            resetToDefault = false,
            signedAt = "2026-12-28T18:00:00Z",
            signatureDerB64 = "AAAA"
        )
        try {
            client.updateTierOverride("http://127.0.0.1:8443", req)
            fail("expected GateHttpException")
        } catch (ex: GateHttpException) {
            assertEquals(403, ex.statusCode)
            assertEquals("biometric_step_up_required", ex.errorCode)
        }
    }
}
