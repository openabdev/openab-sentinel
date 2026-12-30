package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.auth.TierOverrideMutationCoordinator
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.model.TierOverrideEntry
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridesResponse
import com.ttmuse.sentinel.net.GateClient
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
import java.io.File

class TierOverridesSettingsTest {
    private class FakeTransport(
        private val getHandler: (String, Map<String, String>) -> HttpResponse,
        private val postHandler: (String, String, Map<String, String>) -> HttpResponse = { url, _, _ ->
            error("unexpected POST to $url")
        },
        private val putHandler: (String, String, Map<String, String>) -> HttpResponse
    ) : HttpTransport {
        val postUrls = mutableListOf<String>()
        var lastPutUrl: String? = null
        var lastPutBody: String? = null
        var lastPutHeaders: Map<String, String> = emptyMap()
        var putCount: Int = 0

        override fun get(url: String, headers: Map<String, String>): HttpResponse = getHandler(url, headers)
        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            postUrls.add(url)
            return postHandler(url, jsonBody, headers)
        }
        override fun putJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            putCount += 1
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
          "broadcast": {
            "attempted_devices": 2,
            "sent_devices": 2,
            "skipped": 0,
            "failed": 0,
            "unconfigured": false
          }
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
    fun missingEffectiveTierAndBadSchemaVersionFailClosed() {
        try {
            TierOverrideEntry.fromJson(JSONObject("""{"category":"merge","seeded_default":"orange"}"""))
            fail("expected IllegalArgumentException for missing effective_tier")
        } catch (_: IllegalArgumentException) {
            // expected fail-closed
        }
        try {
            TierOverridesResponse.fromJson(
                JSONObject("""{"schema_version":"tier_overrides_v99","policy_generation":1,"categories":[]}""")
            )
            fail("expected IllegalArgumentException for unsupported schema_version")
        } catch (_: IllegalArgumentException) {
            // expected fail-closed
        }
    }

    @Test
    fun directDowngradeSignsWithEnrolledDeviceKeyAndNeverCallsStepUpEndpoints() = runBlocking {
        val downgradedResponseJson = """
            {
              "schema_version": "tier_overrides_v1",
              "policy_generation": 8,
              "categories": [
                {"category": "merge", "effective_tier": "green", "seeded_default": "orange", "overridden": true}
              ],
              "effective": {"merge": "green"},
              "seeded_defaults": {"merge": "orange"},
              "broadcast": {
                "attempted_devices": 2,
                "sent_devices": 2,
                "skipped": 0,
                "failed": 0,
                "unconfigured": false
              }
            }
        """.trimIndent()

        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            postHandler = { url, _, _ ->
                fail("Deprecated step-up/passkey POST endpoint must never be called: $url")
                error("unreachable")
            },
            putHandler = { _, _, _ -> HttpResponse(200, downgradedResponseJson) }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val auth = FakeAuthenticator()
        val gate = BiometricPolicyGate(auth)
        val coordinator = TierOverrideMutationCoordinator(gate)
        var signedPreimage: String? = null

        val updated = coordinator.submit(
            gateClient = client,
            endpointRaw = "http://127.0.0.1:8443",
            rpId = "gate.example.test",
            deviceId = "dev-and-1",
            keyId = "pk_and1",
            category = "merge",
            currentTier = TierOverrideLevel.ORANGE,
            targetTier = TierOverrideLevel.GREEN,
            resetToDefault = false,
            changeId = "chg-down-and-1",
            signedAt = "2026-12-28T18:00:00Z",
            signPreimage = {
                signedPreimage = String(it, Charsets.UTF_8)
                "REVSU0lH"
            }
        )

        assertEquals(1, auth.promptCalls)
        assertEquals(0, transport.postUrls.size)
        assertEquals(1, transport.putCount)
        assertTrue(transport.lastPutUrl!!.endsWith("/api/v1/tier-overrides"))
        assertEquals(8L, updated.policyGeneration)
        assertEquals(TierOverrideLevel.GREEN, updated.effective["merge"])
        assertEquals(2, updated.broadcast.sentDevices)
        assertEquals(
            "sentinel-gate-tier-override-v1\ngate.example.test\ndev-and-1\npk_and1\nchg-down-and-1\nmerge\ngreen\n2026-12-28T18:00:00Z\n",
            signedPreimage
        )

        val sentPut = JSONObject(transport.lastPutBody!!)
        assertEquals("REVSU0lH", sentPut.getString("signature_der_b64"))
        assertFalse("downgrade PUT must omit passkey_assertion", sentPut.has("passkey_assertion"))
        assertFalse("downgrade PUT must omit device_key_step_up", sentPut.has("device_key_step_up"))
    }

    @Test
    fun upgradeSignsAndSubmitsDirectlyWithoutBiometricPromptOrPostCalls() = runBlocking {
        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            postHandler = { url, _, _ ->
                fail("Unexpected POST during upgrade: $url")
                error("unreachable")
            },
            putHandler = { _, _, _ -> HttpResponse(200, sampleResponseJson) }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val auth = FakeAuthenticator()
        val coordinator = TierOverrideMutationCoordinator(BiometricPolicyGate(auth))

        val resp = coordinator.submit(
            gateClient = client,
            endpointRaw = "http://127.0.0.1:8443",
            rpId = "gate.example.test",
            deviceId = "dev-and-1",
            keyId = "pk_and1",
            category = "merge",
            currentTier = TierOverrideLevel.GREEN,
            targetTier = TierOverrideLevel.RED,
            resetToDefault = false,
            changeId = "chg-up-1",
            signedAt = "2026-12-28T18:00:00Z",
            signPreimage = { "REVSU0lH" }
        )

        assertEquals(0, auth.promptCalls)
        assertEquals(0, transport.postUrls.size)
        assertEquals(1, transport.putCount)
        assertEquals(7L, resp.policyGeneration)
    }

    @Test
    fun downgradeWithoutBiometricFailsClosedAndSendsZeroPutRequests() = runBlocking {
        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            putHandler = { _, _, _ -> HttpResponse(200, sampleResponseJson) }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val gate = BiometricPolicyGate(FakeAuthenticator(available = false))
        val coordinator = TierOverrideMutationCoordinator(gate)
        try {
            coordinator.submit(
                gateClient = client,
                endpointRaw = "http://127.0.0.1:8443",
                rpId = "gate.example.test",
                deviceId = "dev-and-1",
                keyId = "pk_and1",
                category = "delete",
                currentTier = TierOverrideLevel.RED,
                targetTier = TierOverrideLevel.ORANGE,
                resetToDefault = false,
                changeId = "chg-blocked",
                signedAt = "2026-12-28T18:00:00Z",
                signPreimage = { "AAAA" }
            )
            fail("expected SecurityException")
        } catch (_: SecurityException) {
            assertEquals(0, transport.putCount)
            assertEquals(0, transport.postUrls.size)
        }
    }

    @Test
    fun canonicalPreimageAndStructuredErrorHandling() {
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
        val ui = TierOverridesUiState(response = TierOverridesResponse.fromJson(JSONObject(sampleResponseJson)))
        assertTrue(ui.isDowngrade("merge", TierOverrideLevel.GREEN))
        assertTrue(ui.isResetDowngrade("comment"))
        assertFalse(ui.isResetDowngrade("merge"))
    }

    @Test
    fun settingsDialogDoesNotExposeStepUpKeyResetControls() {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null && !File(dir, "apps/android/app/src/main/java/com/ttmuse/sentinel/ui/SettingsDialog.kt").isFile) {
            dir = dir.parentFile
        }
        val settingsFile = File(dir, "apps/android/app/src/main/java/com/ttmuse/sentinel/ui/SettingsDialog.kt")
        assertTrue("SettingsDialog.kt must exist", settingsFile.isFile)
        val content = settingsFile.readText(Charsets.UTF_8).lowercase()
        assertFalse("Settings must not reference step-up", content.contains("step-up") || content.contains("step_up") || content.contains("stepup"))
    }
}
