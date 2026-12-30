package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.auth.TierOverrideMutationCoordinator
import com.ttmuse.sentinel.auth.CredentialManagerTierOverrideStepUpProvider
import com.ttmuse.sentinel.auth.PasskeyAssertionExecutor
import com.ttmuse.sentinel.auth.TierOverrideStepUpProof
import com.ttmuse.sentinel.auth.TierOverrideStepUpProvider
import com.ttmuse.sentinel.model.PasskeyAuthOptionsResponse
import kotlinx.coroutines.Dispatchers
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.model.TierOverrideActionBinding
import com.ttmuse.sentinel.model.TierOverrideEntry
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridePasskeyAssertion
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
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class TierOverridesSettingsTest {
    private class FakeTransport(
        private val getHandler: (String, Map<String, String>) -> HttpResponse,
        private val postHandler: (String, String, Map<String, String>) -> HttpResponse = { _, _, _ -> error("unused") },
        private val putHandler: (String, String, Map<String, String>) -> HttpResponse
    ) : HttpTransport {
        var lastPostUrl: String? = null
        var lastPostBody: String? = null
        var lastPutUrl: String? = null
        var lastPutBody: String? = null
        var lastPutHeaders: Map<String, String> = emptyMap()
        var putCount: Int = 0

        override fun get(url: String, headers: Map<String, String>): HttpResponse = getHandler(url, headers)
        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            lastPostUrl = url
            lastPostBody = jsonBody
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
    fun endToEndDowngradeFlowCarriesActionBoundPasskeyAssertionAndAdvancesGeneration() = runBlocking {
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
            postHandler = { url, body, _ ->
                assertTrue(url.endsWith("/api/v1/passkey/auth/options"))
                val reqObj = JSONObject(body)
                assertEquals("dev-and-1", reqObj.getString("device_id"))
                val binding = reqObj.getJSONObject("action_binding")
                assertEquals("chg-down-and-1", binding.getString("change_id"))
                assertEquals("merge", binding.getString("category"))
                assertEquals("green", binding.getString("target"))
                HttpResponse(
                    200,
                    """{"rp_id":"gate.example.test","device_id":"dev-and-1","challenge":"chal-xyz","allow_credentials":["cred-1"],"expires_at":"2026-12-28T19:00:00Z"}"""
                )
            },
            putHandler = { _, _, _ -> HttpResponse(200, downgradedResponseJson) }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val auth = FakeAuthenticator()
        val gate = BiometricPolicyGate(auth)
        val stepUpProvider = object : TierOverrideStepUpProvider {
            override suspend fun obtainActionBoundStepUp(
                endpointRaw: String,
                deviceId: String,
                changeId: String,
                category: String,
                target: String
            ): TierOverrideStepUpProof {
                val opts = client.requestPasskeyAuthOptions(
                    endpointRaw = endpointRaw,
                    deviceId = deviceId,
                    actionBinding = TierOverrideActionBinding(changeId, category, target)
                )
                return TierOverrideStepUpProof.Passkey(
                    TierOverridePasskeyAssertion(
                        challenge = opts.challenge,
                        credentialId = opts.allowCredentials.first(),
                        clientDataJsonB64 = "Y2xpZW50RGF0YQ",
                        authenticatorDataB64 = "YXV0aERhdGE",
                        signatureB64 = "c2lnbmF0dXJl"
                    )
                )
            }
        }
        val coordinator = TierOverrideMutationCoordinator(gate, stepUpProvider)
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
            signPreimage = { "REVSU0lH" }
        )
        assertEquals(1, auth.promptCalls)
        assertEquals(1, transport.putCount)
        assertEquals(8L, updated.policyGeneration)
        assertEquals(TierOverrideLevel.GREEN, updated.effective["merge"])
        assertEquals(2, updated.broadcast.sentDevices)
        val sentPut = JSONObject(transport.lastPutBody!!)
        val assertion = sentPut.optJSONObject("passkey_assertion")
        assertNotNull("downgrade PUT must carry passkey_assertion", assertion)
        assertEquals("chal-xyz", assertion!!.getString("challenge"))
        assertEquals("cred-1", assertion.getString("credential_id"))
    }

    @Test
    fun downgradeWithoutBiometricOrStepUpFailsClosedAndSendsZeroPutRequests() = runBlocking {
        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            putHandler = { _, _, _ -> HttpResponse(200, sampleResponseJson) }
        )
        val client = GateClient(transport, allowDebugLoopbackHttp = true)
        val gate = BiometricPolicyGate(FakeAuthenticator(available = false))
        val coordinator = TierOverrideMutationCoordinator(gate, stepUpProvider = null)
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
    fun credentialManagerStepUpProviderBuildsWebAuthnRequestAndParsesAssertion() = runBlocking {
        val options = PasskeyAuthOptionsResponse(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            challenge = "chal-r3-123",
            allowCredentials = listOf("cred-abc", "cred-def"),
            expiresAt = "2026-12-28T18:05:00Z"
        )
        val reqJson = JSONObject(CredentialManagerTierOverrideStepUpProvider.buildWebAuthnRequestJson(options))
        assertEquals("chal-r3-123", reqJson.getString("challenge"))
        assertEquals("gate.example.test", reqJson.getString("rpId"))
        assertEquals("required", reqJson.getString("userVerification"))
        val creds = reqJson.getJSONArray("allowCredentials")
        assertEquals(2, creds.length())
        assertEquals("public-key", creds.getJSONObject(0).getString("type"))
        assertEquals("cred-abc", creds.getJSONObject(0).getString("id"))

        // Base64URL inputs with '-' and '_' must normalize cleanly to standard Base64.
        val rawResponseJson = JSONObject()
            .put("id", "cred-abc")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0")
                    .put("authenticatorData", "AQID-_8")
                    .put("signature", "MEUCIQ-_AA")
            )
            .toString()

        val parsed = CredentialManagerTierOverrideStepUpProvider.parseWebAuthnAssertionResponse(
            challenge = "chal-r3-123",
            responseJson = rawResponseJson
        )
        assertEquals("chal-r3-123", parsed.challenge)
        assertEquals("cred-abc", parsed.credentialId)
        assertFalse(parsed.authenticatorDataB64.contains('-'))
        assertFalse(parsed.authenticatorDataB64.contains('_'))

        // Missing signature must fail closed.
        val missingSigJson = JSONObject()
            .put("id", "cred-abc")
            .put(
                "response",
                JSONObject()
                    .put("clientDataJSON", "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0")
                    .put("authenticatorData", "AQID")
            )
            .toString()
        try {
            CredentialManagerTierOverrideStepUpProvider.parseWebAuthnAssertionResponse(
                challenge = "chal-r3-123",
                responseJson = missingSigJson
            )
            fail("expected SecurityException on missing signature")
        } catch (_: SecurityException) {
            // expected fail-closed
        }
    }

    @Test
    fun credentialManagerStepUpProviderEndToEndDowngradeFlow() = runBlocking {
        val transport = FakeTransport(
            getHandler = { _, _ -> HttpResponse(200, sampleResponseJson) },
            postHandler = { url, body, _ ->
                assertTrue(url.endsWith("/api/v1/passkey/auth/options"))
                val req = JSONObject(body)
                assertEquals("dev-1", req.getString("device_id"))
                val binding = req.getJSONObject("action_binding")
                assertEquals("chg-r3-down", binding.getString("change_id"))
                assertEquals("delete", binding.getString("category"))
                assertEquals("orange", binding.getString("target"))
                HttpResponse(
                    200,
                    JSONObject()
                        .put("rp_id", "gate.example.test")
                        .put("device_id", "dev-1")
                        .put("challenge", "chal-action-bound-1")
                        .put("allow_credentials", org.json.JSONArray().put("cred-prod-1"))
                        .put("expires_at", "2026-12-28T18:05:00Z")
                        .toString()
                )
            },
            putHandler = { _, _, _ -> HttpResponse(200, sampleResponseJson) }
        )
        val client = GateClient(transport)
        var capturedRequestJson: String? = null
        val executor = object : PasskeyAssertionExecutor {
            override suspend fun getPublicKeyAssertionJson(requestJson: String): String {
                capturedRequestJson = requestJson
                return JSONObject()
                    .put("id", "cred-prod-1")
                    .put(
                        "response",
                        JSONObject()
                            .put("clientDataJSON", "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0In0")
                            .put("authenticatorData", "AQIDBA")
                            .put("signature", "MEUCIQAA")
                    )
                    .toString()
            }
        }
        val provider = CredentialManagerTierOverrideStepUpProvider(
            gateClientProvider = { client },
            executor = executor,
            ioDispatcher = Dispatchers.Unconfined
        )
        val coordinator = TierOverrideMutationCoordinator(
            biometricGate = BiometricPolicyGate(FakeAuthenticator(available = true)),
            stepUpProvider = provider
        )
        val resp = coordinator.submit(
            gateClient = client,
            endpointRaw = "https://gate.example.test:8443",
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_1",
            category = "delete",
            currentTier = TierOverrideLevel.RED,
            targetTier = TierOverrideLevel.ORANGE,
            resetToDefault = false,
            changeId = "chg-r3-down",
            signedAt = "2026-12-28T18:00:00Z",
            signPreimage = { "AAAA" }
        )
        assertEquals(7L, resp.policyGeneration)
        assertNotNull(capturedRequestJson)
        assertEquals(1, transport.putCount)
        val putJson = JSONObject(transport.lastPutBody!!)
        val assertion = putJson.getJSONObject("passkey_assertion")
        assertEquals("chal-action-bound-1", assertion.getString("challenge"))
        assertEquals("cred-prod-1", assertion.getString("credential_id"))
    }
}
