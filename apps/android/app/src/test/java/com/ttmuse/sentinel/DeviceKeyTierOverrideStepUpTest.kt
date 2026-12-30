package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.auth.DeviceKeyTierOverrideStepUpProvider
import com.ttmuse.sentinel.auth.TierOverrideMutationCoordinator
import com.ttmuse.sentinel.auth.TierOverrideStepUpProof
import com.ttmuse.sentinel.crypto.AndroidStepUpKeyStore
import com.ttmuse.sentinel.crypto.BiometricCryptoSigner
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.StagingStepUpKey
import com.ttmuse.sentinel.crypto.StepUpKeyError
import com.ttmuse.sentinel.crypto.StepUpKeyMetadata
import com.ttmuse.sentinel.crypto.StepUpKeyStoring
import com.ttmuse.sentinel.model.TierOverrideDeviceKeyStepUp
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridePasskeyAssertion
import com.ttmuse.sentinel.model.UpdateTierOverrideRequest
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.HttpResponse
import com.ttmuse.sentinel.net.HttpTransport
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

class DeviceKeyTierOverrideStepUpTest {

    private val sampleResponseJson = """
        {
          "schema_version": "tier_overrides_v1",
          "policy_generation": 12,
          "categories": [
            {"category": "merge", "effective_tier": "green", "seeded_default": "orange", "overridden": true}
          ],
          "effective": {"merge": "green"},
          "seeded_defaults": {"merge": "orange"},
          "broadcast": {
            "attempted_devices": 1,
            "sent_devices": 1,
            "skipped": 0,
            "failed": 0,
            "unconfigured": false
          }
        }
    """.trimIndent()

    private class FakeTransport(
        private val postHandler: (String, String) -> HttpResponse,
        private val putHandler: (String, String) -> HttpResponse = { _, _ -> HttpResponse(200, "") }
    ) : HttpTransport {
        val postCalls = mutableListOf<Pair<String, String>>()
        val putCalls = mutableListOf<Pair<String, String>>()

        override fun get(url: String, headers: Map<String, String>): HttpResponse = error("unused")
        override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            postCalls.add(url to jsonBody)
            return postHandler(url, jsonBody)
        }
        override fun putJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
            putCalls.add(url to jsonBody)
            return putHandler(url, jsonBody)
        }
        override fun delete(url: String, headers: Map<String, String>): HttpResponse = error("unused")
    }

    private class FakeStepUpKeyStore(
        private val baseAlias: String = "com.ttmuse.sentinel.step-up-signing-key.v1.test"
    ) : StepUpKeyStoring {
        var activeAlias: String = baseAlias
        private val keys = linkedMapOf<String, Pair<KeyPair, StepUpKeyMetadata>>()
        var invalidateNextPrepare = false
        var generateCount = 0
        var promoteCount = 0
        var discardCount = 0
        var deleteCount = 0
        var throwOnDiscard: Throwable? = null

        val activeKeyPair: KeyPair?
            get() = keys[activeAlias]?.first

        fun seedActiveKey(): StepUpKeyMetadata {
            val (kp, meta) = createKeyPairAndMetadata()
            keys[activeAlias] = kp to meta
            return meta
        }

        private fun createKeyPairAndMetadata(): Pair<KeyPair, StepUpKeyMetadata> {
            val kpg = KeyPairGenerator.getInstance("EC")
            kpg.initialize(ECGenParameterSpec("secp256r1"))
            val kp = kpg.generateKeyPair()
            val x963 = CanonicalPayloads.encodeX963P256PublicKey(kp.public as ECPublicKey)
            val meta = StepUpKeyMetadata(
                keyId = CanonicalPayloads.deriveKeyId(x963),
                publicKeyX963B64 = Base64.getEncoder().encodeToString(x963),
                keySource = DeviceKeySource.TEE,
                insideSecureHardware = true,
                securityLevelLabel = "TEE"
            )
            return kp to meta
        }

        override fun peekKeyMetadata(): StepUpKeyMetadata? = keys[activeAlias]?.second

        override fun generateStagingKey(nonce: String): StagingStepUpKey {
            generateCount += 1
            val stagingAlias = AndroidStepUpKeyStore.stagingAliasFor(baseAlias, nonce)
            val (kp, meta) = createKeyPairAndMetadata()
            keys[stagingAlias] = kp to meta

            return object : StagingStepUpKey {
                override val alias: String = stagingAlias
                override val metadata: StepUpKeyMetadata = meta

                override fun prepareSignature(): Signature =
                    Signature.getInstance("SHA256withECDSA").apply { initSign(kp.private) }

                override fun promote() {
                    promoteCount += 1
                    val previous = activeAlias
                    activeAlias = stagingAlias
                    if (previous != stagingAlias) {
                        keys.remove(previous)
                    }
                }

                override fun discard() {
                    discardCount += 1
                    keys.remove(stagingAlias)
                    throwOnDiscard?.let { throw it }
                }
            }
        }

        override fun prepareSignature(): Signature {
            if (invalidateNextPrepare) {
                invalidateNextPrepare = false
                throw StepUpKeyError.KeyInvalidated()
            }
            val kp = keys[activeAlias]?.first ?: throw StepUpKeyError.KeyNotFound()
            return Signature.getInstance("SHA256withECDSA").apply {
                initSign(kp.private)
            }
        }

        override fun deleteKey() {
            deleteCount += 1
            keys.remove(activeAlias)
        }
    }

    private class FakeBiometricCryptoSigner(
        private val available: Boolean = true,
        private val errorQueue: MutableList<Throwable?> = mutableListOf()
    ) : BiometricCryptoSigner {
        val signedPreimages = mutableListOf<ByteArray>()
        val titles = mutableListOf<String>()

        override fun isAvailable(): Pair<Boolean, String?> =
            available to if (available) null else "Strong biometrics unavailable"

        override suspend fun signWithBiometric(
            signature: Signature,
            preimage: ByteArray,
            title: String,
            subtitle: String
        ): ByteArray {
            if (errorQueue.isNotEmpty()) {
                val err = errorQueue.removeAt(0)
                if (err != null) throw err
            }
            titles.add(title)
            signedPreimages.add(preimage)
            signature.update(preimage)
            return signature.sign()
        }
    }

    private class NeverCalledAuthenticator : BiometricAuthenticator {
        var calls = 0
        override fun isAvailable(): Pair<Boolean, String?> {
            calls += 1
            return true to null
        }
        override suspend fun prompt(title: String, subtitle: String): BiometricGateResult {
            calls += 1
            return BiometricGateResult.Allowed(true, "unexpected")
        }
    }

    private fun generateDeviceKeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    private fun signWith(kp: KeyPair, preimage: ByteArray): ByteArray =
        Signature.getInstance("SHA256withECDSA").run {
            initSign(kp.private)
            update(preimage)
            sign()
        }

    private fun verifyWith(kp: KeyPair, preimage: ByteArray, sigDer: ByteArray): Boolean =
        Signature.getInstance("SHA256withECDSA").run {
            initVerify(kp.public)
            update(preimage)
            verify(sigDer)
        }

    @Test
    fun canonicalStepUpPreimagesMatchServerContractByteForByte() {
        val registerPreimage = String(
            CanonicalPayloads.buildStepUpKeyRegisterDevicePreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                keyId = "pk_legacy",
                stepUpKeyId = "pk_stepup",
                stepUpPublicKeyX963B64 = "BPubKey==",
                signedAt = "2026-12-30T09:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-step-up-key-register-v1\ngate.example.test\ndev-1\npk_legacy\npk_stepup\nBPubKey==\n2026-12-30T09:00:00Z\n",
            registerPreimage
        )

        val popPreimage = String(
            CanonicalPayloads.buildStepUpKeyPopPreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                stepUpKeyId = "pk_stepup",
                stepUpPublicKeyX963B64 = "BPubKey==",
                signedAt = "2026-12-30T09:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-step-up-key-pop-v1\ngate.example.test\ndev-1\npk_stepup\nBPubKey==\n2026-12-30T09:00:00Z\n",
            popPreimage
        )

        val stepUpPreimage = String(
            CanonicalPayloads.buildTierOverrideStepUpPreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                stepUpKeyId = "pk_stepup",
                changeId = "chg-1",
                category = "merge",
                target = "green",
                challenge = "chal-99"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-tier-override-step-up-v1\ngate.example.test\ndev-1\npk_stepup\nchg-1\nmerge\ngreen\nchal-99\n",
            stepUpPreimage
        )
    }

    @Test
    fun hardwareBackingCheckAcceptsSecureHardwareAndRejectsSoftwareOrUnknown() {
        listOf(
            StepUpKeyMetadata("pk_1", "BPub==", DeviceKeySource.STRONGBOX, true, "StrongBox"),
            StepUpKeyMetadata("pk_2", "BPub==", DeviceKeySource.TEE, true, "TEE"),
            StepUpKeyMetadata("pk_3", "BPub==", DeviceKeySource.HARDWARE_UNSPECIFIED, true, "Hardware (API<31)")
        ).forEach { meta ->
            AndroidStepUpKeyStore.requireHardwareBacked(meta)
        }

        listOf(
            StepUpKeyMetadata("pk_sw", "BPub==", DeviceKeySource.SOFTWARE_TEST, false, "Software"),
            StepUpKeyMetadata("pk_unk", "BPub==", DeviceKeySource.UNKNOWN, false, "Unavailable"),
            StepUpKeyMetadata("pk_spoof", "BPub==", DeviceKeySource.TEE, false, "TEE")
        ).forEach { meta ->
            try {
                AndroidStepUpKeyStore.requireHardwareBacked(meta)
                fail("Expected HardwareKeyRequired for ${meta.keySource} (hw=${meta.insideSecureHardware})")
            } catch (_: StepUpKeyError.HardwareKeyRequired) {
                // expected fail-closed
            }
        }
    }

    @Test
    fun updateRequestSerializesDeviceKeyStepUpAndRejectsBothProofs() {
        val req = UpdateTierOverrideRequest(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_legacy",
            changeId = "chg-1",
            category = "merge",
            tier = TierOverrideLevel.GREEN,
            resetToDefault = false,
            signedAt = "2026-12-30T09:00:00Z",
            signatureDerB64 = "REVSU0lH",
            deviceKeyStepUp = TierOverrideDeviceKeyStepUp(
                challenge = "chal-1",
                signatureDerB64 = "U1RFUFVQ"
            )
        )
        val json = req.toJson()
        assertFalse(json.has("passkey_assertion"))
        val stepUp = json.getJSONObject("device_key_step_up")
        assertEquals("chal-1", stepUp.getString("challenge"))
        assertEquals("U1RFUFVQ", stepUp.getString("signature_der_b64"))

        try {
            UpdateTierOverrideRequest(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                keyId = "pk_legacy",
                changeId = "chg-1",
                category = "merge",
                tier = TierOverrideLevel.GREEN,
                resetToDefault = false,
                signedAt = "2026-12-30T09:00:00Z",
                signatureDerB64 = "REVSU0lH",
                passkeyAssertion = TierOverridePasskeyAssertion("c", "id", "cd", "ad", "sig"),
                deviceKeyStepUp = TierOverrideDeviceKeyStepUp("c", "sig")
            )
            fail("Expected IllegalArgumentException for mutually exclusive step-up proofs")
        } catch (_: IllegalArgumentException) {
            // expected
        }
    }

    @Test
    fun stepUpAliasIsIsolatedPerEndpoint() {
        val a = KeyAliasPolicy.stepUpAliasForEndpoint("https://gate-a.example.test")
        val b = KeyAliasPolicy.stepUpAliasForEndpoint("https://gate-b.example.test")
        assertTrue(a != b)
        assertTrue(a.startsWith("com.ttmuse.sentinel.step-up-signing-key.v1."))
        assertTrue(a != KeyAliasPolicy.aliasForEndpoint("https://gate-a.example.test"))
    }

    @Test
    fun firstDowngradeRegistersStepUpKeyWithValidDualSignaturesThenSubmitsWithoutDoublePrompt() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val signer = FakeBiometricCryptoSigner()
        val neverCalledAuth = NeverCalledAuthenticator()
        var registeredStepUpKeyId: String? = null
        var registeredRequestJson: JSONObject? = null

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        val req = JSONObject(body)
                        registeredRequestJson = req
                        registeredStepUpKeyId = req.getString("step_up_key_id")
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", registeredStepUpKeyId)
                                .put("registered_at", "2026-12-30T09:00:00Z")
                                .put("rotated", false)
                                .toString()
                        )
                    }
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") -> {
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", registeredStepUpKeyId)
                                .put("challenge", "chal-first-1")
                                .put(
                                    "action_binding",
                                    JSONObject()
                                        .put("change_id", "chg-1")
                                        .put("category", "merge")
                                        .put("target", "green")
                                )
                                .put("expires_at", "2026-12-30T09:05:00Z")
                                .toString()
                        )
                    }
                    else -> error("unexpected POST $url")
                }
            },
            putHandler = { _, _ -> HttpResponse(200, sampleResponseJson) }
        )

        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { preimage -> signWith(deviceKp, preimage) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )
        val coordinator = TierOverrideMutationCoordinator(
            biometricGate = BiometricPolicyGate(neverCalledAuth),
            stepUpProvider = provider
        )

        val resp = coordinator.submit(
            gateClient = client,
            endpointRaw = "https://gate.example.test:8443",
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_device_1",
            category = "merge",
            currentTier = TierOverrideLevel.ORANGE,
            targetTier = TierOverrideLevel.GREEN,
            resetToDefault = false,
            changeId = "chg-1",
            signedAt = "2026-12-30T09:00:00Z",
            signPreimage = { Base64.getEncoder().encodeToString(signWith(deviceKp, it)) }
        )

        assertEquals(12L, resp.policyGeneration)
        assertEquals(0, neverCalledAuth.calls)
        assertEquals(2, transport.postCalls.size)
        assertEquals(1, keyStore.generateCount)
        assertEquals(1, keyStore.promoteCount)
        assertEquals(1, transport.putCalls.size)

        val reg = registeredRequestJson!!
        val regDevPreimage = CanonicalPayloads.buildStepUpKeyRegisterDevicePreimage(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_device_1",
            stepUpKeyId = reg.getString("step_up_key_id"),
            stepUpPublicKeyX963B64 = reg.getString("step_up_public_key_x963_b64"),
            signedAt = "2026-12-30T09:00:00Z"
        )
        assertTrue(
            verifyWith(
                deviceKp,
                regDevPreimage,
                Base64.getDecoder().decode(reg.getString("device_signature_der_b64"))
            )
        )
        val regPopPreimage = CanonicalPayloads.buildStepUpKeyPopPreimage(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            stepUpKeyId = reg.getString("step_up_key_id"),
            stepUpPublicKeyX963B64 = reg.getString("step_up_public_key_x963_b64"),
            signedAt = "2026-12-30T09:00:00Z"
        )
        assertTrue(
            verifyWith(
                keyStore.activeKeyPair!!,
                regPopPreimage,
                Base64.getDecoder().decode(reg.getString("step_up_pop_signature_der_b64"))
            )
        )

        val putBody = JSONObject(transport.putCalls.first().second)
        assertFalse(putBody.has("passkey_assertion"))
        val stepUpObj = putBody.getJSONObject("device_key_step_up")
        assertEquals("chal-first-1", stepUpObj.getString("challenge"))
        val stepUpPreimage = CanonicalPayloads.buildTierOverrideStepUpPreimage(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            stepUpKeyId = registeredStepUpKeyId!!,
            changeId = "chg-1",
            category = "merge",
            target = "green",
            challenge = "chal-first-1"
        )
        assertTrue(
            verifyWith(
                keyStore.activeKeyPair!!,
                stepUpPreimage,
                Base64.getDecoder().decode(stepUpObj.getString("signature_der_b64"))
            )
        )
    }

    @Test
    fun stepUpKeyNotRegistered403TriggersOneTimeRegistrationAndRetriesChallenge() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val existing = keyStore.seedActiveKey()
        val signer = FakeBiometricCryptoSigner()
        var challengeAttempts = 0
        var registeredKeyId: String? = null

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") -> {
                        challengeAttempts += 1
                        if (challengeAttempts == 1) {
                            HttpResponse(
                                403,
                                """{"error":{"code":"step_up_key_not_registered","message":"No step-up key registered"}}"""
                            )
                        } else {
                            HttpResponse(
                                200,
                                JSONObject()
                                    .put("rp_id", "gate.example.test")
                                    .put("device_id", "dev-1")
                                    .put("step_up_key_id", registeredKeyId)
                                    .put("challenge", "chal-after-reg")
                                    .put(
                                        "action_binding",
                                        JSONObject()
                                            .put("change_id", "chg-2")
                                            .put("category", "merge")
                                            .put("target", "green")
                                    )
                                    .put("expires_at", "2026-12-30T09:05:00Z")
                                    .toString()
                            )
                        }
                    }
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        registeredKeyId = JSONObject(body).getString("step_up_key_id")
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", registeredKeyId)
                                .put("registered_at", "2026-12-30T09:00:00Z")
                                .put("rotated", false)
                                .toString()
                        )
                    }
                    else -> error("unexpected POST $url")
                }
            }
        )

        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { signWith(deviceKp, it) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )

        val proof = provider.obtainActionBoundStepUp(
            endpointRaw = "https://gate.example.test:8443",
            deviceId = "dev-1",
            changeId = "chg-2",
            category = "merge",
            target = "green"
        ) as TierOverrideStepUpProof.DeviceKey

        assertEquals(2, challengeAttempts)
        assertNotNull(registeredKeyId)
        assertTrue(registeredKeyId != existing.keyId)
        assertEquals("chal-after-reg", proof.proof.challenge)
    }

    @Test
    fun keyInvalidatedDuringPostBiometricSignReRegistersOnceAndSucceeds() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val oldKey = keyStore.seedActiveKey()
        // First sign() throws KeyInvalidated; PoP sign() and retry sign() succeed.
        val signer = FakeBiometricCryptoSigner(
            errorQueue = mutableListOf(StepUpKeyError.KeyInvalidated(), null, null)
        )
        var currentServerKeyId = oldKey.keyId
        var challengeCount = 0
        var registerCount = 0

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") -> {
                        challengeCount += 1
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", currentServerKeyId)
                                .put("challenge", "chal-sign-retry-$challengeCount")
                                .put(
                                    "action_binding",
                                    JSONObject()
                                        .put("change_id", "chg-sign-inv")
                                        .put("category", "delete")
                                        .put("target", "orange")
                                )
                                .put("expires_at", "2026-12-30T09:05:00Z")
                                .toString()
                        )
                    }
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        registerCount += 1
                        currentServerKeyId = JSONObject(body).getString("step_up_key_id")
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", currentServerKeyId)
                                .put("registered_at", "2026-12-30T09:00:00Z")
                                .put("rotated", true)
                                .toString()
                        )
                    }
                    else -> error("unexpected POST $url")
                }
            }
        )

        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { signWith(deviceKp, it) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )

        val proof = provider.obtainActionBoundStepUp(
            endpointRaw = "https://gate.example.test:8443",
            deviceId = "dev-1",
            changeId = "chg-sign-inv",
            category = "delete",
            target = "orange"
        ) as TierOverrideStepUpProof.DeviceKey

        assertEquals(1, registerCount)
        assertEquals(2, challengeCount)
        assertTrue(currentServerKeyId != oldKey.keyId)
        assertEquals("chal-sign-retry-2", proof.proof.challenge)
    }

    @Test
    fun singleRegistrationAttemptEnforcedWhenDriftPersistsAfterRetry() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        keyStore.seedActiveKey()
        val signer = FakeBiometricCryptoSigner()
        var registerCount = 0

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") -> {
                        // Server always returns a mismatched step_up_key_id.
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", "pk_server_mismatch")
                                .put("challenge", "chal-drift")
                                .put(
                                    "action_binding",
                                    JSONObject()
                                        .put("change_id", "chg-drift")
                                        .put("category", "merge")
                                        .put("target", "green")
                                )
                                .put("expires_at", "2026-12-30T09:05:00Z")
                                .toString()
                        )
                    }
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        registerCount += 1
                        val id = JSONObject(body).getString("step_up_key_id")
                        HttpResponse(
                            200,
                            JSONObject()
                                .put("rp_id", "gate.example.test")
                                .put("device_id", "dev-1")
                                .put("step_up_key_id", id)
                                .put("registered_at", "2026-12-30T09:00:00Z")
                                .put("rotated", true)
                                .toString()
                        )
                    }
                    else -> error("unexpected POST $url")
                }
            }
        )

        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { signWith(deviceKp, it) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )

        try {
            provider.obtainActionBoundStepUp(
                endpointRaw = "https://gate.example.test:8443",
                deviceId = "dev-1",
                changeId = "chg-drift",
                category = "merge",
                target = "green"
            )
            fail("Expected KeyIdMismatch after single registration retry")
        } catch (_: StepUpKeyError.KeyIdMismatch) {
            assertEquals(1, registerCount)
        }
    }

    @Test
    fun cancelledRotationPreservesExistingActiveKeyAndDiscardFailureDoesNotMaskCancel() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val existingKey = keyStore.seedActiveKey()
        keyStore.throwOnDiscard = RuntimeException("Keystore delete I/O failure")
        val signer = FakeBiometricCryptoSigner(
            errorQueue = mutableListOf(StepUpKeyError.UserCancelled("Cancelled by user"))
        )
        val transport = FakeTransport(
            postHandler = { url, _ ->
                if (url.endsWith("/api/v1/tier-overrides/step-up/challenge")) {
                    HttpResponse(
                        403,
                        """{"error":{"code":"step_up_key_not_registered","message":"missing"}}"""
                    )
                } else {
                    error("should not upload cancelled rotation")
                }
            }
        )
        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { signWith(deviceKp, it) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )

        try {
            provider.obtainActionBoundStepUp(
                endpointRaw = "https://gate.example.test:8443",
                deviceId = "dev-1",
                changeId = "chg-cancel-rot",
                category = "merge",
                target = "green"
            )
            fail("Expected UserCancelled (must not be masked by discard failure)")
        } catch (_: StepUpKeyError.UserCancelled) {
            // Original working local key MUST still be active and untouched.
            assertEquals(existingKey.keyId, keyStore.peekKeyMetadata()?.keyId)
            assertEquals(0, keyStore.promoteCount)
            assertEquals(1, keyStore.discardCount)
            assertEquals(0, transport.putCalls.size)
        }
    }

    @Test
    fun userCancelDuringFirstRegistrationLeavesNoKeyAndFailsClosed() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val signer = FakeBiometricCryptoSigner(
            errorQueue = mutableListOf(StepUpKeyError.UserCancelled("Cancelled by user"))
        )
        val transport = FakeTransport(
            postHandler = { _, _ -> error("should not hit network when PoP biometric is cancelled") }
        )
        val client = GateClient(transport)
        val provider = DeviceKeyTierOverrideStepUpProvider(
            gateClientProvider = { client },
            stepUpKeyStore = keyStore,
            biometricSigner = signer,
            enrolledKeyIdProvider = { "pk_device_1" },
            rpIdProvider = { "gate.example.test" },
            signWithEnrolledDeviceKey = { signWith(deviceKp, it) },
            nowRfc3339 = { "2026-12-30T09:00:00Z" },
            ioDispatcher = Dispatchers.Unconfined
        )

        try {
            provider.obtainActionBoundStepUp(
                endpointRaw = "https://gate.example.test:8443",
                deviceId = "dev-1",
                changeId = "chg-cancel",
                category = "merge",
                target = "green"
            )
            fail("Expected UserCancelled")
        } catch (_: StepUpKeyError.UserCancelled) {
            assertNull(keyStore.peekKeyMetadata())
            assertEquals(1, keyStore.discardCount)
            assertEquals(0, transport.postCalls.size)
            assertEquals(0, transport.putCalls.size)
        }
    }
}
