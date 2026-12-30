package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.auth.DeviceKeyTierOverrideStepUpProvider
import com.ttmuse.sentinel.auth.TierOverrideMutationCoordinator
import com.ttmuse.sentinel.auth.TierOverrideStepUpProof
import com.ttmuse.sentinel.auth.TierOverrideStepUpProvider
import com.ttmuse.sentinel.crypto.AndroidStepUpKeyStore
import com.ttmuse.sentinel.crypto.BiometricCryptoSigner
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.StagingStepUpKey
import com.ttmuse.sentinel.crypto.StepUpKeyError
import com.ttmuse.sentinel.crypto.StepUpKeyMetadata
import com.ttmuse.sentinel.crypto.StepUpKeyStoring
import com.ttmuse.sentinel.model.StepUpKeyRotationReason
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

    private class CountingAuthenticator(private val allowed: Boolean = true) : BiometricAuthenticator {
        var calls = 0
        override fun isAvailable(): Pair<Boolean, String?> = allowed to if (allowed) null else "unavailable"
        override suspend fun prompt(title: String, subtitle: String): BiometricGateResult {
            calls += 1
            return if (allowed) BiometricGateResult.Allowed(true, "ok") else BiometricGateResult.Denied("denied")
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

    private fun keyChallengeResponse(challenge: String = "reg-chal-1"): HttpResponse =
        HttpResponse(
            200,
            JSONObject()
                .put("rp_id", "gate.example.test")
                .put("device_id", "dev-1")
                .put("challenge", challenge)
                .put("expires_at", "2026-12-30T09:02:00Z")
                .toString()
        )

    private fun registerKeyResponse(stepUpKeyId: String, rotated: Boolean, reason: String): HttpResponse =
        HttpResponse(
            200,
            JSONObject()
                .put("rp_id", "gate.example.test")
                .put("device_id", "dev-1")
                .put("step_up_key_id", stepUpKeyId)
                .put("registered_at", "2026-12-30T09:00:00Z")
                .put("rotated", rotated)
                .put("rotation_reason", reason)
                .put(
                    "broadcast",
                    JSONObject()
                        .put("attempted_devices", 1)
                        .put("sent_devices", 1)
                        .put("skipped", 0)
                        .put("failed", 0)
                        .put("unconfigured", false)
                )
                .toString()
        )

    @Test
    fun canonicalStepUpPreimagesMatchFrozenServerContractByteForByte() {
        val registerPreimage = String(
            CanonicalPayloads.buildStepUpKeyRegisterDevicePreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                keyId = "pk_legacy",
                stepUpKeyId = "pk_stepup",
                stepUpPublicKeyX963B64 = "BPubKey==",
                challenge = "reg-chal-1",
                rotationReason = "initial",
                signedAt = "2026-12-30T09:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-step-up-key-register-v1\ngate.example.test\ndev-1\npk_legacy\npk_stepup\nBPubKey==\nreg-chal-1\ninitial\n2026-12-30T09:00:00Z\n",
            registerPreimage
        )

        val popPreimage = String(
            CanonicalPayloads.buildStepUpKeyPopPreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                stepUpKeyId = "pk_stepup",
                stepUpPublicKeyX963B64 = "BPubKey==",
                challenge = "reg-chal-1",
                signedAt = "2026-12-30T09:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-step-up-key-pop-v1\ngate.example.test\ndev-1\npk_stepup\nBPubKey==\nreg-chal-1\n2026-12-30T09:00:00Z\n",
            popPreimage
        )

        val rotatePrevPreimage = String(
            CanonicalPayloads.buildStepUpKeyRotatePrevPreimage(
                rpId = "gate.example.test",
                deviceId = "dev-1",
                prevStepUpKeyId = "pk_old",
                stepUpKeyId = "pk_new",
                stepUpPublicKeyX963B64 = "BPubKey==",
                challenge = "reg-chal-2",
                signedAt = "2026-12-30T09:00:00Z"
            ),
            Charsets.UTF_8
        )
        assertEquals(
            "sentinel-gate-step-up-key-rotate-prev-v1\ngate.example.test\ndev-1\npk_old\npk_new\nBPubKey==\nreg-chal-2\n2026-12-30T09:00:00Z\n",
            rotatePrevPreimage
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
    fun firstDowngradeRequestsKeyChallengeRegistersInitialKeyWithDualSignaturesAndNoDoublePrompt() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val signer = FakeBiometricCryptoSigner()
        val neverCalledAuth = CountingAuthenticator()
        var registeredStepUpKeyId: String? = null
        var registeredRequestJson: JSONObject? = null

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/key/challenge") -> {
                        assertEquals("dev-1", JSONObject(body).getString("device_id"))
                        keyChallengeResponse("reg-chal-init-1")
                    }
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        val req = JSONObject(body)
                        registeredRequestJson = req
                        registeredStepUpKeyId = req.getString("step_up_key_id")
                        registerKeyResponse(registeredStepUpKeyId!!, rotated = false, reason = "initial")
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
        // key/challenge + key + downgrade challenge
        assertEquals(3, transport.postCalls.size)
        assertEquals(1, keyStore.generateCount)
        assertEquals(1, keyStore.promoteCount)
        assertEquals(1, transport.putCalls.size)

        val reg = registeredRequestJson!!
        assertEquals("reg-chal-init-1", reg.getString("challenge"))
        assertEquals("initial", reg.getString("rotation_reason"))
        assertFalse(reg.has("previous_step_up_signature_der_b64"))

        val regDevPreimage = CanonicalPayloads.buildStepUpKeyRegisterDevicePreimage(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_device_1",
            stepUpKeyId = reg.getString("step_up_key_id"),
            stepUpPublicKeyX963B64 = reg.getString("step_up_public_key_x963_b64"),
            challenge = "reg-chal-init-1",
            rotationReason = "initial",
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
            challenge = "reg-chal-init-1",
            signedAt = "2026-12-30T09:00:00Z"
        )
        assertTrue(
            verifyWith(
                keyStore.activeKeyPair!!,
                regPopPreimage,
                Base64.getDecoder().decode(reg.getString("step_up_pop_signature_der_b64"))
            )
        )
    }

    @Test
    fun voluntaryRotationIncludesValidPreviousStepUpCoSignature() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val oldMeta = keyStore.seedActiveKey()
        val oldKp = keyStore.activeKeyPair!!
        val signer = FakeBiometricCryptoSigner()
        var reqJson: JSONObject? = null

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/key/challenge") ->
                        keyChallengeResponse("reg-chal-vol-1")
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        val req = JSONObject(body)
                        reqJson = req
                        registerKeyResponse(req.getString("step_up_key_id"), rotated = true, reason = "voluntary")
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

        val newMeta = provider.registerStepUpKey(
            endpointRaw = "https://gate.example.test:8443",
            deviceId = "dev-1",
            rotationReason = StepUpKeyRotationReason.VOLUNTARY
        )

        assertTrue(newMeta.keyId != oldMeta.keyId)
        val reg = reqJson!!
        assertEquals("voluntary", reg.getString("rotation_reason"))
        assertEquals("reg-chal-vol-1", reg.getString("challenge"))
        assertTrue(reg.has("previous_step_up_signature_der_b64"))

        val prevPreimage = CanonicalPayloads.buildStepUpKeyRotatePrevPreimage(
            rpId = "gate.example.test",
            deviceId = "dev-1",
            prevStepUpKeyId = oldMeta.keyId,
            stepUpKeyId = newMeta.keyId,
            stepUpPublicKeyX963B64 = newMeta.publicKeyX963B64,
            challenge = "reg-chal-vol-1",
            signedAt = "2026-12-30T09:00:00Z"
        )
        assertTrue(
            verifyWith(
                oldKp,
                prevPreimage,
                Base64.getDecoder().decode(reg.getString("previous_step_up_signature_der_b64"))
            )
        )
    }

    @Test
    fun keyInvalidatedDuringPostBiometricSignUsesInvalidationRecoveryOnceAndSucceeds() = runBlocking {
        val deviceKp = generateDeviceKeyPair()
        val keyStore = FakeStepUpKeyStore()
        val oldKey = keyStore.seedActiveKey()
        val signer = FakeBiometricCryptoSigner(
            errorQueue = mutableListOf(StepUpKeyError.KeyInvalidated(), null, null)
        )
        var currentServerKeyId = oldKey.keyId
        var challengeCount = 0
        var registerCount = 0
        var recordedReason: String? = null

        val transport = FakeTransport(
            postHandler = { url, body ->
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/key/challenge") ->
                        keyChallengeResponse("reg-chal-rec-1")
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
                        val req = JSONObject(body)
                        recordedReason = req.getString("rotation_reason")
                        currentServerKeyId = req.getString("step_up_key_id")
                        registerKeyResponse(currentServerKeyId, rotated = true, reason = "invalidation_recovery")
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
        assertEquals("invalidation_recovery", recordedReason)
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
                    url.endsWith("/api/v1/tier-overrides/step-up/key/challenge") ->
                        keyChallengeResponse("reg-chal-drift")
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") ->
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
                    url.endsWith("/api/v1/tier-overrides/step-up/key") -> {
                        registerCount += 1
                        val id = JSONObject(body).getString("step_up_key_id")
                        registerKeyResponse(id, rotated = true, reason = "invalidation_recovery")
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
                when {
                    url.endsWith("/api/v1/tier-overrides/step-up/challenge") ->
                        HttpResponse(
                            403,
                            """{"error":{"code":"step_up_key_not_registered","message":"missing"}}"""
                        )
                    url.endsWith("/api/v1/tier-overrides/step-up/key/challenge") ->
                        keyChallengeResponse("reg-chal-cancel")
                    else -> error("should not upload cancelled rotation")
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
            assertEquals(existingKey.keyId, keyStore.peekKeyMetadata()?.keyId)
            assertEquals(0, keyStore.promoteCount)
            assertEquals(1, keyStore.discardCount)
            assertEquals(0, transport.putCalls.size)
        }
    }

    @Test
    fun passkeyFallbackRunsOnBiometricUnavailableButNeverOnUserCancel() = runBlocking {
        val transport = FakeTransport(
            postHandler = { _, _ -> error("unused") },
            putHandler = { _, _ -> HttpResponse(200, sampleResponseJson) }
        )
        val client = GateClient(transport)
        val fallbackAuth = CountingAuthenticator(allowed = true)
        var fallbackCalls = 0
        val passkeyFallback = object : TierOverrideStepUpProvider {
            override suspend fun obtainActionBoundStepUp(
                endpointRaw: String,
                deviceId: String,
                changeId: String,
                category: String,
                target: String
            ): TierOverrideStepUpProof {
                fallbackCalls += 1
                return TierOverrideStepUpProof.Passkey(
                    TierOverridePasskeyAssertion("chal-pk", "cred-1", "cd", "ad", "sig")
                )
            }
        }

        // Case 1: BiometricUnavailable -> falls back to passkey (with separate biometric gate check).
        val unavailablePrimary = object : TierOverrideStepUpProvider {
            override val requiresSeparateBiometricPrompt: Boolean = false
            override suspend fun obtainActionBoundStepUp(
                endpointRaw: String,
                deviceId: String,
                changeId: String,
                category: String,
                target: String
            ): TierOverrideStepUpProof = throw StepUpKeyError.BiometricUnavailable("no strong biometric")
        }
        val coord1 = TierOverrideMutationCoordinator(
            biometricGate = BiometricPolicyGate(fallbackAuth),
            stepUpProvider = unavailablePrimary,
            fallbackStepUpProvider = passkeyFallback
        )
        coord1.submit(
            gateClient = client,
            endpointRaw = "https://gate.example.test:8443",
            rpId = "gate.example.test",
            deviceId = "dev-1",
            keyId = "pk_1",
            category = "merge",
            currentTier = TierOverrideLevel.ORANGE,
            targetTier = TierOverrideLevel.GREEN,
            resetToDefault = false,
            changeId = "chg-fb",
            signedAt = "2026-12-30T09:00:00Z",
            signPreimage = { "REVSU0lH" }
        )
        assertEquals(1, fallbackCalls)
        assertEquals(1, fallbackAuth.calls)
        val putBody = JSONObject(transport.putCalls.first().second)
        assertTrue(putBody.has("passkey_assertion"))
        assertFalse(putBody.has("device_key_step_up"))

        // Case 2: UserCancelled -> MUST fail closed and NEVER fall back to passkey.
        val cancelledPrimary = object : TierOverrideStepUpProvider {
            override val requiresSeparateBiometricPrompt: Boolean = false
            override suspend fun obtainActionBoundStepUp(
                endpointRaw: String,
                deviceId: String,
                changeId: String,
                category: String,
                target: String
            ): TierOverrideStepUpProof = throw StepUpKeyError.UserCancelled("user cancelled")
        }
        val coord2 = TierOverrideMutationCoordinator(
            biometricGate = BiometricPolicyGate(fallbackAuth),
            stepUpProvider = cancelledPrimary,
            fallbackStepUpProvider = passkeyFallback
        )
        try {
            coord2.submit(
                gateClient = client,
                endpointRaw = "https://gate.example.test:8443",
                rpId = "gate.example.test",
                deviceId = "dev-1",
                keyId = "pk_1",
                category = "merge",
                currentTier = TierOverrideLevel.ORANGE,
                targetTier = TierOverrideLevel.GREEN,
                resetToDefault = false,
                changeId = "chg-fb-cancel",
                signedAt = "2026-12-30T09:00:00Z",
                signPreimage = { "REVSU0lH" }
            )
            fail("Expected UserCancelled without fallback")
        } catch (_: StepUpKeyError.UserCancelled) {
            assertEquals(1, fallbackCalls)
        }
    }
}
