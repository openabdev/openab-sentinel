package com.ttmuse.sentinel.auth

import com.ttmuse.sentinel.crypto.BiometricCryptoSigner
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.StepUpKeyError
import com.ttmuse.sentinel.crypto.StepUpKeyMetadata
import com.ttmuse.sentinel.crypto.StepUpKeyStoring
import com.ttmuse.sentinel.model.RegisterStepUpKeyRequest
import com.ttmuse.sentinel.model.TierOverrideActionBinding
import com.ttmuse.sentinel.model.TierOverrideDeviceKeyStepUp
import com.ttmuse.sentinel.model.TierOverrideStepUpChallengeResponse
import com.ttmuse.sentinel.net.GateClient
import com.ttmuse.sentinel.net.GateHttpException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.util.Base64

/**
 * Production [TierOverrideStepUpProvider] backed by a dedicated biometric-bound Android Keystore
 * P-256 key (`#547` Option 2):
 *
 * 1. Ensures a dedicated step-up key exists locally and is registered on the server via
 *    `POST /api/v1/tier-overrides/step-up/key` (authenticated by the enrolled legacy device key
 *    plus a real `BiometricPrompt.CryptoObject` proof-of-possession signature from the new key).
 * 2. Requests a single-use, action-bound challenge via `POST /api/v1/tier-overrides/step-up/challenge`.
 *    - If the server returns `403 step_up_key_not_registered`, registers/rotates once and retries.
 * 3. Initializes a `SHA256withECDSA` `Signature` from the dedicated step-up key.
 *    - If Android reports `KeyPermanentlyInvalidatedException` ([StepUpKeyError.KeyInvalidated]),
 *      deletes the invalidated key, re-registers a fresh key once, re-requests a challenge, and
 *      re-initializes the signature.
 * 4. Signs the canonical step-up preimage using `BiometricPrompt.CryptoObject(signature)`
 *    (hardware-bound owner presence, never a UI-only gate).
 */
class DeviceKeyTierOverrideStepUpProvider(
    private val gateClientProvider: () -> GateClient,
    private val stepUpKeyStore: StepUpKeyStoring,
    private val biometricSigner: BiometricCryptoSigner,
    private val enrolledKeyIdProvider: () -> String,
    private val rpIdProvider: () -> String,
    private val signWithEnrolledDeviceKey: (ByteArray) -> ByteArray,
    private val nowRfc3339: () -> String = { CanonicalPayloads.formatRfc3339UtcSeconds() },
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val bearerTokenProvider: () -> String? = { null }
) : TierOverrideStepUpProvider {

    override val requiresSeparateBiometricPrompt: Boolean = false

    override suspend fun obtainActionBoundStepUp(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ): TierOverrideStepUpProof {
        val (available, reason) = biometricSigner.isAvailable()
        if (!available) {
            throw StepUpKeyError.BiometricUnavailable(
                reason ?: "Strong biometrics unavailable — tier downgrade blocked (fail-closed)."
            )
        }

        val binding = TierOverrideActionBinding(
            changeId = changeId,
            category = category,
            target = target
        )

        val localKey = stepUpKeyStore.peekKeyMetadata()
        var challengeResp: TierOverrideStepUpChallengeResponse = if (localKey == null) {
            registerStepUpKey(endpointRaw, deviceId, reasonSubtitle = "Register hardware-bound step-up key for $category")
            requestChallenge(endpointRaw, deviceId, binding)
        } else {
            try {
                requestChallenge(endpointRaw, deviceId, binding)
            } catch (err: GateHttpException) {
                if (err.isStepUpKeyNotRegisteredError) {
                    registerStepUpKey(endpointRaw, deviceId, reasonSubtitle = "Register hardware-bound step-up key for $category")
                    requestChallenge(endpointRaw, deviceId, binding)
                } else {
                    throw err
                }
            }
        }

        // Guard against local/server step-up key drift or biometric enrollment invalidation.
        var signature = try {
            val currentLocal = stepUpKeyStore.peekKeyMetadata()
            if (currentLocal == null || currentLocal.keyId != challengeResp.stepUpKeyId) {
                registerStepUpKey(endpointRaw, deviceId, reasonSubtitle = "Rotate hardware-bound step-up key for $category")
                challengeResp = requestChallenge(endpointRaw, deviceId, binding)
            }
            stepUpKeyStore.prepareSignature()
        } catch (_: StepUpKeyError.KeyInvalidated) {
            stepUpKeyStore.deleteKey()
            registerStepUpKey(endpointRaw, deviceId, reasonSubtitle = "Re-register step-up key after biometric change")
            challengeResp = requestChallenge(endpointRaw, deviceId, binding)
            stepUpKeyStore.prepareSignature()
        }

        val preimage = CanonicalPayloads.buildTierOverrideStepUpPreimage(
            rpId = challengeResp.rpId,
            deviceId = challengeResp.deviceId,
            stepUpKeyId = challengeResp.stepUpKeyId,
            changeId = changeId,
            category = category,
            target = target,
            challenge = challengeResp.challenge
        )

        val sigBytes = biometricSigner.signWithBiometric(
            signature = signature,
            preimage = preimage,
            title = "Confirm Tier Downgrade",
            subtitle = "Lower $category to $target; notifies all devices"
        )

        return TierOverrideStepUpProof.DeviceKey(
            TierOverrideDeviceKeyStepUp(
                challenge = challengeResp.challenge,
                signatureDerB64 = Base64.getEncoder().encodeToString(sigBytes)
            )
        )
    }

    /**
     * Generates a fresh biometric-bound step-up key, proves possession via
     * `BiometricPrompt.CryptoObject`, signs the registration authorization with the enrolled
     * legacy device key, and uploads it to `POST /api/v1/tier-overrides/step-up/key`.
     */
    suspend fun registerStepUpKey(
        endpointRaw: String,
        deviceId: String,
        reasonSubtitle: String = "Bind this device's biometrics to authorize tier downgrades"
    ): StepUpKeyMetadata {
        val rpId = rpIdProvider()
        val enrolledKeyId = enrolledKeyIdProvider()
        val signedAt = nowRfc3339()

        val metadata = stepUpKeyStore.generateKey()
        try {
            val popSignature = stepUpKeyStore.prepareSignature()
            val popPreimage = CanonicalPayloads.buildStepUpKeyPopPreimage(
                rpId = rpId,
                deviceId = deviceId,
                stepUpKeyId = metadata.keyId,
                stepUpPublicKeyX963B64 = metadata.publicKeyX963B64,
                signedAt = signedAt
            )
            val popSigBytes = biometricSigner.signWithBiometric(
                signature = popSignature,
                preimage = popPreimage,
                title = "Enable Step-Up Key",
                subtitle = reasonSubtitle
            )

            val devicePreimage = CanonicalPayloads.buildStepUpKeyRegisterDevicePreimage(
                rpId = rpId,
                deviceId = deviceId,
                keyId = enrolledKeyId,
                stepUpKeyId = metadata.keyId,
                stepUpPublicKeyX963B64 = metadata.publicKeyX963B64,
                signedAt = signedAt
            )
            val deviceSigBytes = withContext(ioDispatcher) {
                signWithEnrolledDeviceKey(devicePreimage)
            }

            val req = RegisterStepUpKeyRequest(
                rpId = rpId,
                deviceId = deviceId,
                keyId = enrolledKeyId,
                stepUpKeyId = metadata.keyId,
                stepUpPublicKeyX963B64 = metadata.publicKeyX963B64,
                signedAt = signedAt,
                deviceSignatureDerB64 = Base64.getEncoder().encodeToString(deviceSigBytes),
                stepUpPopSignatureDerB64 = Base64.getEncoder().encodeToString(popSigBytes)
            )

            withContext(ioDispatcher) {
                gateClientProvider().registerStepUpKey(
                    endpointRaw = endpointRaw,
                    request = req,
                    bearerToken = bearerTokenProvider()
                )
            }
            return metadata
        } catch (err: Exception) {
            // Do not leave an unregistered/abandoned step-up key behind on failure or cancel.
            stepUpKeyStore.deleteKey()
            throw err
        }
    }

    private suspend fun requestChallenge(
        endpointRaw: String,
        deviceId: String,
        binding: TierOverrideActionBinding
    ): TierOverrideStepUpChallengeResponse = withContext(ioDispatcher) {
        gateClientProvider().requestTierOverrideStepUpChallenge(
            endpointRaw = endpointRaw,
            deviceId = deviceId,
            actionBinding = binding,
            bearerToken = bearerTokenProvider()
        )
    }
}
