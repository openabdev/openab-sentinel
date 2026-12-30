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
import java.util.UUID

/**
 * Production [TierOverrideStepUpProvider] backed by a dedicated biometric-bound Android Keystore
 * P-256 key (`#547` Option 2):
 *
 * 1. Ensures a dedicated hardware-backed step-up key exists locally and is registered on the
 *    server via `POST /api/v1/tier-overrides/step-up/key` (authenticated by the enrolled legacy
 *    device key plus a real `BiometricPrompt.CryptoObject` proof-of-possession signature from
 *    a staging-alias key).
 * 2. Requests a single-use, action-bound challenge via `POST /api/v1/tier-overrides/step-up/challenge`.
 * 3. Allows at most **one** registration/rotation attempt across all recovery triggers
 *    (missing key, `403 step_up_key_not_registered`, local/server key drift, or
 *    `KeyPermanentlyInvalidatedException` during `prepareSignature()` or post-biometric `sign()`).
 * 4. Fails closed on repeated mismatch, repeated invalidation, hardware-backing failure, or cancel.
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
    private val bearerTokenProvider: () -> String? = { null },
    private val nonceProvider: () -> String = { UUID.randomUUID().toString().replace("-", "").take(16) }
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

        var registrationAttempted = false

        suspend fun registerOnce(subtitle: String) {
            if (registrationAttempted) {
                throw StepUpKeyError.SigningFailed(
                    "Step-up key registration retry limit reached; please try again."
                )
            }
            registrationAttempted = true
            registerStepUpKey(endpointRaw, deviceId, reasonSubtitle = subtitle)
        }

        var challengeResp: TierOverrideStepUpChallengeResponse = if (stepUpKeyStore.peekKeyMetadata() == null) {
            registerOnce("Register hardware-bound step-up key for $category")
            requestChallenge(endpointRaw, deviceId, binding)
        } else {
            try {
                requestChallenge(endpointRaw, deviceId, binding)
            } catch (err: GateHttpException) {
                if (err.isStepUpKeyNotRegisteredError && !registrationAttempted) {
                    registerOnce("Register hardware-bound step-up key for $category")
                    requestChallenge(endpointRaw, deviceId, binding)
                } else {
                    throw err
                }
            }
        }

        // Single recovery loop covering drift + prepareSignature()/sign()-stage KeyInvalidated.
        while (true) {
            val localKey = stepUpKeyStore.peekKeyMetadata()
            if (localKey == null || localKey.keyId != challengeResp.stepUpKeyId) {
                if (registrationAttempted) {
                    throw StepUpKeyError.KeyIdMismatch(
                        expected = challengeResp.stepUpKeyId,
                        actual = localKey?.keyId
                    )
                }
                registerOnce("Rotate hardware-bound step-up key for $category")
                challengeResp = requestChallenge(endpointRaw, deviceId, binding)
                val updatedLocal = stepUpKeyStore.peekKeyMetadata()
                if (updatedLocal == null || updatedLocal.keyId != challengeResp.stepUpKeyId) {
                    throw StepUpKeyError.KeyIdMismatch(
                        expected = challengeResp.stepUpKeyId,
                        actual = updatedLocal?.keyId
                    )
                }
            }

            try {
                val signature = stepUpKeyStore.prepareSignature()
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
            } catch (err: StepUpKeyError.KeyInvalidated) {
                if (registrationAttempted) {
                    throw err
                }
                registerOnce("Re-register step-up key after biometric change")
                challengeResp = requestChallenge(endpointRaw, deviceId, binding)
                val updatedLocal = stepUpKeyStore.peekKeyMetadata()
                if (updatedLocal == null || updatedLocal.keyId != challengeResp.stepUpKeyId) {
                    throw StepUpKeyError.KeyIdMismatch(
                        expected = challengeResp.stepUpKeyId,
                        actual = updatedLocal?.keyId
                    )
                }
            }
        }
    }

    /**
     * Generates a fresh hardware-verified biometric-bound step-up key under a staging alias,
     * proves possession via `BiometricPrompt.CryptoObject`, signs the registration authorization
     * with the enrolled legacy device key, and uploads it to `POST /api/v1/tier-overrides/step-up/key`.
     *
     * Only promotes the staging alias to active after the server accepts registration; on any
     * failure or cancel, discards the staging alias (best-effort) so the existing active key
     * remains intact and the original exception is never masked.
     */
    suspend fun registerStepUpKey(
        endpointRaw: String,
        deviceId: String,
        reasonSubtitle: String = "Bind this device's biometrics to authorize tier downgrades"
    ): StepUpKeyMetadata {
        val rpId = rpIdProvider()
        val enrolledKeyId = enrolledKeyIdProvider()
        val signedAt = nowRfc3339()

        val staging = stepUpKeyStore.generateStagingKey(nonceProvider())
        try {
            val metadata = staging.metadata
            val popSignature = staging.prepareSignature()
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
            staging.promote()
            return metadata
        } catch (err: Exception) {
            runCatching { staging.discard() }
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
