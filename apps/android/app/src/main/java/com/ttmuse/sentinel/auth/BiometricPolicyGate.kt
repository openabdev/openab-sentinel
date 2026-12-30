package com.ttmuse.sentinel.auth

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.TierOverrideActionBinding
import com.ttmuse.sentinel.model.TierOverrideDeviceKeyStepUp
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridePasskeyAssertion
import com.ttmuse.sentinel.model.TierOverridesResponse
import com.ttmuse.sentinel.model.UpdateTierOverrideRequest
import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.StepUpKeyError
import com.ttmuse.sentinel.net.GateClient
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume

sealed class BiometricGateResult {
    /** Proceed with signing; [verified] is true iff owner presence was actually verified. */
    data class Allowed(val verified: Boolean, val methodLabel: String) : BiometricGateResult()

    /** Fail-closed: do NOT sign. */
    data class Denied(val reason: String, val unavailable: Boolean = false) : BiometricGateResult()
}

interface BiometricAuthenticator {
    fun isAvailable(): Pair<Boolean, String?>
    suspend fun prompt(title: String, subtitle: String): BiometricGateResult
}

/**
 * Evaluates the #130 4-tier owner-presence policy and gates approve signatures only.
 * - `deny` NEVER prompts biometrics at any tier (returns Allowed(verified = false)).
 * - When policy requires biometrics for `approve` and biometrics are unavailable,
 *   this gate FAILS CLOSED (never silently approves).
 *
 * Security trade-off (v1): Biometrics are enforced as a UI-layer gate via
 * `BiometricPrompt` without a `CryptoObject` / `setUserAuthenticationRequired(true)`
 * binding on the Android Keystore key. This is an accepted v1 trade-off so a single
 * enrolled EC P-256 key can serve #130's dynamic 4-tier policy (where `deny` never
 * prompts and `approve` prompts conditionally by risk tier). Hardware-bound
 * `CryptoObject` signing can be evaluated as a future hardening enhancement.
 */
class BiometricPolicyGate(
    private val authenticator: BiometricAuthenticator
) {
    suspend fun authorize(
        policy: BiometricPolicy,
        decision: DecisionKind,
        risk: RiskLevel,
        eventId: String
    ): BiometricGateResult {
        if (decision == DecisionKind.DENY) {
            return BiometricGateResult.Allowed(verified = false, methodLabel = "Deny bypass (policy)")
        }

        if (!policy.requiresBiometric(decision, risk)) {
            return BiometricGateResult.Allowed(verified = false, methodLabel = "Policy bypass (${policy.wireValue})")
        }

        val (available, reason) = authenticator.isAvailable()
        if (!available) {
            return BiometricGateResult.Denied(
                reason = reason ?: "Biometrics unavailable — approval blocked (fail-closed).",
                unavailable = true
            )
        }

        return authenticator.prompt(
            title = "Approve Gate Event",
            subtitle = "Verify owner presence to approve $eventId (${risk.displayLabel})"
        )
    }

    /**
     * Dedicated biometric prompt for switching the live Autopilot mode (`#296`).
     * Always fails closed when biometrics are unavailable.
     */
    suspend fun authorizeAutopilot(targetLabel: String): BiometricGateResult {
        val (available, reason) = authenticator.isAvailable()
        if (!available) {
            return BiometricGateResult.Denied(
                reason = reason ?: "Biometrics unavailable — Autopilot switch blocked (fail-closed).",
                unavailable = true
            )
        }
        return authenticator.prompt(
            title = "Switch Autopilot to $targetLabel",
            subtitle = "Confirm owner presence (in-memory only; reverts on restart)"
        )
    }

    /**
     * Enforces biometric owner-presence verification before any tier downgrade (`#460`).
     * - Upgrades and no-ops bypass biometric prompting.
     * - Downgrades ALWAYS fail closed when biometrics are unavailable or cancelled.
     */
    suspend fun authorizeTierChange(
        category: String,
        currentTier: TierOverrideLevel,
        targetTier: TierOverrideLevel
    ): BiometricGateResult {
        if (!currentTier.isDowngradeTo(targetTier)) {
            return BiometricGateResult.Allowed(verified = false, methodLabel = "Tier upgrade bypass")
        }
        val (available, reason) = authenticator.isAvailable()
        if (!available) {
            return BiometricGateResult.Denied(
                reason = reason ?: "Biometrics unavailable — tier downgrade blocked (fail-closed).",
                unavailable = true
            )
        }
        return authenticator.prompt(
            title = "Confirm Tier Downgrade",
            subtitle = "Lower $category (${currentTier.displayLabel} -> ${targetTier.displayLabel}); notifies all devices"
        )
    }
}

/**
 * Real Android BiometricPrompt authenticator requiring BIOMETRIC_STRONG.
 */
class AndroidBiometricAuthenticator(
    private val activity: FragmentActivity
) : BiometricAuthenticator {

    private val allowedAuthenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG

    override fun isAvailable(): Pair<Boolean, String?> {
        val manager = BiometricManager.from(activity)
        return when (manager.canAuthenticate(allowedAuthenticators)) {
            BiometricManager.BIOMETRIC_SUCCESS -> true to null
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                false to "No biometric hardware available — approval blocked."
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                false to "Biometric hardware temporarily unavailable — approval blocked."
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                false to "No strong biometric enrolled — enroll in device Settings first."
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                false to "Biometric security update required — approval blocked."
            else -> false to "Biometric verification unavailable — approval blocked."
        }
    }

    override suspend fun prompt(title: String, subtitle: String): BiometricGateResult =
        suspendCancellableCoroutine { cont ->
            val executor = ContextCompat.getMainExecutor(activity)
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle(title)
                .setSubtitle(subtitle)
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(allowedAuthenticators)
                .build()

            val biometricPrompt = BiometricPrompt(
                activity,
                executor,
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                        if (cont.isActive) {
                            cont.resume(
                                BiometricGateResult.Allowed(
                                    verified = true,
                                    methodLabel = "Android BiometricPrompt (Strong)"
                                )
                            )
                        }
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        if (cont.isActive) {
                            cont.resume(BiometricGateResult.Denied(errString.toString()))
                        }
                    }

                    override fun onAuthenticationFailed() {
                        // BiometricPrompt stays open for retry; do not resume yet.
                    }
                }
            )

            activity.runOnUiThread {
                biometricPrompt.authenticate(promptInfo)
            }
            cont.invokeOnCancellation {
                activity.runOnUiThread { biometricPrompt.cancelAuthentication() }
            }
        }
}


/**
 * Step-up proof attached to a tier-override downgrade request (`#460`, `#547`).
 * [DeviceKey] and [Passkey] are mutually exclusive on the wire.
 */
sealed class TierOverrideStepUpProof {
    data class DeviceKey(val proof: TierOverrideDeviceKeyStepUp) : TierOverrideStepUpProof()
    data class Passkey(val assertion: TierOverridePasskeyAssertion) : TierOverrideStepUpProof()
}

/**
 * Provides a fresh, single-use, action-bound step-up proof for tier downgrades (`#460`, `#547`).
 */
interface TierOverrideStepUpProvider {
    /**
     * True when the provider does NOT perform its own hardware-bound biometric prompt and
     * therefore requires [BiometricPolicyGate.authorizeTierChange] beforehand.
     *
     * Dedicated Android Keystore step-up keys (`#547` Option 2) override this to `false`
     * because signing is directly gated by `BiometricPrompt.CryptoObject`.
     */
    val requiresSeparateBiometricPrompt: Boolean
        get() = true

    suspend fun obtainActionBoundStepUp(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ): TierOverrideStepUpProof
}

/**
 * Coordinates signed `PUT /api/v1/tier-overrides` mutations on Android (`#460` AC1/AC5, `#547`).
 * - Upgrades/no-ops sign and submit directly (no step-up prompt).
 * - Downgrades obtain a fresh single-use, action-bound proof via [TierOverrideStepUpProvider]
 *   (and enforce [BiometricPolicyGate.authorizeTierChange] when the provider requires a separate
 *   prompt).
 */
class TierOverrideMutationCoordinator(
    private val biometricGate: BiometricPolicyGate,
    private val stepUpProvider: TierOverrideStepUpProvider?,
    private val fallbackStepUpProvider: TierOverrideStepUpProvider? = null
) {
    suspend fun submit(
        gateClient: GateClient,
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        keyId: String,
        category: String,
        currentTier: TierOverrideLevel,
        targetTier: TierOverrideLevel,
        resetToDefault: Boolean,
        changeId: String,
        signedAt: String,
        signPreimage: (ByteArray) -> String,
        bearerToken: String? = null
    ): TierOverridesResponse {
        val targetStr = if (resetToDefault) "default" else targetTier.wireValue
        val proof: TierOverrideStepUpProof? = if (currentTier.isDowngradeTo(targetTier)) {
            val provider = stepUpProvider
                ?: throw SecurityException("Step-up provider is not configured on this device.")
            suspend fun runProvider(active: TierOverrideStepUpProvider): TierOverrideStepUpProof {
                if (active.requiresSeparateBiometricPrompt) {
                    val auth = biometricGate.authorizeTierChange(category, currentTier, targetTier)
                    if (auth !is BiometricGateResult.Allowed || !auth.verified) {
                        val reason = (auth as? BiometricGateResult.Denied)?.reason
                            ?: "Biometric verification required to lower action tier."
                        throw SecurityException(reason)
                    }
                }
                return active.obtainActionBoundStepUp(
                    endpointRaw = endpointRaw,
                    deviceId = deviceId,
                    changeId = changeId,
                    category = category,
                    target = targetStr
                )
            }
            try {
                runProvider(provider)
            } catch (err: Exception) {
                val fallback = fallbackStepUpProvider
                val canFallback = fallback != null &&
                    (err is StepUpKeyError.BiometricUnavailable || err is StepUpKeyError.HardwareKeyRequired)
                if (canFallback) {
                    runProvider(fallback!!)
                } else {
                    throw err
                }
            }
        } else {
            null
        }
        val preimage = CanonicalPayloads.buildTierOverridePreimage(
            rpId = rpId,
            deviceId = deviceId,
            keyId = keyId,
            changeId = changeId,
            category = category,
            target = targetStr,
            signedAt = signedAt
        )
        val sigB64 = signPreimage(preimage)
        val req = UpdateTierOverrideRequest(
            rpId = rpId,
            deviceId = deviceId,
            keyId = keyId,
            changeId = changeId,
            category = category,
            tier = if (resetToDefault) null else targetTier,
            resetToDefault = resetToDefault,
            signedAt = signedAt,
            signatureDerB64 = sigB64,
            passkeyAssertion = (proof as? TierOverrideStepUpProof.Passkey)?.assertion,
            deviceKeyStepUp = (proof as? TierOverrideStepUpProof.DeviceKey)?.proof
        )
        return gateClient.updateTierOverride(endpointRaw, req, bearerToken = bearerToken)
    }
}
