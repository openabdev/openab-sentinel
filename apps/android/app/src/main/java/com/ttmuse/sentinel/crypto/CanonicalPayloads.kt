package com.ttmuse.sentinel.crypto

import com.ttmuse.sentinel.model.DecisionKind
import java.math.BigInteger
import java.security.MessageDigest
import java.security.interfaces.ECPublicKey
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Frozen canonical preimage builders and X9.63 P-256 helpers matching
 * `crates/sentinel-gate-core/src/crypto.rs` byte-for-byte.
 */
object CanonicalPayloads {
    const val DECISION_DOMAIN = "sentinel-gate-decision-v1"
    const val PAIRING_DOMAIN = "sentinel-gate-pairing-v1"
    const val AUTOPILOT_DOMAIN = "sentinel-gate-autopilot-v1"
    const val TIER_OVERRIDE_DOMAIN = "sentinel-gate-tier-override-v1"
    const val TIER_OVERRIDE_STEP_UP_DOMAIN = "sentinel-gate-tier-override-step-up-v1"
    const val STEP_UP_KEY_REGISTER_DOMAIN = "sentinel-gate-step-up-key-register-v1"
    const val STEP_UP_KEY_POP_DOMAIN = "sentinel-gate-step-up-key-pop-v1"
    const val STEP_UP_KEY_ROTATE_PREV_DOMAIN = "sentinel-gate-step-up-key-rotate-prev-v1"

    private val RFC3339_SECONDS: DateTimeFormatter =
        DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss'Z'").withZone(ZoneOffset.UTC)

    fun validatePreimageField(name: String, value: String) {
        if (value.trim().isEmpty()) {
            throw IllegalArgumentException("preimage field '$name' must not be empty")
        }
        if (value.contains('\n') || value.contains('\r')) {
            throw IllegalArgumentException("preimage field '$name' must not contain CR or LF")
        }
    }

    /**
     * Frozen canonical decision preimage:
     * ```
     * sentinel-gate-decision-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {key_id}\n
     * {decision_id}\n
     * {event_id}\n
     * {decision}\n
     * {signed_at}\n
     * ```
     */
    fun buildDecisionPreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        decisionId: String,
        eventId: String,
        decision: DecisionKind,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("key_id", keyId)
        validatePreimageField("decision_id", decisionId)
        validatePreimageField("event_id", eventId)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(DECISION_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(keyId).append('\n')
            append(decisionId).append('\n')
            append(eventId).append('\n')
            append(decision.wireValue).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Frozen canonical pairing proof-of-possession preimage:
     * ```
     * sentinel-gate-pairing-v1\n
     * {rp_id}\n
     * {tailnet_identity}\n
     * {device_id}\n
     * {key_id}\n
     * {challenge}\n
     * ```
     */
    fun buildPairingPreimage(
        rpId: String,
        tailnetIdentity: String,
        deviceId: String,
        keyId: String,
        challenge: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("tailnet_identity", tailnetIdentity)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("key_id", keyId)
        validatePreimageField("challenge", challenge)

        val text = buildString {
            append(PAIRING_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(tailnetIdentity).append('\n')
            append(deviceId).append('\n')
            append(keyId).append('\n')
            append(challenge).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical Autopilot mode toggle preimage matching `crates/sentinel-gate-core/src/crypto.rs`:
     * ```
     * sentinel-gate-autopilot-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {key_id}\n
     * {change_id}\n
     * {mode}\n
     * {signed_at}\n
     * ```
     */
    fun buildAutopilotPreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        changeId: String,
        mode: com.ttmuse.sentinel.model.AutopilotMode,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("key_id", keyId)
        validatePreimageField("change_id", changeId)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(AUTOPILOT_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(keyId).append('\n')
            append(changeId).append('\n')
            append(mode.wireValue).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical tier override update preimage matching `crates/sentinel-gate-core/src/crypto.rs`:
     * ```
     * sentinel-gate-tier-override-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {key_id}\n
     * {change_id}\n
     * {category}\n
     * {target}\n
     * {signed_at}\n
     * ```
     */
    fun buildTierOverridePreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        changeId: String,
        category: String,
        target: String,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("key_id", keyId)
        validatePreimageField("change_id", changeId)
        validatePreimageField("category", category)
        validatePreimageField("target", target)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(TIER_OVERRIDE_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(keyId).append('\n')
            append(changeId).append('\n')
            append(category).append('\n')
            append(target).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical challenge-bound step-up preimage signed by the dedicated biometric-bound
     * step-up key (`#547`), matching `crates/sentinel-gate-core/src/crypto.rs`:
     * ```
     * sentinel-gate-tier-override-step-up-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {step_up_key_id}\n
     * {change_id}\n
     * {category}\n
     * {target}\n
     * {challenge}\n
     * ```
     */
    fun buildTierOverrideStepUpPreimage(
        rpId: String,
        deviceId: String,
        stepUpKeyId: String,
        changeId: String,
        category: String,
        target: String,
        challenge: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("step_up_key_id", stepUpKeyId)
        validatePreimageField("change_id", changeId)
        validatePreimageField("category", category)
        validatePreimageField("target", target)
        validatePreimageField("challenge", challenge)

        val text = buildString {
            append(TIER_OVERRIDE_STEP_UP_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(stepUpKeyId).append('\n')
            append(changeId).append('\n')
            append(category).append('\n')
            append(target).append('\n')
            append(challenge).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical preimage signed by the enrolled legacy device key to authorize registration or
     * rotation of a dedicated biometric-bound step-up key (`#547`):
     * ```
     * sentinel-gate-step-up-key-register-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {key_id}\n
     * {step_up_key_id}\n
     * {step_up_public_key_x963_b64}\n
     * {challenge}\n
     * {rotation_reason}\n
     * {signed_at}\n
     * ```
     */
    fun buildStepUpKeyRegisterDevicePreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        rotationReason: String,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("key_id", keyId)
        validatePreimageField("step_up_key_id", stepUpKeyId)
        validatePreimageField("step_up_public_key_x963_b64", stepUpPublicKeyX963B64)
        validatePreimageField("challenge", challenge)
        validatePreimageField("rotation_reason", rotationReason)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(STEP_UP_KEY_REGISTER_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(keyId).append('\n')
            append(stepUpKeyId).append('\n')
            append(stepUpPublicKeyX963B64).append('\n')
            append(challenge).append('\n')
            append(rotationReason).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical proof-of-possession preimage signed by the NEW dedicated biometric-bound
     * step-up key via `BiometricPrompt.CryptoObject` during registration or rotation (`#547`):
     * ```
     * sentinel-gate-step-up-key-pop-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {step_up_key_id}\n
     * {step_up_public_key_x963_b64}\n
     * {challenge}\n
     * {signed_at}\n
     * ```
     */
    fun buildStepUpKeyPopPreimage(
        rpId: String,
        deviceId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("step_up_key_id", stepUpKeyId)
        validatePreimageField("step_up_public_key_x963_b64", stepUpPublicKeyX963B64)
        validatePreimageField("challenge", challenge)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(STEP_UP_KEY_POP_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(stepUpKeyId).append('\n')
            append(stepUpPublicKeyX963B64).append('\n')
            append(challenge).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    /**
     * Canonical co-signature preimage signed by the PREVIOUS dedicated step-up key during a
     * voluntary rotation (`#547`):
     * ```
     * sentinel-gate-step-up-key-rotate-prev-v1\n
     * {rp_id}\n
     * {device_id}\n
     * {prev_step_up_key_id}\n
     * {step_up_key_id}\n
     * {step_up_public_key_x963_b64}\n
     * {challenge}\n
     * {signed_at}\n
     * ```
     */
    fun buildStepUpKeyRotatePrevPreimage(
        rpId: String,
        deviceId: String,
        prevStepUpKeyId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        signedAt: String
    ): ByteArray {
        validatePreimageField("rp_id", rpId)
        validatePreimageField("device_id", deviceId)
        validatePreimageField("prev_step_up_key_id", prevStepUpKeyId)
        validatePreimageField("step_up_key_id", stepUpKeyId)
        validatePreimageField("step_up_public_key_x963_b64", stepUpPublicKeyX963B64)
        validatePreimageField("challenge", challenge)
        validatePreimageField("signed_at", signedAt)

        val text = buildString {
            append(STEP_UP_KEY_ROTATE_PREV_DOMAIN).append('\n')
            append(rpId).append('\n')
            append(deviceId).append('\n')
            append(prevStepUpKeyId).append('\n')
            append(stepUpKeyId).append('\n')
            append(stepUpPublicKeyX963B64).append('\n')
            append(challenge).append('\n')
            append(signedAt).append('\n')
        }
        return text.toByteArray(Charsets.UTF_8)
    }

    fun formatRfc3339UtcSeconds(instant: Instant = Instant.now()): String =
        RFC3339_SECONDS.format(instant)

    /**
     * Encodes an EC P-256 public key into uncompressed ANSI X9.63 format:
     * 65 bytes = `0x04 || X(32 bytes BE) || Y(32 bytes BE)`.
     */
    fun encodeX963P256PublicKey(publicKey: ECPublicKey): ByteArray {
        val out = ByteArray(65)
        out[0] = 0x04
        val x = bigIntToFixed32(publicKey.w.affineX)
        val y = bigIntToFixed32(publicKey.w.affineY)
        System.arraycopy(x, 0, out, 1, 32)
        System.arraycopy(y, 0, out, 33, 32)
        return out
    }

    internal fun bigIntToFixed32(value: BigInteger): ByteArray {
        val raw = value.toByteArray()
        return when {
            raw.size == 32 -> raw
            raw.size == 33 && raw[0] == 0.toByte() -> raw.copyOfRange(1, 33)
            raw.size < 32 -> {
                val out = ByteArray(32)
                System.arraycopy(raw, 0, out, 32 - raw.size, raw.size)
                out
            }
            else -> throw IllegalArgumentException("P-256 coordinate exceeds 32 bytes: ${raw.size}")
        }
    }

    /**
     * Derives a stable, preimage-safe `key_id` matching iOS (`pk_<first 8 bytes SHA-256 hex>`).
     */
    fun deriveKeyId(x963Bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(x963Bytes)
        val hex = StringBuilder(16)
        for (i in 0 until 8) {
            hex.append(String.format("%02x", digest[i]))
        }
        return "pk_$hex"
    }
}
