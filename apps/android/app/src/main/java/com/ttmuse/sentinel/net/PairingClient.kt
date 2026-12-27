package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.crypto.KeyAliasPolicy
import com.ttmuse.sentinel.crypto.KeyStoreError
import com.ttmuse.sentinel.crypto.KeyStoreProvider
import com.ttmuse.sentinel.model.EnrolledDeviceProfile
import com.ttmuse.sentinel.model.PairingOptionsResponse
import org.json.JSONObject
import java.util.Base64
import java.util.UUID

data class PairingResult(
    val normalizedEndpoint: String,
    val profile: EnrolledDeviceProfile,
    val rpId: String,
    val rpName: String,
    val keyInfo: DeviceKeyInfo,
    val keyAlias: String
)

interface PairingClientProtocol {
    fun pair(endpointRaw: String, deviceName: String? = null, simulated: Boolean = false): PairingResult
    fun revokeDevice(endpointRaw: String, deviceId: String)
    fun updateFcmToken(endpointRaw: String, deviceId: String, fcmToken: String) {}
    fun clearFcmToken(endpointRaw: String, deviceId: String) {}
}

/**
 * Live pairing client implementing the frozen `sentinel-gate-core` flow:
 * 1. `POST /api/v1/pairing/options`
 * 2. Generate a fresh non-exportable EC P-256 candidate key under a pending alias
 *    (so any existing working key for this endpoint is NEVER overwritten until
 *    `/api/v1/pairing/complete` accepts the new enrollment)
 * 3. Enforce hardware-backed key requirement (fail closed before `/pairing/complete`
 *    unless explicitly opted into debug-only simulated mode)
 * 4. Sign `sentinel-gate-pairing-v1` PoP preimage
 * 5. `POST /api/v1/pairing/complete` (201 Created) and verify echoed enrollment fields
 * 6. On any error/rejection, delete ONLY the candidate alias.
 */
class PairingClient(
    private val transport: HttpTransport,
    private val keyStoreProvider: KeyStoreProvider,
    private val allowSimulatedKey: Boolean = false,
    private val allowDebugLoopbackHttp: Boolean = false
) : PairingClientProtocol {

    override fun pair(
        endpointRaw: String,
        deviceName: String?,
        simulated: Boolean
    ): PairingResult {
        if (simulated && !allowSimulatedKey) {
            throw IllegalStateException("Simulated pairing is disabled in production builds.")
        }

        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val optionsUrl = UrlNormalizer.buildUrl(baseUrl, "/api/v1/pairing/options")
        val optionsBody = JSONObject().apply {
            if (!deviceName.isNullOrBlank()) put("device_name", deviceName)
        }.toString()

        val optionsResp = transport.postJson(optionsUrl, optionsBody)
        if (optionsResp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(optionsResp.code, optionsResp.body)
        }
        val options = PairingOptionsResponse.fromJson(JSONObject(optionsResp.body))
        requireNonEmpty("rp_id", options.rpId)
        requireNonEmpty("challenge", options.challenge)
        requireNonEmpty("tailnet_identity", options.tailnetIdentity)

        val deviceId = "android-${UUID.randomUUID().toString().lowercase()}"
        val candidateAlias = KeyAliasPolicy.candidateAliasForEndpoint(
            normalizedEndpoint = baseUrl,
            nonce = UUID.randomUUID().toString()
        )
        val candidateKeyStore = keyStoreProvider.forAlias(candidateAlias)
        val keyInfo = candidateKeyStore.enrollNewKey()
        try {
            // Production pairing MUST fail closed on software/unknown/unavailable keys
            // BEFORE calling /api/v1/pairing/complete.
            val useSimulated = if (keyInfo.isProductionHardware) {
                simulated
            } else {
                if (simulated && allowSimulatedKey) {
                    true
                } else {
                    throw KeyStoreError.HardwareKeyRequired(
                        keySource = keyInfo.keySource,
                        label = keyInfo.securityLevelLabel
                    )
                }
            }

            val preimage = CanonicalPayloads.buildPairingPreimage(
                rpId = options.rpId,
                tailnetIdentity = options.tailnetIdentity,
                deviceId = deviceId,
                keyId = keyInfo.keyId,
                challenge = options.challenge
            )
            val sigDer = candidateKeyStore.sign(preimage)
            val sigB64 = Base64.getEncoder().encodeToString(sigDer)

            val completeUrl = UrlNormalizer.buildUrl(baseUrl, "/api/v1/pairing/complete")
            val completeBody = JSONObject()
                .put("device_id", deviceId)
                .put("key_id", keyInfo.keyId)
                .put("public_key_x963_b64", keyInfo.publicKeyX963B64)
                .put("challenge", options.challenge)
                .put("challenge_signature_der_b64", sigB64)
                .put("simulated", useSimulated)
                .toString()

            val completeResp = transport.postJson(completeUrl, completeBody)
            if (completeResp.code != 201) {
                throw OkHttpTransport.parseErrorEnvelope(completeResp.code, completeResp.body)
            }
            val profile = EnrolledDeviceProfile.fromJson(JSONObject(completeResp.body))
            if (profile.revoked) {
                throw IllegalStateException("Server returned revoked device profile")
            }
            if (profile.deviceId != deviceId) {
                throw IllegalStateException("Enrollment mismatch: device_id")
            }
            if (profile.keyId != keyInfo.keyId) {
                throw IllegalStateException("Enrollment mismatch: key_id")
            }
            if (profile.tailnetIdentity.trim().lowercase() != options.tailnetIdentity.trim().lowercase()) {
                throw IllegalStateException("Enrollment mismatch: tailnet_identity")
            }
            if (profile.publicKeyX963B64.trim() != keyInfo.publicKeyX963B64.trim()) {
                throw IllegalStateException("Enrollment mismatch: public_key_x963_b64")
            }

            return PairingResult(
                normalizedEndpoint = baseUrl,
                profile = profile,
                rpId = options.rpId,
                rpName = options.rpName,
                keyInfo = keyInfo,
                keyAlias = candidateAlias
            )
        } catch (e: Exception) {
            runCatching { candidateKeyStore.deleteKey() }
            throw e
        }
    }

    override fun revokeDevice(endpointRaw: String, deviceId: String) {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        requireNonEmpty("device_id", deviceId)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/devices/$deviceId")
        val resp = transport.delete(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        val obj = JSONObject(resp.body)
        if (obj.optString("device_id") != deviceId || !obj.optBoolean("revoked", false)) {
            throw IllegalStateException("Server did not confirm device revocation")
        }
    }

    override fun updateFcmToken(endpointRaw: String, deviceId: String, fcmToken: String) {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        requireNonEmpty("device_id", deviceId)
        requireNonEmpty("fcm_token", fcmToken)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/devices/$deviceId/fcm")
        val body = JSONObject().put("fcm_token", fcmToken).toString()
        val resp = transport.patchJson(url, body)
        if (resp.code != 200 && resp.code != 204) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
    }

    override fun clearFcmToken(endpointRaw: String, deviceId: String) {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        requireNonEmpty("device_id", deviceId)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/devices/$deviceId/fcm")
        val resp = transport.delete(url)
        if (resp.code != 200 && resp.code != 204 && resp.code != 404) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
    }

    private fun requireNonEmpty(field: String, value: String) {
        if (value.isBlank()) throw IllegalArgumentException("Missing required field: $field")
    }
}
