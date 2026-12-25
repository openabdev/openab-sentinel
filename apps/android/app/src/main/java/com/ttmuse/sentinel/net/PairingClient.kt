package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.crypto.DeviceKeyStoring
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
    val keyInfo: DeviceKeyInfo
)

interface PairingClientProtocol {
    fun pair(endpointRaw: String, deviceName: String? = null, simulated: Boolean = false): PairingResult
    fun revokeDevice(endpointRaw: String, deviceId: String)
}

/**
 * Live pairing client implementing the frozen `libnearpush` flow:
 * 1. `POST /api/v1/pairing/options`
 * 2. Generate non-exportable EC P-256 device key (StrongBox preferred, TEE fallback)
 * 3. Sign `sentinel-gate-pairing-v1` PoP preimage
 * 4. `POST /api/v1/pairing/complete` (201 Created) and verify echoed enrollment fields
 */
class PairingClient(
    private val transport: HttpTransport,
    private val keyStore: DeviceKeyStoring,
    private val allowDebugLoopbackHttp: Boolean = false
) : PairingClientProtocol {

    override fun pair(
        endpointRaw: String,
        deviceName: String?,
        simulated: Boolean
    ): PairingResult {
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
        val keyInfo = keyStore.enrollNewKey()
        try {
            val preimage = CanonicalPayloads.buildPairingPreimage(
                rpId = options.rpId,
                tailnetIdentity = options.tailnetIdentity,
                deviceId = deviceId,
                keyId = keyInfo.keyId,
                challenge = options.challenge
            )
            val sigDer = keyStore.sign(preimage)
            val sigB64 = Base64.getEncoder().encodeToString(sigDer)

            val completeUrl = UrlNormalizer.buildUrl(baseUrl, "/api/v1/pairing/complete")
            val completeBody = JSONObject()
                .put("device_id", deviceId)
                .put("key_id", keyInfo.keyId)
                .put("public_key_x963_b64", keyInfo.publicKeyX963B64)
                .put("challenge", options.challenge)
                .put("challenge_signature_der_b64", sigB64)
                .put("simulated", simulated)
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
                keyInfo = keyInfo
            )
        } catch (e: Exception) {
            runCatching { keyStore.deleteKey() }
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

    private fun requireNonEmpty(field: String, value: String) {
        if (value.isBlank()) throw IllegalArgumentException("Missing required field: $field")
    }
}
