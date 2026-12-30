package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.DecisionOutcomeResponse
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.SignedAutopilotToggleRequest
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.model.PasskeyAuthOptionsResponse
import com.ttmuse.sentinel.model.RegisterStepUpKeyRequest
import com.ttmuse.sentinel.model.RegisterStepUpKeyResponse
import com.ttmuse.sentinel.model.StepUpKeyChallengeResponse
import com.ttmuse.sentinel.model.TierOverrideActionBinding
import com.ttmuse.sentinel.model.TierOverrideStepUpChallengeResponse
import com.ttmuse.sentinel.model.TierOverridesResponse
import com.ttmuse.sentinel.model.UpdateAutopilotPreferencesRequest
import com.ttmuse.sentinel.model.UpdateTierOverrideRequest
import com.ttmuse.sentinel.model.WellKnownConfig
import org.json.JSONArray
import org.json.JSONObject

data class EventsSnapshot(
    val events: List<GateEvent>,
    val latestCursor: Long? = null,
    val instanceId: String? = null,
    val syncEpoch: String? = null,
    val syncSeq: Long? = null,
    val oldestRetainedSeq: Long? = null
)

class GateClient(
    private val transport: HttpTransport,
    private val allowDebugLoopbackHttp: Boolean = false
) {
    companion object {
        const val HEADER_LATEST_CURSOR = "x-sentinel-latest-cursor"
        const val HEADER_INSTANCE_ID = "x-sentinel-instance-id"
        const val HEADER_SYNC_EPOCH = "x-sentinel-sync-epoch"
        const val HEADER_SYNC_SEQ = "x-sentinel-sync-seq"
        const val HEADER_OLDEST_RETAINED_SEQ = "x-sentinel-oldest-retained-seq"
    }
    fun discoverGate(endpointRaw: String): WellKnownConfig {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/.well-known/sentinel-gate")
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return WellKnownConfig.fromJson(JSONObject(resp.body))
    }

    fun listEventsSnapshot(
        endpointRaw: String,
        since: Long? = null,
        status: EventStatus? = EventStatus.PENDING,
        locale: String? = null
    ): EventsSnapshot {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val params = buildList {
            if (since != null && since > 0L) add("since=$since")
            if (status != null) add("status=${status.wireValue}")
            locale?.trim()?.takeIf { it.isNotEmpty() }?.let { add("locale=${UrlNormalizer.encodeQueryValue(it)}") }
        }.joinToString("&")
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/events", params.ifBlank { null })
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        val arr = JSONArray(resp.body)
        val events = buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(GateEvent.fromJson(arr.getJSONObject(i)))
            }
        }
        val lowerHeaders = resp.headers.entries.associate { (k, v) -> k.lowercase() to v }
        val latestCursor = lowerHeaders[HEADER_LATEST_CURSOR]
            ?.trim()
            ?.toLongOrNull()
            ?.takeIf { it >= 0L }
        val instanceId = lowerHeaders[HEADER_INSTANCE_ID]
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val syncEpoch = lowerHeaders[HEADER_SYNC_EPOCH]
            ?.trim()
            ?.takeIf { it.isNotEmpty() }
        val syncSeq = lowerHeaders[HEADER_SYNC_SEQ]
            ?.trim()
            ?.toLongOrNull()
            ?.takeIf { it >= 0L }
        val oldestRetainedSeq = lowerHeaders[HEADER_OLDEST_RETAINED_SEQ]
            ?.trim()
            ?.toLongOrNull()
            ?.takeIf { it >= 0L }
        return EventsSnapshot(
            events = events,
            latestCursor = latestCursor,
            instanceId = instanceId,
            syncEpoch = syncEpoch,
            syncSeq = syncSeq,
            oldestRetainedSeq = oldestRetainedSeq
        )
    }

    fun listEvents(
        endpointRaw: String,
        since: Long? = null,
        status: EventStatus? = EventStatus.PENDING,
        locale: String? = null
    ): List<GateEvent> = listEventsSnapshot(endpointRaw, since, status, locale).events

    fun getEvent(
        endpointRaw: String,
        eventId: String,
        locale: String? = null
    ): GateEvent {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val query = locale?.trim()?.takeIf { it.isNotEmpty() }?.let { "locale=${UrlNormalizer.encodeQueryValue(it)}" }
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/events/$eventId", query)
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return GateEvent.fromJson(JSONObject(resp.body))
    }

    fun submitDecision(
        endpointRaw: String,
        request: SignedDecisionRequest
    ): DecisionOutcomeResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/decisions")
        val resp = transport.postJson(url, request.toJson().toString())
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return DecisionOutcomeResponse.fromJson(JSONObject(resp.body))
    }

    fun getAutopilotStatus(endpointRaw: String): AutopilotStatusResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/autopilot")
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return AutopilotStatusResponse.fromJson(JSONObject(resp.body))
    }

    fun setAutopilotMode(
        endpointRaw: String,
        request: SignedAutopilotToggleRequest
    ): AutopilotStatusResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/autopilot")
        val resp = transport.postJson(url, request.toJson().toString())
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return AutopilotStatusResponse.fromJson(JSONObject(resp.body))
    }

    fun updateAutopilotPreferences(
        endpointRaw: String,
        request: UpdateAutopilotPreferencesRequest,
        bearerToken: String? = null
    ): AutopilotStatusResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/autopilot")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val resp = transport.putJson(url, request.toJson().toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return AutopilotStatusResponse.fromJson(JSONObject(resp.body))
    }

    fun getTierOverrides(
        endpointRaw: String,
        bearerToken: String? = null
    ): TierOverridesResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/tier-overrides")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val resp = transport.get(url, headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return TierOverridesResponse.fromJson(JSONObject(resp.body))
    }

    fun updateTierOverride(
        endpointRaw: String,
        request: UpdateTierOverrideRequest,
        bearerToken: String? = null
    ): TierOverridesResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/tier-overrides")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val resp = transport.putJson(url, request.toJson().toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return TierOverridesResponse.fromJson(JSONObject(resp.body))
    }

    /**
     * Requests a single-use, action-bound WebAuthn assertion challenge for a tier downgrade (`#460` AC1).
     */
    fun requestPasskeyAuthOptions(
        endpointRaw: String,
        deviceId: String,
        actionBinding: TierOverrideActionBinding? = null,
        bearerToken: String? = null
    ): PasskeyAuthOptionsResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/passkey/auth/options")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val body = JSONObject().put("device_id", deviceId).apply {
            if (actionBinding != null) {
                put("action_binding", actionBinding.toJson())
            }
        }
        val resp = transport.postJson(url, body.toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return PasskeyAuthOptionsResponse.fromJson(JSONObject(resp.body))
    }

    /**
     * Requests a single-use challenge before registering or rotating a dedicated biometric-bound
     * step-up key (`POST /api/v1/tier-overrides/step-up/key/challenge`, `#547`).
     */
    fun requestStepUpKeyChallenge(
        endpointRaw: String,
        deviceId: String,
        bearerToken: String? = null
    ): StepUpKeyChallengeResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/tier-overrides/step-up/key/challenge")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val body = JSONObject().put("device_id", deviceId)
        val resp = transport.postJson(url, body.toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return StepUpKeyChallengeResponse.fromJson(JSONObject(resp.body))
    }

    /**
     * Registers or rotates a dedicated biometric-bound step-up P-256 public key for tier
     * downgrades (`POST /api/v1/tier-overrides/step-up/key`, `#547`).
     */
    fun registerStepUpKey(
        endpointRaw: String,
        request: RegisterStepUpKeyRequest,
        bearerToken: String? = null
    ): RegisterStepUpKeyResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/tier-overrides/step-up/key")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val resp = transport.postJson(url, request.toJson().toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return RegisterStepUpKeyResponse.fromJson(JSONObject(resp.body))
    }

    /**
     * Requests a single-use, action-bound step-up challenge for a tier downgrade
     * (`POST /api/v1/tier-overrides/step-up/challenge`, `#547`).
     */
    fun requestTierOverrideStepUpChallenge(
        endpointRaw: String,
        deviceId: String,
        actionBinding: TierOverrideActionBinding,
        bearerToken: String? = null
    ): TierOverrideStepUpChallengeResponse {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/tier-overrides/step-up/challenge")
        val headers = if (!bearerToken.isNullOrBlank()) {
            mapOf("Authorization" to "Bearer $bearerToken")
        } else {
            emptyMap()
        }
        val body = JSONObject()
            .put("device_id", deviceId)
            .put("action_binding", actionBinding.toJson())
        val resp = transport.postJson(url, body.toString(), headers)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return TierOverrideStepUpChallengeResponse.fromJson(JSONObject(resp.body))
    }
}
