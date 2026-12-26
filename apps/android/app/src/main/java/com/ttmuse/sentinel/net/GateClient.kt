package com.ttmuse.sentinel.net

import com.ttmuse.sentinel.model.DecisionOutcomeResponse
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.SignedDecisionRequest
import com.ttmuse.sentinel.model.WellKnownConfig
import org.json.JSONArray
import org.json.JSONObject

class GateClient(
    private val transport: HttpTransport,
    private val allowDebugLoopbackHttp: Boolean = false
) {
    fun discoverGate(endpointRaw: String): WellKnownConfig {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/.well-known/sentinel-gate")
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        return WellKnownConfig.fromJson(JSONObject(resp.body))
    }

    fun listEvents(
        endpointRaw: String,
        since: Long? = null,
        status: EventStatus? = EventStatus.PENDING
    ): List<GateEvent> {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val params = buildList {
            if (since != null && since > 0L) add("since=$since")
            if (status != null) add("status=${status.wireValue}")
        }.joinToString("&")
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/events", params.ifBlank { null })
        val resp = transport.get(url)
        if (resp.code != 200) {
            throw OkHttpTransport.parseErrorEnvelope(resp.code, resp.body)
        }
        val arr = JSONArray(resp.body)
        return buildList(arr.length()) {
            for (i in 0 until arr.length()) {
                add(GateEvent.fromJson(arr.getJSONObject(i)))
            }
        }
    }

    fun getEvent(endpointRaw: String, eventId: String): GateEvent {
        val baseUrl = UrlNormalizer.normalizeBaseUrl(endpointRaw, allowDebugLoopbackHttp)
        val url = UrlNormalizer.buildUrl(baseUrl, "/api/v1/events/$eventId")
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
}
