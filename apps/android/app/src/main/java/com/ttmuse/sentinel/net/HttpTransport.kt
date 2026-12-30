package com.ttmuse.sentinel.net

import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.util.concurrent.TimeUnit

data class HttpResponse(
    val code: Int,
    val body: String,
    val headers: Map<String, String> = emptyMap()
)

/**
 * Minimal HTTP transport abstraction so unit tests and Demo Mode can inject
 * deterministic or strictly failing transports with zero real network egress.
 */
interface HttpTransport {
    fun get(url: String, headers: Map<String, String> = emptyMap()): HttpResponse
    fun postJson(url: String, jsonBody: String, headers: Map<String, String> = emptyMap()): HttpResponse
    fun patchJson(url: String, jsonBody: String, headers: Map<String, String> = emptyMap()): HttpResponse =
        throw UnsupportedOperationException("PATCH not implemented")
    fun putJson(url: String, jsonBody: String, headers: Map<String, String> = emptyMap()): HttpResponse =
        throw UnsupportedOperationException("PUT not implemented")
    fun delete(url: String, headers: Map<String, String> = emptyMap()): HttpResponse
}

class GateHttpException(val statusCode: Int, val errorCode: String?, message: String) : Exception(message) {
    /**
     * Returns true when the server rejected a decision because the hold event has already expired
     * (`HTTP 410 Gone` or error envelope code `event_expired`).
     */
    val isEventExpiredError: Boolean
        get() = statusCode == 410 || errorCode?.equals("event_expired", ignoreCase = true) == true

    /**
     * Returns true when the server rejected a decision because the event was already resolved
     * by another device or Autopilot (exact server error envelope code `already_resolved`,
     * returned with HTTP `409 Conflict`).
     *
     * Does NOT match other `409` codes such as `replay_conflict`, `device_already_enrolled`,
     * or `device_limit_reached`, and does NOT perform loose message substring matching.
     */
    val isAlreadyResolvedError: Boolean
        get() = statusCode == 409 && errorCode == "already_resolved"

    /**
     * Returns true when the server rejected a decision because the hold event no longer exists
     * on the server (exact server error envelope code `event_not_found`, returned with HTTP `404`).
     *
     * Does NOT match `device_not_found` (a device/pairing error that must surface normally),
     * non-404 status codes, different casing, or loose message substrings.
     */
    val isEventNotFoundError: Boolean
        get() = statusCode == 404 && errorCode == "event_not_found"

    /**
     * Returns true when the server rejected a tier-override step-up challenge because no
     * dedicated biometric-bound step-up key is registered for the device (`#547`).
     */
    val isStepUpKeyNotRegisteredError: Boolean
        get() = statusCode == 403 && errorCode == "step_up_key_not_registered"
}

/**
 * Production OkHttp transport:
 * - Refuses all 3xx redirects so signed payloads and pairing proofs are never forwarded.
 * - No cookie jar, no HTTP cache.
 */
class OkHttpTransport(
    val client: OkHttpClient = defaultClient()
) : HttpTransport {

    companion object {
        private val JSON_MEDIA = "application/json; charset=utf-8".toMediaType()

        fun defaultClient(): OkHttpClient = OkHttpClient.Builder()
            .followRedirects(false)
            .followSslRedirects(false)
            .connectTimeout(15, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(20, TimeUnit.SECONDS)
            .build()

        fun parseErrorEnvelope(code: Int, body: String): GateHttpException {
            return try {
                val env = JSONObject(body).optJSONObject("error")
                val errCode = env?.optString("code")
                val errMsg = env?.optString("message")
                GateHttpException(
                    statusCode = code,
                    errorCode = errCode,
                    message = errMsg?.takeIf { it.isNotBlank() } ?: "HTTP $code"
                )
            } catch (_: Exception) {
                GateHttpException(statusCode = code, errorCode = null, message = "HTTP $code")
            }
        }
    }

    override fun get(url: String, headers: Map<String, String>): HttpResponse {
        val builder = Request.Builder().url(url).get().header("Accept", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        return execute(builder.build())
    }

    override fun postJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        val builder = Request.Builder()
            .url(url)
            .post(jsonBody.toRequestBody(JSON_MEDIA))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        return execute(builder.build())
    }

    override fun patchJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        val builder = Request.Builder()
            .url(url)
            .patch(jsonBody.toRequestBody(JSON_MEDIA))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        return execute(builder.build())
    }

    override fun putJson(url: String, jsonBody: String, headers: Map<String, String>): HttpResponse {
        val builder = Request.Builder()
            .url(url)
            .put(jsonBody.toRequestBody(JSON_MEDIA))
            .header("Accept", "application/json")
            .header("Content-Type", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        return execute(builder.build())
    }

    override fun delete(url: String, headers: Map<String, String>): HttpResponse {
        val builder = Request.Builder().url(url).delete().header("Accept", "application/json")
        headers.forEach { (k, v) -> builder.header(k, v) }
        return execute(builder.build())
    }

    private fun execute(request: Request): HttpResponse {
        client.newCall(request).execute().use { resp ->
            if (resp.code in 300..399) {
                throw GateHttpException(resp.code, "redirect_rejected", "HTTP redirects are rejected (${resp.code})")
            }
            val headerMap = buildMap<String, String> {
                for (i in 0 until resp.headers.size) {
                    put(resp.headers.name(i).lowercase(), resp.headers.value(i))
                }
            }
            return HttpResponse(
                code = resp.code,
                body = resp.body?.string().orEmpty(),
                headers = headerMap
            )
        }
    }
}
