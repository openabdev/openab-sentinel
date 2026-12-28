package com.ttmuse.sentinel.net

import java.net.URI
import java.net.URLEncoder
import java.nio.charset.StandardCharsets

sealed class UrlValidationError(message: String) : Exception(message) {
    class InvalidEndpoint(raw: String) : UrlValidationError("Invalid endpoint URL: $raw")
    class InsecureScheme(scheme: String) : UrlValidationError("Only HTTPS endpoints are allowed (got $scheme)")
}

/**
 * Normalizes and validates Sentinel Gate endpoint URLs:
 * - Enforces HTTPS (optional HTTP loopback only when [allowDebugLoopbackHttp] is true).
 * - Strips query, fragment, and trailing slashes.
 * - Derives WebSocket URL (`/api/v1/events/stream?since=<cursor>`).
 */
object UrlNormalizer {
    fun normalizeBaseUrl(raw: String, allowDebugLoopbackHttp: Boolean = false): String {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) throw UrlValidationError.InvalidEndpoint(raw)

        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            throw UrlValidationError.InvalidEndpoint(raw)
        }

        val scheme = uri.scheme?.lowercase() ?: throw UrlValidationError.InvalidEndpoint(raw)
        val host = uri.host?.takeIf { it.isNotBlank() } ?: throw UrlValidationError.InvalidEndpoint(raw)

        if (scheme != "https") {
            val isLoopback = host.equals("localhost", ignoreCase = true) ||
                host == "127.0.0.1" ||
                host == "::1" ||
                host == "[::1]"
            if (!(allowDebugLoopbackHttp && scheme == "http" && isLoopback)) {
                throw UrlValidationError.InsecureScheme(scheme)
            }
        }

        var path = uri.rawPath ?: ""
        while (path.endsWith("/")) {
            path = path.dropLast(1)
        }

        val portPart = if (uri.port != -1) ":${uri.port}" else ""
        val formattedHost = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
        return "$scheme://$formattedHost$portPart$path"
    }

    fun buildUrl(baseUrl: String, path: String, query: String? = null): String {
        val cleanBase = baseUrl.trimEnd('/')
        val cleanPath = if (path.startsWith("/")) path else "/$path"
        return if (query.isNullOrBlank()) "$cleanBase$cleanPath" else "$cleanBase$cleanPath?$query"
    }

    internal fun encodeQueryValue(value: String): String =
        URLEncoder.encode(value, StandardCharsets.UTF_8.name()).replace("+", "%20")

    fun buildEventsStreamUrl(
        baseUrl: String,
        sinceCursor: Long?,
        locale: String? = null
    ): String {
        val wsBase = toWsBaseUrl(baseUrl)
        val query = buildList {
            sinceCursor?.takeIf { it > 0L }?.let { add("since=$it") }
            locale?.trim()?.takeIf { it.isNotEmpty() }?.let { add("locale=${encodeQueryValue(it)}") }
        }.joinToString("&").ifBlank { null }
        return buildUrl(wsBase, "/api/v1/events/stream", query)
    }

    /**
     * Builds the `#422` sync protocol WebSocket URL (`/api/v1/events/stream?protocol=sync`).
     */
    fun buildSyncEventsStreamUrl(
        baseUrl: String,
        locale: String? = null
    ): String {
        val wsBase = toWsBaseUrl(baseUrl)
        val query = buildList {
            add("protocol=sync")
            locale?.trim()?.takeIf { it.isNotEmpty() }?.let { add("locale=${encodeQueryValue(it)}") }
        }.joinToString("&")
        return buildUrl(wsBase, "/api/v1/events/stream", query)
    }

    private fun toWsBaseUrl(baseUrl: String): String = when {
        baseUrl.startsWith("https://") -> "wss://" + baseUrl.removePrefix("https://")
        baseUrl.startsWith("http://") -> "ws://" + baseUrl.removePrefix("http://")
        else -> baseUrl
    }
}
