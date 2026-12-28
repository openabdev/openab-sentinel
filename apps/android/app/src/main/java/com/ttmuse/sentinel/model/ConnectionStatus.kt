package com.ttmuse.sentinel.model

import java.net.URI
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

enum class ConnectionTransportMode(val displayName: String) {
    WEBSOCKET("WebSocket"),
    APNS("APNs"),
    DEMO("Demo")
}

enum class ConnectionIndicatorTone(val colorHex: String) {
    GREEN("#22C55E"),
    AMBER("#F59E0B"),
    RED("#EF4444"),
    GREY("#9CA3AF")
}

enum class ConnectionPhase {
    DEMO,
    NO_PROFILE,
    CONNECTING,
    CONNECTED,
    RECONNECTING,
    DISCONNECTED
}

data class ConnectionStatusSnapshot(
    val phase: ConnectionPhase,
    val transportMode: ConnectionTransportMode,
    val endpointUrl: String? = null,
    val profileLabel: String? = null,
    val lastConnectedAtMillis: Long? = null,
    val lastError: String? = null
)

data class ResolvedConnectionPhase(
    val phase: ConnectionPhase,
    val lastError: String? = null
)

data class ConnectionStatusPresentation(
    val tone: ConnectionIndicatorTone,
    val colorHex: String,
    val statusLabel: String,
    val endpointShortLabel: String,
    val chipText: String,
    val transportLabel: String,
    val endpointDisplayUrl: String,
    val lastConnectedText: String,
    val lastErrorText: String?
)

object ConnectionStatusFormatter {
    private const val MAX_SHORT_LABEL_LEN = 26

    fun shortEndpointLabel(endpointUrl: String?, profileLabel: String? = null): String {
        val rawUrl = endpointUrl?.trim().orEmpty()
        val parsedHost = if (rawUrl.isNotEmpty()) extractHostLabel(rawUrl) else null
        val chosen = parsedHost ?: profileLabel?.trim()?.takeIf { it.isNotEmpty() } ?: return "Not paired"
        return truncate(chosen, MAX_SHORT_LABEL_LEN)
    }

    private fun extractHostLabel(rawUrl: String): String? {
        val candidate = if (rawUrl.contains("://")) rawUrl else "https://$rawUrl"
        return try {
            val uri = URI(candidate)
            val host = uri.host?.trim()?.takeIf { it.isNotEmpty() } ?: return fallbackHostExtract(rawUrl)
            val port = uri.port
            val isDefaultPort = port == -1 ||
                (uri.scheme.equals("https", ignoreCase = true) && port == 443) ||
                (uri.scheme.equals("http", ignoreCase = true) && port == 80) ||
                (uri.scheme.equals("wss", ignoreCase = true) && port == 443) ||
                (uri.scheme.equals("ws", ignoreCase = true) && port == 80)
            if (isDefaultPort) host else "$host:$port"
        } catch (_: Exception) {
            fallbackHostExtract(rawUrl)
        }
    }

    private fun fallbackHostExtract(rawUrl: String): String? {
        val noScheme = rawUrl.substringAfter("://", rawUrl)
        val noPath = noScheme.substringBefore('/').substringBefore('?').substringBefore('#')
        return noPath.trim().takeIf { it.isNotEmpty() }
    }

    private fun truncate(value: String, maxLen: Int): String =
        if (value.length <= maxLen) value else value.take(maxLen - 1) + "…"

    fun formatTimestamp(epochMillis: Long?): String {
        if (epochMillis == null || epochMillis <= 0L) return "Never"
        val fmt = SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
        return fmt.format(Date(epochMillis))
    }

    fun resolvePhase(
        isDemoMode: Boolean,
        isPaired: Boolean,
        keyPresent: Boolean,
        transportMode: ConnectionTransportMode = ConnectionTransportMode.WEBSOCKET,
        transportBoundToActiveEndpoint: Boolean = false,
        wsConnected: Boolean = false,
        wsConnecting: Boolean = false,
        wsHasConnectedInSession: Boolean = false,
        wsReconnectExhausted: Boolean = false,
        wsAuthFailed: Boolean = false,
        wsDisconnectDetail: String? = null
    ): ResolvedConnectionPhase {
        if (isDemoMode || transportMode == ConnectionTransportMode.DEMO) {
            return ResolvedConnectionPhase(ConnectionPhase.DEMO, null)
        }
        if (!isPaired) {
            return ResolvedConnectionPhase(ConnectionPhase.NO_PROFILE, null)
        }
        if (!keyPresent) {
            return ResolvedConnectionPhase(
                ConnectionPhase.DISCONNECTED,
                "Device key missing — re-pair required"
            )
        }

        val cleanDetail = wsDisconnectDetail?.trim()?.takeIf { it.isNotEmpty() }
        return when (transportMode) {
            ConnectionTransportMode.DEMO -> ResolvedConnectionPhase(ConnectionPhase.DEMO, null)
            ConnectionTransportMode.APNS -> ResolvedConnectionPhase(
                ConnectionPhase.DISCONNECTED,
                "APNs unavailable on this platform"
            )
            ConnectionTransportMode.WEBSOCKET -> when {
                wsConnected && transportBoundToActiveEndpoint ->
                    ResolvedConnectionPhase(ConnectionPhase.CONNECTED, null)
                wsConnected ->
                    ResolvedConnectionPhase(ConnectionPhase.DISCONNECTED, "Transport endpoint mismatch")
                wsAuthFailed ->
                    ResolvedConnectionPhase(
                        ConnectionPhase.DISCONNECTED,
                        if (cleanDetail != null) {
                            "$cleanDetail — Re-pair required"
                        } else {
                            "Authentication failed — re-pair required"
                        }
                    )
                wsReconnectExhausted ->
                    ResolvedConnectionPhase(
                        ConnectionPhase.DISCONNECTED,
                        if (cleanDetail != null) {
                            "$cleanDetail — Retrying automatically…"
                        } else {
                            "Connection failed — Retrying automatically…"
                        }
                    )
                wsConnecting && wsHasConnectedInSession ->
                    ResolvedConnectionPhase(ConnectionPhase.RECONNECTING, cleanDetail)
                wsConnecting ->
                    ResolvedConnectionPhase(
                        if (cleanDetail != null) ConnectionPhase.RECONNECTING else ConnectionPhase.CONNECTING,
                        cleanDetail
                    )
                else ->
                    ResolvedConnectionPhase(ConnectionPhase.DISCONNECTED, cleanDetail)
            }
        }
    }

    fun present(snapshot: ConnectionStatusSnapshot): ConnectionStatusPresentation {
        val tone: ConnectionIndicatorTone
        val statusLabel: String
        val endpointShortLabel: String
        val endpointDisplayUrl: String
        val transportLabel: String

        when (snapshot.phase) {
            ConnectionPhase.DEMO -> {
                tone = ConnectionIndicatorTone.GREY
                statusLabel = "Demo (Offline)"
                endpointShortLabel = "Demo"
                endpointDisplayUrl = "Demo (local only)"
                transportLabel = ConnectionTransportMode.DEMO.displayName
            }
            ConnectionPhase.NO_PROFILE -> {
                tone = ConnectionIndicatorTone.GREY
                statusLabel = "No profile"
                endpointShortLabel = "Not paired"
                endpointDisplayUrl = "None"
                transportLabel = snapshot.transportMode.displayName
            }
            ConnectionPhase.CONNECTING -> {
                tone = ConnectionIndicatorTone.AMBER
                statusLabel = "Connecting…"
                endpointShortLabel = shortEndpointLabel(snapshot.endpointUrl, snapshot.profileLabel)
                endpointDisplayUrl = snapshot.endpointUrl?.trim()?.takeIf { it.isNotEmpty() } ?: "None"
                transportLabel = snapshot.transportMode.displayName
            }
            ConnectionPhase.CONNECTED -> {
                tone = ConnectionIndicatorTone.GREEN
                statusLabel = "Connected"
                endpointShortLabel = shortEndpointLabel(snapshot.endpointUrl, snapshot.profileLabel)
                endpointDisplayUrl = snapshot.endpointUrl?.trim()?.takeIf { it.isNotEmpty() } ?: "None"
                transportLabel = snapshot.transportMode.displayName
            }
            ConnectionPhase.RECONNECTING -> {
                tone = ConnectionIndicatorTone.AMBER
                statusLabel = "Reconnecting…"
                endpointShortLabel = shortEndpointLabel(snapshot.endpointUrl, snapshot.profileLabel)
                endpointDisplayUrl = snapshot.endpointUrl?.trim()?.takeIf { it.isNotEmpty() } ?: "None"
                transportLabel = snapshot.transportMode.displayName
            }
            ConnectionPhase.DISCONNECTED -> {
                tone = ConnectionIndicatorTone.RED
                statusLabel = "Disconnected"
                endpointShortLabel = shortEndpointLabel(snapshot.endpointUrl, snapshot.profileLabel)
                endpointDisplayUrl = snapshot.endpointUrl?.trim()?.takeIf { it.isNotEmpty() } ?: "None"
                transportLabel = snapshot.transportMode.displayName
            }
        }

        val chipText = when (snapshot.phase) {
            ConnectionPhase.DEMO -> "Demo (Offline)"
            ConnectionPhase.NO_PROFILE -> "Not paired"
            else -> "$endpointShortLabel · $statusLabel"
        }

        return ConnectionStatusPresentation(
            tone = tone,
            colorHex = tone.colorHex,
            statusLabel = statusLabel,
            endpointShortLabel = endpointShortLabel,
            chipText = chipText,
            transportLabel = transportLabel,
            endpointDisplayUrl = endpointDisplayUrl,
            lastConnectedText = formatTimestamp(snapshot.lastConnectedAtMillis),
            lastErrorText = snapshot.lastError?.trim()?.takeIf { it.isNotEmpty() }
        )
    }
}
