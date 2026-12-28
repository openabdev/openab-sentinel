package com.ttmuse.sentinel.bridge

import android.webkit.JavascriptInterface
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.AppearanceMode
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.GitHubTargetLink
import com.ttmuse.sentinel.model.ThemeID
import org.json.JSONObject
import java.net.URI

data class SignDecisionBridgeRequest(val eventId: String, val decision: DecisionKind)
data class OpenEventBridgeRequest(val id: String)
data class DismissExpiredBridgeRequest(val eventId: String)

sealed class BridgeAction {
    data class SignDecision(val request: SignDecisionBridgeRequest) : BridgeAction()
    data class OpenEvent(val request: OpenEventBridgeRequest) : BridgeAction()
    data class DismissExpired(val request: DismissExpiredBridgeRequest) : BridgeAction()
}

sealed class BridgeError(message: String) : Exception(message) {
    class UnknownMethod(method: String) : BridgeError("Unknown bridge method: $method")
    class InvalidPayload(detail: String) : BridgeError(detail)
    class EmptyIdentifier(field: String) : BridgeError("Empty identifier: $field")
    class UnexpectedFields(fields: Set<String>) : BridgeError("Unexpected fields: $fields")
    class DisallowedOrigin(reason: String) : BridgeError("Bridge call rejected: $reason")
}

/**
 * Strict URL/origin allowlist for WebView navigation and JS bridge calls.
 * Only the bundled placeholder asset and the actively paired daemon origin are permitted.
 */
sealed class WebViewNavigationDecision {
    object AllowInWebView : WebViewNavigationDecision()
    data class OpenExternalGitHub(val canonicalUrl: String) : WebViewNavigationDecision()
    object Block : WebViewNavigationDecision()
}

object WebViewOriginAllowlist {
    const val PLACEHOLDER_ASSET_URL = "file:///android_asset/placeholder-card.html"

    /**
     * Decides how a WebView navigation request should be handled:
     * - Strictly validated GitHub PR/issue URLs (`#469`) open in the system browser
     *   (never navigated inside WebView, never mutating card decision state).
     * - Bundled placeholder asset or active paired origin loads in WebView.
     * - Everything else is blocked (fail-closed).
     */
    fun decideNavigation(
        url: String?,
        allowedPairedOrigin: String?,
        hasUserGesture: Boolean = false
    ): WebViewNavigationDecision {
        if (hasUserGesture) {
            val validGitHubUrl = GitHubTargetLink.validatedWebUrl(url)
            if (validGitHubUrl != null) {
                return WebViewNavigationDecision.OpenExternalGitHub(validGitHubUrl)
            }
        }
        return if (isAllowedUrl(url, allowedPairedOrigin)) {
            WebViewNavigationDecision.AllowInWebView
        } else {
            WebViewNavigationDecision.Block
        }
    }

    fun isAllowedUrl(url: String?, allowedPairedOrigin: String?): Boolean {
        if (url.isNullOrBlank()) return false
        val trimmed = url.trim()
        if (trimmed == PLACEHOLDER_ASSET_URL ||
            trimmed.startsWith("$PLACEHOLDER_ASSET_URL?") ||
            trimmed.startsWith("$PLACEHOLDER_ASSET_URL#")
        ) {
            return true
        }
        val expectedOrigin = allowedPairedOrigin?.let { extractOrigin(it) } ?: return false
        val actualOrigin = extractOrigin(trimmed) ?: return false
        return actualOrigin == expectedOrigin
    }

    internal fun extractOrigin(rawUrl: String): String? {
        return try {
            val uri = URI(rawUrl.trim())
            val scheme = uri.scheme?.lowercase() ?: return null
            if (scheme != "https" && scheme != "http") return null
            val host = uri.host?.lowercase()?.takeIf { it.isNotBlank() } ?: return null
            val port = when {
                uri.port != -1 -> uri.port
                scheme == "https" -> 443
                scheme == "http" -> 80
                else -> -1
            }
            val formattedHost = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
            "$scheme://$formattedHost:$port"
        } catch (_: Exception) {
            null
        }
    }
}

interface SentinelBridgeDelegate {
    fun onSignDecision(request: SignDecisionBridgeRequest)
    fun onOpenEvent(request: OpenEventBridgeRequest)
    fun onDismissExpired(request: DismissExpiredBridgeRequest)
    fun onRejected(error: BridgeError, method: String)
}

/**
 * Enforces the strict hybrid WebView bridge contract:
 * - Strictly exposes ONLY 3 methods: `signDecision(eventId, decision)`, `openEvent(id)`,
 *   and local-only `dismissExpired(eventId)`.
 * - Passes `themeId` (plus events & swipe direction) into the SPA via JSON-encoded JS snippets.
 * - Zero key material, tokens, or credentials are ever exposed to JS.
 */
class SentinelBridge(
    private val delegate: SentinelBridgeDelegate,
    private val isOriginAllowed: () -> Boolean = { false }
) {
    companion object {
        const val JS_OBJECT_NAME = "SentinelNative"
        val ALLOWED_METHODS: Set<String> = setOf("signDecision", "openEvent", "dismissExpired")
        private val ALLOWED_SIGN_KEYS = setOf("eventId", "decision")
        private val ALLOWED_OPEN_KEYS = setOf("id")
        private val ALLOWED_DISMISS_EXPIRED_KEYS = setOf("eventId")

        /**
         * Parses and strictly validates a raw bridge call against the strict method allowlist.
         */
        fun parse(method: String, jsonPayload: String): BridgeAction {
            if (method !in ALLOWED_METHODS) {
                throw BridgeError.UnknownMethod(method)
            }
            val obj = try {
                JSONObject(jsonPayload)
            } catch (e: Exception) {
                throw BridgeError.InvalidPayload("Invalid JSON object for $method")
            }
            val keys = buildSet {
                val it = obj.keys()
                while (it.hasNext()) add(it.next())
            }

            return when (method) {
                "signDecision" -> {
                    val extra = keys - ALLOWED_SIGN_KEYS
                    if (extra.isNotEmpty()) throw BridgeError.UnexpectedFields(extra)
                    val eventId = obj.opt("eventId") as? String
                        ?: throw BridgeError.InvalidPayload("Missing string field 'eventId'")
                    if (eventId.trim().isEmpty()) throw BridgeError.EmptyIdentifier("eventId")
                    val rawDecision = obj.opt("decision") as? String
                        ?: throw BridgeError.InvalidPayload("Missing string field 'decision'")
                    val decision = try {
                        DecisionKind.fromWire(rawDecision)
                    } catch (_: Exception) {
                        throw BridgeError.InvalidPayload("Field 'decision' must be 'approve' or 'deny'")
                    }
                    BridgeAction.SignDecision(SignDecisionBridgeRequest(eventId, decision))
                }

                "openEvent" -> {
                    val extra = keys - ALLOWED_OPEN_KEYS
                    if (extra.isNotEmpty()) throw BridgeError.UnexpectedFields(extra)
                    val id = obj.opt("id") as? String
                        ?: throw BridgeError.InvalidPayload("Missing string field 'id'")
                    if (id.trim().isEmpty()) throw BridgeError.EmptyIdentifier("id")
                    BridgeAction.OpenEvent(OpenEventBridgeRequest(id))
                }

                "dismissExpired" -> {
                    val extra = keys - ALLOWED_DISMISS_EXPIRED_KEYS
                    if (extra.isNotEmpty()) throw BridgeError.UnexpectedFields(extra)
                    val eventId = obj.opt("eventId") as? String
                        ?: throw BridgeError.InvalidPayload("Missing string field 'eventId'")
                    if (eventId.trim().isEmpty()) throw BridgeError.EmptyIdentifier("eventId")
                    BridgeAction.DismissExpired(DismissExpiredBridgeRequest(eventId))
                }

                else -> throw BridgeError.UnknownMethod(method)
            }
        }

        fun sanitizeForScriptContext(json: String): String =
            json.replace("</", "<\\/")
                .replace("\u2028", "\\u2028")
                .replace("\u2029", "\\u2029")

        fun applyThemeJavaScript(themeId: ThemeID): String {
            val literal = sanitizeForScriptContext(JSONObject.quote(themeId.wireValue))
            return "window.SentinelApp && typeof window.SentinelApp.applyTheme === 'function' && window.SentinelApp.applyTheme($literal);"
        }

        fun applyColorPaletteJavaScript(
            theme: AppTheme,
            appearance: AppearanceMode,
            isDark: Boolean
        ): String {
            val json = sanitizeForScriptContext(
                theme.palette(isDark).toWebViewJson(theme, appearance, isDark).toString()
            )
            return "window.SentinelApp && typeof window.SentinelApp.applyColorPalette === 'function' && window.SentinelApp.applyColorPalette($json);"
        }

        fun setEventsJavaScript(events: List<GateEvent>): String {
            val json = sanitizeForScriptContext(GateEvent.listToSpaJson(events).toString())
            return "window.SentinelApp && typeof window.SentinelApp.setEvents === 'function' && window.SentinelApp.setEvents($json);"
        }

        fun setSwipeConfigJavaScript(swapSwipeDirection: Boolean): String {
            val json = sanitizeForScriptContext(
                JSONObject().put("swapSwipeDirection", swapSwipeDirection).toString()
            )
            return "window.SentinelApp && typeof window.SentinelApp.setSwipeConfig === 'function' && window.SentinelApp.setSwipeConfig($json);"
        }

        fun setLocaleJavaScript(language: AppLanguage): String {
            val literal = sanitizeForScriptContext(JSONObject.quote(language.wireValue))
            return "window.SentinelApp && typeof window.SentinelApp.setLocale === 'function' && window.SentinelApp.setLocale($literal);"
        }

        /**
         * Compatibility shim forwarding the exact 3 `webkit.messageHandlers` calls
         * (`signDecision`, `openEvent`, `dismissExpired`) to Android's strictly allowlisted JS interface.
         */
        fun webkitBridgeShimJavaScript(): String = """
            (function() {
              if (!window.$JS_OBJECT_NAME) return;
              window.webkit = window.webkit || {};
              window.webkit.messageHandlers = window.webkit.messageHandlers || {};
              window.webkit.messageHandlers.signDecision = {
                postMessage: function(payload) {
                  window.$JS_OBJECT_NAME.signDecision(JSON.stringify(payload));
                }
              };
              window.webkit.messageHandlers.openEvent = {
                postMessage: function(payload) {
                  window.$JS_OBJECT_NAME.openEvent(JSON.stringify(payload));
                }
              };
              window.webkit.messageHandlers.dismissExpired = {
                postMessage: function(payload) {
                  window.$JS_OBJECT_NAME.dismissExpired(JSON.stringify(payload));
                }
              };
            })();
        """.trimIndent()
    }

    val jsInterface = JsInterface()

    inner class JsInterface {
        @JavascriptInterface
        fun signDecision(payloadJson: String) {
            dispatch("signDecision", payloadJson)
        }

        @JavascriptInterface
        fun openEvent(payloadJson: String) {
            dispatch("openEvent", payloadJson)
        }

        @JavascriptInterface
        fun dismissExpired(payloadJson: String) {
            dispatch("dismissExpired", payloadJson)
        }
    }

    private fun dispatch(method: String, payloadJson: String) {
        if (!isOriginAllowed()) {
            delegate.onRejected(BridgeError.DisallowedOrigin("disallowed WebView origin"), method)
            return
        }
        try {
            when (val action = parse(method, payloadJson)) {
                is BridgeAction.SignDecision -> delegate.onSignDecision(action.request)
                is BridgeAction.OpenEvent -> delegate.onOpenEvent(action.request)
                is BridgeAction.DismissExpired -> delegate.onDismissExpired(action.request)
            }
        } catch (e: BridgeError) {
            delegate.onRejected(e, method)
        }
    }
}
