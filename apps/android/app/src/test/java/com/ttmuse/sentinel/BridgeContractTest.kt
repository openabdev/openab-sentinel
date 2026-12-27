package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.BridgeAction
import com.ttmuse.sentinel.bridge.BridgeError
import com.ttmuse.sentinel.bridge.DismissExpiredBridgeRequest
import com.ttmuse.sentinel.bridge.OpenEventBridgeRequest
import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.bridge.SentinelBridgeDelegate
import com.ttmuse.sentinel.bridge.SignDecisionBridgeRequest
import com.ttmuse.sentinel.bridge.WebViewOriginAllowlist
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.ThemeID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class BridgeContractTest {

    @Test
    fun allowlistContainsStrictlyThreeMethods() {
        assertEquals(setOf("signDecision", "openEvent", "dismissExpired"), SentinelBridge.ALLOWED_METHODS)
    }

    @Test
    fun parsesValidSignDecisionAndOpenEvent() {
        val sign = SentinelBridge.parse("signDecision", """{"eventId":"evt_1","decision":"approve"}""")
        assertTrue(sign is BridgeAction.SignDecision)
        assertEquals(DecisionKind.APPROVE, (sign as BridgeAction.SignDecision).request.decision)

        val open = SentinelBridge.parse("openEvent", """{"id":"evt_2"}""")
        assertTrue(open is BridgeAction.OpenEvent)
        assertEquals("evt_2", (open as BridgeAction.OpenEvent).request.id)

        val dismiss = SentinelBridge.parse("dismissExpired", """{"eventId":"evt_exp_1"}""")
        assertTrue(dismiss is BridgeAction.DismissExpired)
        assertEquals("evt_exp_1", (dismiss as BridgeAction.DismissExpired).request.eventId)
    }

    @Test(expected = BridgeError.UnexpectedFields::class)
    fun rejectsExtraFieldsOnDismissExpired() {
        SentinelBridge.parse("dismissExpired", """{"eventId":"evt_exp_1","decision":"deny"}""")
    }

    @Test(expected = BridgeError.EmptyIdentifier::class)
    fun rejectsBlankEventIdOnDismissExpired() {
        SentinelBridge.parse("dismissExpired", """{"eventId":"   "}""")
    }

    @Test(expected = BridgeError.UnknownMethod::class)
    fun rejectsUnknownMethod() {
        SentinelBridge.parse("exportPrivateKey", "{}")
    }

    @Test(expected = BridgeError.UnexpectedFields::class)
    fun rejectsExtraUnexpectedFields() {
        SentinelBridge.parse("signDecision", """{"eventId":"evt_1","decision":"deny","extra":1}""")
    }

    @Test(expected = BridgeError.EmptyIdentifier::class)
    fun rejectsBlankIdentifier() {
        SentinelBridge.parse("openEvent", """{"id":"   "}""")
    }

    @Test
    fun themeJsEncodesSelectedThemeIdSafely() {
        val js = SentinelBridge.applyThemeJavaScript(ThemeID.STYLE_B)
        assertTrue(js.contains("\"style-b\""))
        assertTrue(js.contains("applyTheme"))
    }

    @Test
    fun webViewOriginAllowlistAllowsOnlyPlaceholderAssetOrPairedOrigin() {
        val paired = "https://gate.example.com"
        assertTrue(WebViewOriginAllowlist.isAllowedUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL, null))
        assertTrue(WebViewOriginAllowlist.isAllowedUrl(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL + "#cards", paired))
        assertTrue(WebViewOriginAllowlist.isAllowedUrl("https://gate.example.com/cards", paired))
        assertTrue(WebViewOriginAllowlist.isAllowedUrl("https://gate.example.com:443/ui", paired))

        assertFalse(WebViewOriginAllowlist.isAllowedUrl("file:///android_asset/other.html", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("file:///etc/passwd", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("https://evil.example/cards", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("http://gate.example.com/cards", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("https://gate.example.com:9443/cards", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("javascript:alert(1)", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("data:text/html,hi", paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl(null, paired))
        assertFalse(WebViewOriginAllowlist.isAllowedUrl("", paired))
    }

    @Test
    fun bridgeRejectsDispatchWhenOriginIsNotAllowed() {
        var rejectedError: BridgeError? = null
        var signed = false
        val delegate = object : SentinelBridgeDelegate {
            override fun onSignDecision(request: SignDecisionBridgeRequest) { signed = true }
            override fun onOpenEvent(request: OpenEventBridgeRequest) {}
            override fun onDismissExpired(request: DismissExpiredBridgeRequest) {}
            override fun onRejected(error: BridgeError, method: String) { rejectedError = error }
        }
        val bridge = SentinelBridge(delegate = delegate, isOriginAllowed = { false })
        bridge.jsInterface.signDecision("""{"eventId":"evt_1","decision":"approve"}""")
        assertFalse(signed)
        assertTrue(rejectedError is BridgeError.DisallowedOrigin)

        rejectedError = null
        bridge.jsInterface.dismissExpired("""{"eventId":"evt_exp_1"}""")
        assertTrue(rejectedError is BridgeError.DisallowedOrigin)
    }

    @Test
    fun dismissExpiredDispatchesOnlyToDismissDelegateWithoutSigning() {
        var signed = false
        var opened = false
        var dismissedId: String? = null
        var rejected: BridgeError? = null
        val delegate = object : SentinelBridgeDelegate {
            override fun onSignDecision(request: SignDecisionBridgeRequest) { signed = true }
            override fun onOpenEvent(request: OpenEventBridgeRequest) { opened = true }
            override fun onDismissExpired(request: DismissExpiredBridgeRequest) { dismissedId = request.eventId }
            override fun onRejected(error: BridgeError, method: String) { rejected = error }
        }
        val bridge = SentinelBridge(delegate = delegate, isOriginAllowed = { true })
        bridge.jsInterface.dismissExpired("""{"eventId":"evt_exp_42"}""")
        assertEquals("evt_exp_42", dismissedId)
        assertFalse(signed)
        assertFalse(opened)
        assertEquals(null, rejected)
    }

    @Test
    fun gateEventRoundTripsVisibilityAndRawActionOptionally() {
        val withMeta = com.ttmuse.sentinel.model.GateEvent.fromJson(
            org.json.JSONObject(
                """
                {
                  "id": "evt_vis_1",
                  "cursor": 5,
                  "caller": "agent-bot",
                  "target": "org/demo-private",
                  "action": "合併 PR #42",
                  "title": "Tighten retry backoff",
                  "reason": "Fix CI timeout",
                  "risk": "orange",
                  "expiry": "2026-12-26T12:00:00Z",
                  "status": "pending",
                  "visibility": "private",
                  "raw_action": "PUT /repos/org/demo-private/pulls/42/merge",
                  "github_login": "demo-bot-login"
                }
                """.trimIndent()
            )
        )
        assertEquals("private", withMeta.visibility)
        assertEquals("PUT /repos/org/demo-private/pulls/42/merge", withMeta.rawAction)
        assertEquals("demo-bot-login", withMeta.githubLogin)
        val spaWith = withMeta.toSpaJson()
        assertEquals("private", spaWith.getString("visibility"))
        assertEquals("PUT /repos/org/demo-private/pulls/42/merge", spaWith.getString("raw_action"))
        assertEquals("demo-bot-login", spaWith.getString("github_login"))

        val withoutMeta = com.ttmuse.sentinel.model.GateEvent.fromJson(
            org.json.JSONObject(
                """
                {
                  "id": "evt_vis_2",
                  "caller": "agent-bot",
                  "target": "org/demo-repo",
                  "action": "刪除 Issue #7",
                  "title": "",
                  "reason": "未提供理由",
                  "risk": "orange",
                  "expiry": "2026-12-26T12:00:00Z",
                  "status": "pending"
                }
                """.trimIndent()
            )
        )
        assertEquals(null, withoutMeta.visibility)
        assertEquals(null, withoutMeta.rawAction)
        assertEquals(null, withoutMeta.githubLogin)
        val spaWithout = withoutMeta.toSpaJson()
        assertFalse(spaWithout.has("visibility"))
        assertFalse(spaWithout.has("raw_action"))
        assertFalse(spaWithout.has("github_login"))
    }
}
