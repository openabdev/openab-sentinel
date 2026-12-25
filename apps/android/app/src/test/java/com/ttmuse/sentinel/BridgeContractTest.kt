package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.BridgeAction
import com.ttmuse.sentinel.bridge.BridgeError
import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.ThemeID
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class BridgeContractTest {

    @Test
    fun allowlistContainsStrictlyTwoMethods() {
        assertEquals(setOf("signDecision", "openEvent"), SentinelBridge.ALLOWED_METHODS)
    }

    @Test
    fun parsesValidSignDecisionAndOpenEvent() {
        val sign = SentinelBridge.parse("signDecision", """{"eventId":"evt_1","decision":"approve"}""")
        assertTrue(sign is BridgeAction.SignDecision)
        assertEquals(DecisionKind.APPROVE, (sign as BridgeAction.SignDecision).request.decision)

        val open = SentinelBridge.parse("openEvent", """{"id":"evt_2"}""")
        assertTrue(open is BridgeAction.OpenEvent)
        assertEquals("evt_2", (open as BridgeAction.OpenEvent).request.id)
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
}
