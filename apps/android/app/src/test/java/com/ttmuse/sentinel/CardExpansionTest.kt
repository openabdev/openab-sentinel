package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.ui.InlineExpandedCardPolicy
import com.ttmuse.sentinel.ui.InlineExpandedCardState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class CardExpansionTest {

    // State-layer tests mirroring iOS CardExpansionTests (#328 / #331)

    @Test
    fun failedOrCancelledSwipeDecisionResetsDragOffset() {
        val state = InlineExpandedCardState(activeEventId = "evt_a", isExpired = false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = -320f
        val gen = state.beginSwipeDecision()

        assertTrue(state.shouldExecuteDelayedDecision("evt_a", gen))

        state.isSigning = true
        state.finishDecision(eventStillPending = true, expiredNow = false)

        assertFalse(state.isSigning)
        assertFalse(state.isExpired)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertFalse(state.shouldExecuteDelayedDecision("evt_a", gen))
    }

    @Test
    fun midExpandExpiryMarksInertResetsOffsetAndRejectsStaleCallback() {
        val state = InlineExpandedCardState(activeEventId = "evt_exp", isExpired = false)
        state.dragOffsetX = 280f
        val gen = state.beginSwipeDecision()

        state.markExpired()

        assertTrue(state.isExpired)
        assertFalse(state.isSigning)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertFalse(state.shouldExecuteDelayedDecision("evt_exp", gen))
    }

    @Test
    fun directEventSwitchAToBResetsStateAndIgnoresStaleCallbackForA() {
        val state = InlineExpandedCardState(activeEventId = "evt_a", isExpired = true)
        state.isSigning = true
        state.dragOffsetX = -240f
        state.isDraggingHorizontally = true
        state.swipeFeedback = "Locked"
        val staleGenA = state.beginSwipeDecision()

        state.resetForEvent(id = "evt_b", isExpired = false)

        assertEquals("evt_b", state.activeEventId)
        assertFalse(state.isExpired)
        assertFalse(state.isSigning)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertNull(state.swipeFeedback)
        assertFalse(state.shouldExecuteDelayedDecision("evt_a", staleGenA))
        assertFalse(state.shouldExecuteDelayedDecision("evt_b", staleGenA))

        val validGenB = state.beginSwipeDecision()
        assertTrue(state.shouldExecuteDelayedDecision("evt_b", validGenB))
    }

    @Test
    fun finishDecisionWhenExpiredDuringSigningMarksInertAndResetsOffset() {
        val state = InlineExpandedCardState(activeEventId = "evt_race", isExpired = false)
        state.dragOffsetX = 310f
        state.isSigning = true

        state.finishDecision(eventStillPending = false, expiredNow = true)

        assertTrue(state.isExpired)
        assertFalse(state.isSigning)
        assertEquals(0f, state.dragOffsetX, 0.001f)
    }

    @Test
    fun sameEventRiskEscalationToRedResetsActiveDragAndRejectsStaleCallback() {
        val state = InlineExpandedCardState(activeEventId = "evt_esc", isExpired = false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = 180f
        val gen = state.beginSwipeDecision()

        state.applySameEventUpdate(risk = RiskLevel.RED, isExpired = false)

        assertFalse(state.isExpired)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertFalse(state.shouldExecuteDelayedDecision("evt_esc", gen))
    }

    @Test
    fun sameEventUpdateWhenExpiredMarksInertAndResetsDrag() {
        val state = InlineExpandedCardState(activeEventId = "evt_same_exp", isExpired = false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = -150f
        val gen = state.beginSwipeDecision()

        state.applySameEventUpdate(risk = RiskLevel.ORANGE, isExpired = true)

        assertTrue(state.isExpired)
        assertFalse(state.isSigning)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertFalse(state.shouldExecuteDelayedDecision("evt_same_exp", gen))
    }

    @Test
    fun sameEventNonRedUpdatePreservesActiveDrag() {
        val state = InlineExpandedCardState(activeEventId = "evt_nonred", isExpired = false)
        state.isDraggingHorizontally = true
        state.dragOffsetX = 95f

        state.applySameEventUpdate(risk = RiskLevel.ORANGE, isExpired = false)

        assertFalse(state.isExpired)
        assertTrue(state.isDraggingHorizontally)
        assertEquals(95f, state.dragOffsetX, 0.001f)
    }

    // Gesture & swipe policy tests

    @Test
    fun swipeDirectionHonorsSwapSetting() {
        assertEquals(DecisionKind.APPROVE, InlineExpandedCardPolicy.leftSwipeDecision(swapSwipeDirection = false))
        assertEquals(DecisionKind.DENY, InlineExpandedCardPolicy.rightSwipeDecision(swapSwipeDirection = false))
        assertEquals(DecisionKind.DENY, InlineExpandedCardPolicy.leftSwipeDecision(swapSwipeDirection = true))
        assertEquals(DecisionKind.APPROVE, InlineExpandedCardPolicy.rightSwipeDecision(swapSwipeDirection = true))
    }

    @Test
    fun redCardApproveSwipeIsClampedWithResistanceWhileDenyIsUnclamped() {
        val density = 2f
        val clampedApprove = InlineExpandedCardPolicy.clampedDragOffset(
            dx = -400f,
            isLocked = true,
            intendedDecision = DecisionKind.APPROVE,
            density = density
        )
        assertEquals(-72f, clampedApprove, 0.001f)

        val freeDeny = InlineExpandedCardPolicy.clampedDragOffset(
            dx = 220f,
            isLocked = true,
            intendedDecision = DecisionKind.DENY,
            density = density
        )
        assertEquals(220f, freeDeny, 0.001f)
    }

    @Test
    fun swipeStampAndThresholdBehaveDeterministically() {
        val density = 2f
        assertEquals(170f, InlineExpandedCardPolicy.swipeThresholdPx(cardWidthPx = 400f, density = density), 0.001f)
        assertEquals(260f, InlineExpandedCardPolicy.swipeThresholdPx(cardWidthPx = 1000f, density = density), 0.001f)
        assertFalse(InlineExpandedCardPolicy.shouldShowSwipeStamp(dragOffsetX = 20f, isExpired = false, density = density))
        assertTrue(InlineExpandedCardPolicy.shouldShowSwipeStamp(dragOffsetX = 60f, isExpired = false, density = density))
        assertFalse(InlineExpandedCardPolicy.shouldShowSwipeStamp(dragOffsetX = 200f, isExpired = true, density = density))
        assertEquals(0f, InlineExpandedCardPolicy.swipeStampAlpha(10f, density), 0.001f)
        assertEquals(1f, InlineExpandedCardPolicy.swipeStampAlpha(250f, density), 0.001f)
    }

    @Test
    fun horizontalSwipeStartFiltersVerticalScrollAndSubSlopJitter() {
        val touchSlop = 16f
        assertFalse(InlineExpandedCardPolicy.isHorizontalSwipeStart(dx = 12f, dy = 0f, touchSlopPx = touchSlop))
        assertFalse(InlineExpandedCardPolicy.isHorizontalSwipeStart(dx = 30f, dy = 40f, touchSlopPx = touchSlop))
        assertTrue(InlineExpandedCardPolicy.isHorizontalSwipeStart(dx = 40f, dy = 10f, touchSlopPx = touchSlop))
        assertTrue(InlineExpandedCardPolicy.isHorizontalSwipeStart(dx = -40f, dy = 10f, touchSlopPx = touchSlop))
    }

    @Test
    fun forceExpiredStartsCardImmediatelyInert() {
        val initialExpired = InlineExpandedCardPolicy.initialExpiredState(
            eventIsExpired = false,
            forceExpired = true
        )
        assertTrue(initialExpired)
        assertFalse(InlineExpandedCardPolicy.initialExpiredState(eventIsExpired = false, forceExpired = false))
        assertTrue(InlineExpandedCardPolicy.initialExpiredState(eventIsExpired = true, forceExpired = false))

        val state = InlineExpandedCardState(activeEventId = "ev-retained", isExpired = initialExpired)
        assertTrue(state.isExpired)
        assertFalse(state.isSigning)
        assertFalse(state.isDraggingHorizontally)
        assertFalse(state.shouldExecuteDelayedDecision("ev-retained", state.swipeGeneration))

        // Same-event refresh cannot clear forced expiry back to active
        state.applySameEventUpdate(risk = RiskLevel.NONE, isExpired = false)
        assertTrue(state.isExpired)
    }

    // Payload collapse/expand default state tests (#480)

    @Test
    fun payloadStartsCollapsedAndTogglesWithoutMutatingSwipeOrDecisionState() {
        val state = InlineExpandedCardState(activeEventId = "evt_payload", isExpired = false)
        assertFalse(state.isPayloadExpanded)

        val initialGen = state.swipeGeneration
        assertTrue(state.togglePayloadExpanded())
        assertTrue(state.isPayloadExpanded)
        assertFalse(state.isSigning)
        assertEquals(0f, state.dragOffsetX, 0.001f)
        assertFalse(state.isDraggingHorizontally)
        assertNull(state.swipeFeedback)
        assertEquals(initialGen, state.swipeGeneration)

        assertFalse(state.togglePayloadExpanded())
        assertFalse(state.isPayloadExpanded)
        assertFalse(state.isSigning)
        assertEquals(initialGen, state.swipeGeneration)
    }

    @Test
    fun directEventSwitchResetsPayloadExpandedToCollapsed() {
        val state = InlineExpandedCardState(activeEventId = "evt_a", isExpired = false)
        assertTrue(state.togglePayloadExpanded())
        assertTrue(state.isPayloadExpanded)

        state.resetForEvent(id = "evt_b", isExpired = false)
        assertEquals("evt_b", state.activeEventId)
        assertFalse(state.isPayloadExpanded)
    }

    @Test
    fun sameEventUpdatePreservesPayloadExpandedState() {
        val state = InlineExpandedCardState(activeEventId = "evt_same", isExpired = false)
        assertTrue(state.togglePayloadExpanded())
        assertTrue(state.isPayloadExpanded)

        state.applySameEventUpdate(risk = RiskLevel.ORANGE, isExpired = false)
        assertTrue(state.isPayloadExpanded)

        state.applySameEventUpdate(risk = RiskLevel.RED, isExpired = false)
        assertTrue(state.isPayloadExpanded)
    }

    @Test
    fun expandedPayloadFormattingPreservesFullUntruncatedLines() {
        val longLines = (1..25).joinToString("\n") { "line-$it-sha256-0123456789abcdef0123456789abcdef" }
        val rendered = DecodedPayload.quoteLinesForDisplay(longLines)
        assertTrue(rendered.contains("│ line-1-sha256-0123456789abcdef0123456789abcdef"))
        assertTrue(rendered.contains("│ line-25-sha256-0123456789abcdef0123456789abcdef"))
        assertEquals(25, rendered.split("\n").size)
    }

    // Security & localization contracts

    @Test
    fun bridgeSurfaceRemainsStrictlyThreeMethods() {
        assertEquals(
            setOf("signDecision", "openEvent", "dismissExpired"),
            SentinelBridge.ALLOWED_METHODS
        )
    }

    @Test
    fun expandedCardStringsAndHtmlContractsArePreserved() {
        val enStrings = readProjectFile("src/main/res/values/strings.xml")
        val zhStrings = readProjectFile("src/main/res/values-zh-rTW/strings.xml")

        assertTrue(enStrings.contains("""<string name="action_collapse">Collapse</string>"""))
        assertTrue(zhStrings.contains("""<string name="action_collapse">收起</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_expired_label">Expired</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_expired_label">已過期</string>"""))
        assertTrue(enStrings.contains("""name="detail_locked_swipe_feedback""""))
        assertTrue(zhStrings.contains("""name="detail_locked_swipe_feedback""""))
        assertTrue(enStrings.contains("""<string name="detail_section_scan">Scan Results (category × count)</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_section_scan">掃描結果（類別 × 次數）</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_scan_none">No hits</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_scan_none">無命中</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_payload_expand">Show payload</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_payload_expand">顯示 payload</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_payload_collapse">Hide payload</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_payload_collapse">收合 payload</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_payload_state_expanded">Expanded</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_payload_state_expanded">已展開</string>"""))
        assertTrue(enStrings.contains("""<string name="detail_payload_state_collapsed">Collapsed</string>"""))
        assertTrue(zhStrings.contains("""<string name="detail_payload_state_collapsed">已收合</string>"""))

        val html = readProjectFile("src/main/assets/placeholder-card.html")
        assertTrue(html.contains("viewDetails: '看詳情'"))
        assertTrue(html.contains("viewDetails: 'Details'"))
        assertTrue(html.contains(".card.is-expired"))
        assertFalse(html.contains(".deck-card.is-expanded"))
        assertFalse(html.contains("setExpanded("))
    }

    private fun readProjectFile(relativePath: String): String {
        val candidates = listOf(
            File(relativePath),
            File("app/$relativePath"),
            File("apps/android/app/$relativePath")
        )
        val file = candidates.firstOrNull { it.exists() }
            ?: error("Could not locate $relativePath from ${File(".").absolutePath}")
        return file.readText(Charsets.UTF_8)
    }
}
