package com.ttmuse.sentinel

import android.app.Activity
import android.view.View
import androidx.core.view.ViewCompat
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.PayloadField
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.ui.InlineExpandedCardView
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class InlineExpandedCardViewTest {

    private fun sampleEvent(id: String): GateEvent = GateEvent(
        id = id,
        cursor = 42L,
        caller = "demo-agent",
        target = "openabdev/openab-sentinel",
        action = "Merge PR #483",
        title = "Collapse detail payload by default",
        payloadRef = "sha256:abc123",
        reason = "Clean UX change",
        risk = RiskLevel.NONE,
        scan = ScanSummary(hits = emptyMap(), escalated = false),
        expiry = "2099-01-01T00:00:00Z",
        status = EventStatus.PENDING,
        payload = DecodedPayload(
            kind = "github_pr_merge",
            preview = "head_sha: 133fcfb",
            fields = listOf(
                PayloadField(
                    label = "Commit body",
                    value = (1..25).joinToString("\n") { "line-$it-untruncated-payload" }
                )
            ),
            truncated = false
        )
    )

    @Test
    fun payloadContainerIsCollapsedByDefaultAndTogglesVisibilityAndAccessibilityState() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)

        view.showEvent(
            event = sampleEvent("evt-view-1"),
            isDemo = true,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val toggleRow = view.findViewWithTag<View>("detailPayloadToggleButton")
        val contentContainer = view.findViewWithTag<View>("detailPayloadContent")
        assertNotNull("Toggle row should exist in detail view", toggleRow)
        assertNotNull("Payload content container should exist in detail view", contentContainer)

        // Default state: collapsed & hidden, accessibility state = Collapsed, isSelected = false
        assertEquals(View.GONE, contentContainer.visibility)
        assertFalse(toggleRow.isSelected)
        assertEquals("Collapsed", ViewCompat.getStateDescription(toggleRow)?.toString())
        assertEquals("Show payload", toggleRow.contentDescription?.toString())

        // Tap once -> expanded & visible, accessibility state = Expanded, isSelected = true
        toggleRow.performClick()
        assertEquals(View.VISIBLE, contentContainer.visibility)
        assertTrue(toggleRow.isSelected)
        assertEquals("Expanded", ViewCompat.getStateDescription(toggleRow)?.toString())
        assertEquals("Hide payload", toggleRow.contentDescription?.toString())

        // Tap again -> collapsed & hidden, accessibility state = Collapsed, isSelected = false
        toggleRow.performClick()
        assertEquals(View.GONE, contentContainer.visibility)
        assertFalse(toggleRow.isSelected)
        assertEquals("Collapsed", ViewCompat.getStateDescription(toggleRow)?.toString())
        assertEquals("Show payload", toggleRow.contentDescription?.toString())
    }

    @Test
    fun switchingCardResetsPayloadVisibilityAndAccessibilityStateToCollapsed() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)

        view.showEvent(
            event = sampleEvent("evt-a"),
            isDemo = true,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )
        val firstToggle = view.findViewWithTag<View>("detailPayloadToggleButton")
        firstToggle.performClick()
        assertEquals(View.VISIBLE, view.findViewWithTag<View>("detailPayloadContent").visibility)
        assertTrue(firstToggle.isSelected)
        assertEquals("已展開", ViewCompat.getStateDescription(firstToggle)?.toString())

        // Bind a different event -> resets to collapsed
        view.showEvent(
            event = sampleEvent("evt-b"),
            isDemo = true,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )
        val secondToggle = view.findViewWithTag<View>("detailPayloadToggleButton")
        val secondContent = view.findViewWithTag<View>("detailPayloadContent")
        assertEquals(View.GONE, secondContent.visibility)
        assertFalse(secondToggle.isSelected)
        assertEquals("已收合", ViewCompat.getStateDescription(secondToggle)?.toString())
    }
}
