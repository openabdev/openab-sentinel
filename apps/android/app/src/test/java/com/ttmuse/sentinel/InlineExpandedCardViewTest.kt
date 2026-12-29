package com.ttmuse.sentinel

import android.app.Activity
import android.view.MotionEvent
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import org.json.JSONObject
import com.ttmuse.sentinel.ui.MarkdownTableHorizontalScrollView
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

    @Test
    fun wideMarkdownTableHorizontalScrollPreventsCardSwipeDecisionIntercept() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        var decisionFired = 0
        val wideTableMd = """
            - [x] Verified table rendering
            - [ ] Pending owner check

            | ColumnOne | ColumnTwo | ColumnThree | ColumnFour | ColumnFive | ColumnSix |
            | :--- | :---: | ---: | :--- | :---: | ---: |
            | LongValueAlpha123456 | LongValueBeta123456 | LongValueGamma123456 | LongValueDelta123456 | LongValueEpsilon123456 | LongValueZeta123456 |
        """.trimIndent()

        val evt = sampleEvent("evt_wide_table").copy(
            payload = DecodedPayload(
                kind = "comment",
                preview = "wide table preview",
                fields = listOf(PayloadField(label = "Comment", value = wideTableMd)),
                truncated = false
            )
        )

        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> decisionFired += 1 },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)
        view.showEvent(
            event = evt,
            isDemo = true,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        // Expand payload container so the wide table view is visible and laid out
        val toggleRow = view.findViewWithTag<View>("detailPayloadToggleButton")
        assertNotNull("Expected payload toggle row", toggleRow)
        toggleRow.performClick()

        // Measure & lay out at narrow phone width (360px) so the 6-column table overflows horizontally
        val widthSpec = View.MeasureSpec.makeMeasureSpec(360, View.MeasureSpec.EXACTLY)
        val heightSpec = View.MeasureSpec.makeMeasureSpec(1200, View.MeasureSpec.AT_MOST)
        view.measure(widthSpec, heightSpec)
        view.layout(0, 0, 360, 1200)

        val tableScroll = findMarkdownTableScrollView(view)
        assertNotNull("Expected MarkdownTableHorizontalScrollView in expanded payload", tableScroll)

        // Dispatch a horizontal swipe gesture starting inside the table scroll view
        val down = MotionEvent.obtain(0L, 0L, MotionEvent.ACTION_DOWN, 200f, 20f, 0)
        val move = MotionEvent.obtain(0L, 20L, MotionEvent.ACTION_MOVE, 40f, 20f, 0)
        val up = MotionEvent.obtain(0L, 40L, MotionEvent.ACTION_UP, 40f, 20f, 0)
        try {
            tableScroll!!.dispatchTouchEvent(down)
            tableScroll.dispatchTouchEvent(move)
            tableScroll.dispatchTouchEvent(up)
        } finally {
            down.recycle()
            move.recycle()
            up.recycle()
        }

        assertEquals("Horizontal drag inside wide table must never trigger card approve/reject decision", 0, decisionFired)
    }

    @Test
    fun detailViewDisplaysTierSourceScanHitsAndNeutralRiskLabels516() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)

        // 1. Pattern-escalated card carries real hits + tier_source + neutral zh-Hant risk label.
        val patternJson = JSONObject(
            """
            {
              "id": "evt-516-pattern",
              "caller": "agent",
              "target": "openabdev/openab-sentinel",
              "action": "留言",
              "title": "Issue #516",
              "reason": "status update",
              "risk": "orange",
              "scan": {
                "hits": {
                  "infra_tailnet_ip": 1,
                  "infra_tailnet_host": 1
                },
                "escalated": true
              },
              "tier_source": "pattern: infra_tailnet_ip, infra_tailnet_host",
              "expiry": "2099-01-01T00:00:00Z",
              "status": "pending"
            }
            """.trimIndent()
        )
        val patternEvent = GateEvent.fromJson(patternJson)
        assertEquals("pattern: infra_tailnet_ip, infra_tailnet_host", patternEvent.tierSource)
        assertEquals("pattern: infra_tailnet_ip, infra_tailnet_host", patternEvent.toSpaJson().optString("tier_source"))

        view.showEvent(
            event = patternEvent,
            isDemo = false,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val sourceView = view.findViewWithTag<TextView>("detailTierSourceText")
        assertNotNull("Expected detailTierSourceText in detail view", sourceView)
        assertEquals("pattern: infra_tailnet_ip, infra_tailnet_host", sourceView.text.toString())

        val allTextsZh = collectAllText(view)
        assertTrue("Expected infra warning badge 基礎設施警示 when actual infra hits exist in $allTextsZh", allTextsZh.any { it.contains("基礎設施警示") })
        assertTrue("Expected infra tailnet ip hit in $allTextsZh", allTextsZh.any { it.contains("infra tailnet ip") })
        assertTrue("Expected infra tailnet host hit in $allTextsZh", allTextsZh.any { it.contains("infra tailnet host") })

        // 2. Policy-override escalated merge card (0 scan hits) displays override: merge + Merge rule badge (never infra warning).
        val overrideEvent = sampleEvent("evt-516-override").copy(
            risk = RiskLevel.ORANGE,
            scan = ScanSummary(hits = emptyMap(), escalated = false),
            tierSource = "override: merge"
        )
        view.showEvent(
            event = overrideEvent,
            isDemo = false,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val overrideSourceView = view.findViewWithTag<TextView>("detailTierSourceText")
        assertNotNull("Expected detailTierSourceText for override card", overrideSourceView)
        assertEquals("override: merge", overrideSourceView.text.toString())

        val allTextsEn = collectAllText(view)
        assertTrue("Expected Merge rule badge in $allTextsEn", allTextsEn.any { it.contains("Merge rule") })
        assertFalse("Must not display misleading Infra hit in $allTextsEn", allTextsEn.any { it.contains("Infra hit") })
        assertFalse("Must not display misleading Infra warning in $allTextsEn", allTextsEn.any { it.contains("Infra warning") })
    }

    @Test
    fun mergeCardReadabilityHierarchyTierBadgeAndIdentityFallback537() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)

        // 1. Zero-hit merge card with missing github_login
        val mergeEvent = sampleEvent("evt-537-merge").copy(
            caller = "muse-github-pilot",
            action = "合併 PR #535",
            title = "test(autopilot): pin GraphQL createIssue/updateIssue/createPullRequest/updatePullRequest as Green (#533) (#535)",
            risk = RiskLevel.ORANGE,
            scan = ScanSummary(hits = emptyMap(), escalated = false),
            tierSource = "override: merge",
            githubLogin = null
        )
        view.showEvent(
            event = mergeEvent,
            isDemo = false,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val actionView = view.findViewWithTag<TextView>("detailActionHeadline")
        val badgeView = view.findViewWithTag<TextView>("detailRiskBadge")
        val titleView = view.findViewWithTag<TextView>("detailTitleSubordinate")
        assertNotNull("Expected primary action headline", actionView)
        assertNotNull("Expected context-aware tier badge", badgeView)
        assertNotNull("Expected subordinate title view", titleView)

        // Primary action must be visually larger than subordinate PR title, and title is clamped.
        assertTrue(
            "Action textSize (${actionView.textSize}) must be larger than subordinate title (${titleView.textSize})",
            actionView.textSize > titleView.textSize
        )
        assertEquals(2, titleView.maxLines)

        // Zero-hit merge card must show 合併規則, NEVER 基礎設施警示.
        assertEquals("合併規則", badgeView.text.toString())
        val allTextsZh = collectAllText(view)
        assertFalse("Zero-hit merge card must NOT display 基礎設施警示 in $allTextsZh", allTextsZh.any { it.contains("基礎設施警示") })

        // Missing github_login must fall back cleanly to caller without showing GitHub 身分未知.
        assertTrue("Expected caller muse-github-pilot in $allTextsZh", allTextsZh.any { it.contains("muse-github-pilot") })
        assertFalse("Must NOT display GitHub 身分未知 in $allTextsZh", allTextsZh.any { it.contains("GitHub 身分未知") })

        // 2. Zero-hit orange card without tierSource shows 需核准, never 基礎設施警示.
        view.showEvent(
            event = mergeEvent.copy(id = "evt-537-plain", tierSource = null),
            isDemo = false,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )
        assertEquals("需核准", view.findViewWithTag<TextView>("detailRiskBadge").text.toString())

        // 3. Card with actual github_login renders it cleanly.
        view.showEvent(
            event = mergeEvent.copy(id = "evt-537-bot", githubLogin = "oab-sentinel-gate[bot]"),
            isDemo = false,
            language = AppLanguage.ZH_HANT,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )
        val botTexts = collectAllText(view)
        assertTrue("Expected oab-sentinel-gate[bot] in $botTexts", botTexts.any { it.contains("oab-sentinel-gate[bot]") })
    }

    private fun collectAllText(root: View): List<String> {
        val out = mutableListOf<String>()
        if (root is TextView) {
            out.add(root.text?.toString().orEmpty())
        }
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                out.addAll(collectAllText(root.getChildAt(i)))
            }
        }
        return out
    }

    private fun findMarkdownTableScrollView(root: View): MarkdownTableHorizontalScrollView? {
        if (root is MarkdownTableHorizontalScrollView) return root
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                val found = findMarkdownTableScrollView(root.getChildAt(i))
                if (found != null) return found
            }
        }
        return null
    }
}
