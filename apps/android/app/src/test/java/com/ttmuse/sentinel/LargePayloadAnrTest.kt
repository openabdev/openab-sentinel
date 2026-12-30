package com.ttmuse.sentinel

import android.app.Activity
import android.content.ClipboardManager
import android.content.Context
import android.graphics.text.LineBreaker
import android.os.Looper
import android.text.Layout
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.PayloadField
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ScanSummary
import com.ttmuse.sentinel.ui.InlineExpandedCardView
import com.ttmuse.sentinel.ui.PayloadTextChunker
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class LargePayloadAnrTest {

    private fun buildLargeBase64(length: Int = 82_300): String {
        val alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        val sb = StringBuilder(length)
        for (i in 0 until length) {
            sb.append(alphabet[i % alphabet.length])
        }
        return sb.toString()
    }

    private fun largeBlobEvent(id: String, body: String): GateEvent = GateEvent(
        id = id,
        cursor = 99L,
        caller = "agy-github-pilot",
        target = "ttmuse/example-repo",
        action = "POST /git/blobs",
        title = "POST /git/blobs",
        payloadRef = "sha256:blob545",
        reason = "Upload SPEC.md blob",
        risk = RiskLevel.RED,
        scan = ScanSummary(hits = emptyMap(), escalated = false),
        expiry = "2099-01-01T00:00:00Z",
        status = EventStatus.PENDING,
        payload = DecodedPayload(
            kind = "json_fallback",
            preview = "content: <base64>",
            fields = listOf(PayloadField(label = "JSON", value = body)),
            truncated = false
        )
    )

    private fun collectTaggedTextViews(root: View, tag: String): List<TextView> {
        val out = mutableListOf<TextView>()
        if (root is TextView && root.tag == tag) {
            out.add(root)
        }
        if (root is ViewGroup) {
            for (i in 0 until root.childCount) {
                out.addAll(collectTaggedTextViews(root.getChildAt(i), tag))
            }
        }
        return out
    }

    @Test
    fun chunkRawTextSplits82KBBase64WithExactLosslessRoundTrip() {
        val original = buildLargeBase64(82_300)
        val chunks = PayloadTextChunker.chunkRawText(original)

        assertTrue("Expected ~21 chunks for 82.3 KB payload, got ${chunks.size}", chunks.size >= 20)
        assertTrue("Every chunk must be <= 4096 chars", chunks.all { it.length <= PayloadTextChunker.DEFAULT_CHUNK_MAX_CHARS })
        assertEquals("Concatenated chunks must match full original with zero truncation", original, chunks.joinToString(""))
    }

    @Test
    fun chunkRawTextLeavesSmallStringsUntouched() {
        val small = "hello world\nshort payload"
        val chunks = PayloadTextChunker.chunkRawText(small)
        assertEquals(listOf(small), chunks)
    }

    @Test
    fun chunkRawTextPreservesNewlineBoundariesAndSurrogatePairs() {
        val multiline = (1..250).joinToString("\n") { "line-$it-" + "a".repeat(40) }
        val multiChunks = PayloadTextChunker.chunkRawText(multiline, maxChunkChars = 4_096)
        assertTrue(multiChunks.size >= 3)
        assertEquals(multiline, multiChunks.joinToString(""))
        // All non-final chunks should end on a newline when newlines are present
        for (i in 0 until multiChunks.lastIndex) {
            assertTrue("Expected chunk $i to end at newline boundary", multiChunks[i].endsWith("\n"))
        }

        // Surrogate pair right across the 4096-char boundary
        val emoji = "\uD83D\uDE00"
        val boundaryText = "x".repeat(4_095) + emoji + "y".repeat(50)
        val emojiChunks = PayloadTextChunker.chunkRawText(boundaryText, maxChunkChars = 4_096)
        assertEquals(2, emojiChunks.size)
        assertEquals(boundaryText, emojiChunks.joinToString(""))
        assertFalse("First chunk must not end with dangling high surrogate", Character.isHighSurrogate(emojiChunks[0].last()))
        assertFalse("Second chunk must not start with dangling low surrogate", Character.isLowSurrogate(emojiChunks[1].first()))
    }

    @Test
    fun collapsedDetailViewLazilyDefersPayloadInflation() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)
        val hugePayload = buildLargeBase64(82_300)

        view.showEvent(
            event = largeBlobEvent("evt-lazy-545", hugePayload),
            isDemo = false,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val contentContainer = view.findViewWithTag<ViewGroup>("detailPayloadContent")
        assertNotNull(contentContainer)
        assertEquals(View.GONE, contentContainer.visibility)
        assertEquals(
            "Collapsed payload container must NOT eagerly inflate payload TextViews",
            0,
            contentContainer.childCount
        )
    }

    @Test
    fun expandingLargePayloadRendersSimpleBreakChunksAndCopiesFullUntruncatedText() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)
        val hugePayload = buildLargeBase64(82_300)

        view.showEvent(
            event = largeBlobEvent("evt-expand-545", hugePayload),
            isDemo = false,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        val toggleRow = view.findViewWithTag<View>("detailPayloadToggleButton")
        toggleRow.performClick()

        // Wait for Dispatchers.Default async prep to complete and post back to Main looper
        val deadline = System.currentTimeMillis() + 5_000L
        var chunkViews = emptyList<TextView>()
        while (System.currentTimeMillis() < deadline) {
            shadowOf(Looper.getMainLooper()).idle()
            chunkViews = collectTaggedTextViews(view, "detailPayloadChunkText")
            if (chunkViews.isNotEmpty()) break
            Thread.sleep(15)
        }

        assertTrue("Expected >= 20 chunk TextViews for 82.3 KB payload, got ${chunkViews.size}", chunkViews.size >= 20)
        for (tv in chunkViews) {
            assertEquals(LineBreaker.BREAK_STRATEGY_SIMPLE, tv.breakStrategy)
            assertEquals(Layout.HYPHENATION_FREQUENCY_NONE, tv.hyphenationFrequency)
            assertFalse("Multi-chunk huge payload must not enable DynamicLayout inline selection", tv.isTextSelectable)
        }

        // Verify full untruncated payload is preserved across all chunk views
        val reconstructed = chunkViews.joinToString("") { it.text.toString().removePrefix("│ ") }
        assertEquals(hugePayload, reconstructed)

        // Verify 1-tap Copy button copies the FULL untruncated 82.3 KB string to clipboard
        val copyBtn = view.findViewWithTag<View>("detailPayloadCopyButton")
        assertNotNull("Copy button must be present in payload field header", copyBtn)
        copyBtn.performClick()

        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val copiedText = clipboard.primaryClip?.getItemAt(0)?.text?.toString()
        assertEquals("Copy button must copy full untruncated payload", hugePayload, copiedText)
    }

    @Test
    fun switchingEventDuringLargePayloadPrepNeverLeaksStalePayload() {
        val activity = Robolectric.buildActivity(Activity::class.java).setup().get()
        val view = InlineExpandedCardView(
            context = activity,
            onCollapse = {},
            onDecision = { _, _ -> },
            onExpired = {}
        )
        val palette = AppTheme.entries.first().palette(isDark = false)

        view.showEvent(
            event = largeBlobEvent("evt-race-a", buildLargeBase64(82_300)),
            isDemo = false,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )
        view.findViewWithTag<View>("detailPayloadToggleButton").performClick()

        // Immediately switch to a different event while evt-race-a prep is in flight
        view.showEvent(
            event = largeBlobEvent("evt-race-b", "tiny-payload"),
            isDemo = false,
            language = AppLanguage.EN,
            palette = palette,
            isDark = false,
            swapSwipeDirection = false
        )

        Thread.sleep(100)
        shadowOf(Looper.getMainLooper()).idle()

        val contentContainer = view.findViewWithTag<ViewGroup>("detailPayloadContent")
        assertEquals(View.GONE, contentContainer.visibility)
        assertEquals(0, contentContainer.childCount)
        assertEquals("evt-race-b", view.activeEventId())
    }
}
