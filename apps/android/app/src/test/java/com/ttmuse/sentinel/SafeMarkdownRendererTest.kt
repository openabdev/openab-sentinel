package com.ttmuse.sentinel

import android.graphics.Typeface
import android.text.method.ArrowKeyMovementMethod
import android.text.method.MovementMethod
import android.text.style.BackgroundColorSpan
import android.text.style.ClickableSpan
import android.text.style.ForegroundColorSpan
import android.text.style.LeadingMarginSpan
import android.text.style.RelativeSizeSpan
import android.text.style.StrikethroughSpan
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
import com.ttmuse.sentinel.ui.InlineExpandedCardState
import com.ttmuse.sentinel.ui.MarkdownTextViewHost
import com.ttmuse.sentinel.ui.RenderedMarkdownSpan
import com.ttmuse.sentinel.ui.SafeMarkdownBlock
import com.ttmuse.sentinel.ui.SafeMarkdownInline
import com.ttmuse.sentinel.ui.SafeMarkdownRenderer
import com.ttmuse.sentinel.ui.SafeMarkdownStyle
import com.ttmuse.sentinel.ui.SelectableLinkMovementMethod
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class SafeMarkdownRendererTest {

    private val testStyle = SafeMarkdownStyle(
        primaryTextColor = 0xFF111111.toInt(),
        secondaryTextColor = 0xFF666666.toInt(),
        linkColor = 0xFF0969DA.toInt(),
        codeBackgroundColor = 0x1F000000,
        quoteAccentColor = 0xFF888888.toInt(),
        density = 2.0f
    )

    @Test
    fun parsesHeadingsBoldItalicInlineCodeAndLists() {
        val md = """
            # R2 Fix Report
            ## Summary

            Updated **parser** with *safe* `inline_code` and ***both*** plus ~~old~~.

            - First **bullet**
              - Nested item
            1. Step one
            2. Step two

            > Quoted reviewer note

            ---
        """.trimIndent()

        val doc = SafeMarkdownRenderer.parse(md)
        assertEquals(9, doc.blocks.size)

        assertEquals(SafeMarkdownBlock.Heading(1, listOf(SafeMarkdownInline.Text("R2 Fix Report"))), doc.blocks[0])
        assertEquals(SafeMarkdownBlock.Heading(2, listOf(SafeMarkdownInline.Text("Summary"))), doc.blocks[1])
        assertEquals(
            SafeMarkdownBlock.Paragraph(
                listOf(
                    SafeMarkdownInline.Text("Updated "),
                    SafeMarkdownInline.Bold(listOf(SafeMarkdownInline.Text("parser"))),
                    SafeMarkdownInline.Text(" with "),
                    SafeMarkdownInline.Italic(listOf(SafeMarkdownInline.Text("safe"))),
                    SafeMarkdownInline.Text(" "),
                    SafeMarkdownInline.Code("inline_code"),
                    SafeMarkdownInline.Text(" and "),
                    SafeMarkdownInline.BoldItalic(listOf(SafeMarkdownInline.Text("both"))),
                    SafeMarkdownInline.Text(" plus "),
                    SafeMarkdownInline.Strikethrough(listOf(SafeMarkdownInline.Text("old"))),
                    SafeMarkdownInline.Text(".")
                )
            ),
            doc.blocks[2]
        )
        assertEquals(
            SafeMarkdownBlock.BulletItem(
                0,
                listOf(
                    SafeMarkdownInline.Text("First "),
                    SafeMarkdownInline.Bold(listOf(SafeMarkdownInline.Text("bullet")))
                )
            ),
            doc.blocks[3]
        )
        assertEquals(SafeMarkdownBlock.BulletItem(1, listOf(SafeMarkdownInline.Text("Nested item"))), doc.blocks[4])
        assertEquals(SafeMarkdownBlock.NumberedItem("1.", 0, listOf(SafeMarkdownInline.Text("Step one"))), doc.blocks[5])
        assertEquals(SafeMarkdownBlock.NumberedItem("2.", 0, listOf(SafeMarkdownInline.Text("Step two"))), doc.blocks[6])
        assertEquals(SafeMarkdownBlock.Blockquote(listOf(SafeMarkdownInline.Text("Quoted reviewer note"))), doc.blocks[7])
        assertEquals(SafeMarkdownBlock.ThematicBreak, doc.blocks[8])
    }

    @Test
    fun parsesAndRendersAllHeadingLevelsH1ThroughH6() {
        val md = """
            # Level 1
            ## Level 2
            ### Level 3
            #### Level 4
            ##### Level 5
            ###### Level 6
        """.trimIndent()

        val doc = SafeMarkdownRenderer.parse(md)
        assertEquals(6, doc.blocks.size)
        for (level in 1..6) {
            assertEquals(
                SafeMarkdownBlock.Heading(level, listOf(SafeMarkdownInline.Text("Level $level"))),
                doc.blocks[level - 1]
            )
        }

        val rendered = SafeMarkdownRenderer.renderToSpanModel(md, testStyle) {}
        val expectedScales = mapOf(
            1 to 1.30f,
            2 to 1.18f,
            3 to 1.08f,
            4 to 1.02f,
            5 to 1.02f,
            6 to 1.02f
        )
        for (level in 1..6) {
            val label = "Level $level"
            val start = rendered.text.indexOf(label)
            assertTrue("Missing heading text for H$level", start >= 0)
            val end = start + label.length
            val sizeSpan = rendered.spans.filterIsInstance<RenderedMarkdownSpan.RelativeSize>()
                .firstOrNull { it.start == start && it.end == end }
            assertNotNull("Missing RelativeSize span for H$level", sizeSpan)
            assertEquals(expectedScales[level]!!, sizeSpan!!.proportion, 0.0001f)

            val boldSpan = rendered.spans.filterIsInstance<RenderedMarkdownSpan.Style>()
                .firstOrNull { it.start == start && it.end == end && it.typefaceStyle == Typeface.BOLD }
            assertNotNull("Missing BOLD StyleSpan for H$level", boldSpan)
        }
    }

    @Test
    fun renderToSpanModelCoversCodeBlocksInlineCodeBlockquotesListsBreaksAndLinks() {
        val clickedUrls = mutableListOf<String>()
        val md = """
            # Title

            Use **bold**, *italic*, ***both***, ~~strike~~, `code_val`, and [Docs](https://example.com/docs).

            ```kotlin
            val ok = true
            ```

            > Security note

            - Bullet one
              - Nested bullet
            1. First step

            ---

            ![diagram](https://evil.test/img.png)
        """.trimIndent()

        val rendered = SafeMarkdownRenderer.renderToSpanModel(md, testStyle) { url ->
            clickedUrls.add(url)
        }

        // Heading
        val titleStart = rendered.text.indexOf("Title")
        assertTrue(titleStart >= 0)
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.RelativeSize &&
                    it.start == titleStart &&
                    it.end == titleStart + "Title".length &&
                    it.proportion == 1.30f
            }
        )

        // Inline styles
        val boldStart = rendered.text.indexOf("bold")
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Style && it.start == boldStart && it.typefaceStyle == Typeface.BOLD })
        val italicStart = rendered.text.indexOf("italic")
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Style && it.start == italicStart && it.typefaceStyle == Typeface.ITALIC })
        val bothStart = rendered.text.indexOf("both")
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Style && it.start == bothStart && it.typefaceStyle == Typeface.BOLD_ITALIC })
        val strikeStart = rendered.text.indexOf("strike")
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Strikethrough && it.start == strikeStart })

        // Inline code
        val inlineCodeStart = rendered.text.indexOf(" code_val ")
        assertTrue("Inline code should be padded", inlineCodeStart >= 0)
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Monospace && it.start == inlineCodeStart })
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.BackgroundColor &&
                    it.start == inlineCodeStart &&
                    it.color == testStyle.codeBackgroundColor
            }
        )

        // Fenced code block (language + code)
        val langStart = rendered.text.indexOf("kotlin\n")
        assertTrue(langStart >= 0)
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.RelativeSize && it.start == langStart && it.proportion == 0.85f
            }
        )
        val codeBodyStart = rendered.text.indexOf("val ok = true")
        assertTrue(codeBodyStart >= 0)
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Monospace && it.start == codeBodyStart })
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.RelativeSize && it.start == codeBodyStart && it.proportion == 0.92f
            }
        )

        // Blockquote
        val quotePrefixStart = rendered.text.indexOf("▎ ")
        assertTrue(quotePrefixStart >= 0)
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.ForegroundColor &&
                    it.start == quotePrefixStart &&
                    it.color == testStyle.quoteAccentColor
            }
        )
        val quoteBodyStart = rendered.text.indexOf("Security note")
        assertTrue(
            rendered.spans.any {
                it is RenderedMarkdownSpan.Style && it.start == quoteBodyStart && it.typefaceStyle == Typeface.ITALIC
            }
        )

        // Bullet & numbered lists + indentation
        assertTrue(rendered.text.contains("• Bullet one"))
        assertTrue(rendered.text.contains("• Nested bullet"))
        assertTrue(rendered.text.contains("1. First step"))
        val leadingMargins = rendered.spans.filterIsInstance<RenderedMarkdownSpan.LeadingMargin>()
        assertTrue("Expected LeadingMargin spans for blockquote and lists", leadingMargins.size >= 4)
        val nestedBulletStart = rendered.text.indexOf("• Nested bullet")
        val nestedMargin = leadingMargins.firstOrNull { it.start == nestedBulletStart }
        assertNotNull(nestedMargin)
        assertTrue("Nested bullet must have positive first-line indent", nestedMargin!!.first > 0)

        // Thematic break
        assertTrue(rendered.text.contains("──────────"))

        // Image placeholder: styled as monospace, NEVER clickable
        val imgText = "[Image: diagram (https://evil.test/img.png)]"
        val imgStart = rendered.text.indexOf(imgText)
        assertTrue(imgStart >= 0)
        assertTrue(rendered.spans.any { it is RenderedMarkdownSpan.Monospace && it.start == imgStart })

        // Link span: visible destination URL + clickable callback fires
        val linkSpans = rendered.spans.filterIsInstance<RenderedMarkdownSpan.ClickableLink>()
        assertEquals(1, linkSpans.size)
        val linkSpan = linkSpans.single()
        assertEquals("Docs (https://example.com/docs)", rendered.text.substring(linkSpan.start, linkSpan.end))
        assertEquals("https://example.com/docs", linkSpan.url)

        // Verify Android span conversion & ClickableSpan dispatch
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.Style(0, 1, Typeface.BOLD)) is StyleSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.RelativeSize(0, 1, 1.3f)) is RelativeSizeSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.Monospace(0, 1)) is TypefaceSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.BackgroundColor(0, 1, 0)) is BackgroundColorSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.ForegroundColor(0, 1, 0)) is ForegroundColorSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.Strikethrough(0, 1)) is StrikethroughSpan)
        assertTrue(SafeMarkdownRenderer.toAndroidSpan(RenderedMarkdownSpan.LeadingMargin(0, 1, 8, 16)) is LeadingMarginSpan.Standard)

        val androidLinkSpan = SafeMarkdownRenderer.toAndroidSpan(linkSpan) as ClickableSpan
        linkSpan.onClick(linkSpan.url)
        assertEquals(listOf("https://example.com/docs"), clickedUrls)
        assertNotNull(androidLinkSpan)
    }

    @Test
    fun renderToSpanModelProducesZeroClickableSpansForUnsafeLinksAndRawHtml() {
        val md = "[x](javascript:alert(1)) [y](file:///etc/passwd) <a href=\"https://evil.test\">click</a>"
        val rendered = SafeMarkdownRenderer.renderToSpanModel(md, testStyle) {}
        assertTrue(rendered.spans.filterIsInstance<RenderedMarkdownSpan.ClickableLink>().isEmpty())
        assertEquals(md, rendered.text)
    }

    @Test
    fun configureRenderedMarkdownTextViewPreservesSelectableLinkMovementMethod() {
        // Fake host reproducing AOSP TextView.setTextIsSelectable(true) internally
        // replacing movementMethod with plain ArrowKeyMovementMethod.
        val callLog = mutableListOf<String>()
        var selectable = false
        val fakeArrowMethod = object : ArrowKeyMovementMethod() {}
        val host = object : MarkdownTextViewHost {
            override var textValue: CharSequence = ""
            override var textSizeSp: Float = 0f
            override var primaryTextColor: Int = 0
            override var lineSpacingAdd: Float = 0f
            override var lineSpacingMult: Float = 0f
            override var highlightColorValue: Int = 0
            override var linksClickableValue: Boolean = false
            override var movementMethodValue: MovementMethod? = null
                set(value) {
                    field = value
                    callLog.add("movementMethod=${value?.javaClass?.simpleName}")
                }

            override fun setTextIsSelectableFlag(s: Boolean) {
                selectable = s
                callLog.add("setTextIsSelectable($s)")
                // Simulate AOSP TextView.setTextIsSelectable(true) clobbering movementMethod:
                if (s) {
                    movementMethodValue = fakeArrowMethod
                }
            }
        }

        SafeMarkdownRenderer.applyRenderedMarkdownTextViewConfig(
            host = host,
            renderedText = "Check Docs (https://example.com)",
            primaryTextColor = testStyle.primaryTextColor
        )

        assertTrue("TextView must remain selectable", selectable)
        assertTrue("linksClickable must be enabled", host.linksClickableValue)
        assertSame(
            "movementMethod must be SelectableLinkMovementMethod (not clobbered by setTextIsSelectable)",
            SelectableLinkMovementMethod.instance,
            host.movementMethodValue
        )
        val selectableIdx = callLog.indexOf("setTextIsSelectable(true)")
        val linkMethodIdx = callLog.lastIndexOf("movementMethod=SelectableLinkMovementMethod")
        assertTrue("setTextIsSelectable(true) must precede SelectableLinkMovementMethod assignment", selectableIdx in 0 until linkMethodIdx)

        // Verify SelectableLinkMovementMethod tap vs selection dispatch
        var clicked = 0
        assertTrue(
            "Tap inside line bounds with no selection range must invoke ClickableSpan",
            SelectableLinkMovementMethod.dispatchClickableSpanAtOffset(
                selectionStart = 5,
                selectionEnd = 5,
                isWithinLineHorizontalBounds = true,
                spansAtOffset = listOf { clicked += 1 }
            )
        )
        assertEquals(1, clicked)

        assertFalse(
            "Active text selection range must not fire link click",
            SelectableLinkMovementMethod.dispatchClickableSpanAtOffset(
                selectionStart = 2,
                selectionEnd = 10,
                isWithinLineHorizontalBounds = true,
                spansAtOffset = listOf { clicked += 1 }
            )
        )
        assertFalse(
            "Tap past line horizontal bounds must not fire link click",
            SelectableLinkMovementMethod.dispatchClickableSpanAtOffset(
                selectionStart = 5,
                selectionEnd = 5,
                isWithinLineHorizontalBounds = false,
                spansAtOffset = listOf { clicked += 1 }
            )
        )
        assertEquals(1, clicked)

        // Verify InlineExpandedCardView wires through configureRenderedMarkdownTextView
        val viewSource = File("src/main/java/com/ttmuse/sentinel/ui/InlineExpandedCardView.kt").readText()
        assertTrue(
            "InlineExpandedCardView must use SafeMarkdownRenderer.configureRenderedMarkdownTextView",
            viewSource.contains("SafeMarkdownRenderer.configureRenderedMarkdownTextView(")
        )
    }

    @Test
    fun adversarialQuadraticInputsScaleNearLinearly() {
        val halfRepeats = 10_922 // ~32,766 chars
        val fullRepeats = 21_845 // ~65,535 chars (GitHub comment size class)

        val corpora = listOf(
            "unmatched_open_bracket" to { n: Int -> "[a ".repeat(n) },
            "unmatched_image_open" to { n: Int -> "![a ".repeat(n / 2) },
            "unmatched_link_paren" to { n: Int -> "[a](".repeat(n / 2) },
            "unmatched_star" to { n: Int -> "*a ".repeat(n) },
            "unmatched_double_star" to { n: Int -> "**a ".repeat(n / 2) },
            "unmatched_tilde" to { n: Int -> "~~a ".repeat(n / 2) },
            "unmatched_backtick" to { n: Int -> "`a ".repeat(n) },
            "nested_brackets" to { n: Int -> "[".repeat(n / 2) + "a" + "]".repeat(n / 2) },
            "heading_trailing_hashes" to { n: Int -> "# " + " #".repeat(n / 2) }
        )

        for ((name, builder) in corpora) {
            val halfInput = builder(halfRepeats)
            val fullInput = builder(fullRepeats)

            val t0 = System.nanoTime()
            val (halfDoc, halfSteps) = SafeMarkdownRenderer.parseWithStats(halfInput)
            val halfMs = (System.nanoTime() - t0) / 1_000_000.0

            val t1 = System.nanoTime()
            val (fullDoc, fullSteps) = SafeMarkdownRenderer.parseWithStats(fullInput)
            val fullMs = (System.nanoTime() - t1) / 1_000_000.0

            assertTrue("$name half parse must produce output", halfDoc.blocks.isNotEmpty())
            assertTrue("$name full parse must produce output", fullDoc.blocks.isNotEmpty())

            val stepRatio = fullSteps.toDouble() / halfSteps.coerceAtLeast(1).toDouble()
            println("ANDROID_ADVERSARIAL[$name]: halfLen=${halfInput.length} (${String.format("%.2f", halfMs)}ms, steps=$halfSteps) fullLen=${fullInput.length} (${String.format("%.2f", fullMs)}ms, steps=$fullSteps) stepRatio=${String.format("%.2f", stepRatio)}x")

            assertTrue(
                "$name work steps must scale near-linearly (expected <= 2.5x, got ${stepRatio}x)",
                stepRatio <= 2.5
            )
            assertTrue(
                "$name 65KB parse must complete well under 1000ms (got ${fullMs}ms)",
                fullMs < 1000.0
            )
        }
    }

    @Test
    fun parseCachedReturnsIdenticalDocumentAndTracksDistinctPayloads() {
        SafeMarkdownRenderer.clearCache()
        val first = SafeMarkdownRenderer.parseCached("# Payload A\n\nHello **world**")
        val second = SafeMarkdownRenderer.parseCached("# Payload A\n\nHello **world**")
        val third = SafeMarkdownRenderer.parseCached("# Payload B\n\nDifferent")

        assertSame("Repeated parseCached for same payload must return cached document instance", first, second)
        assertEquals(SafeMarkdownBlock.Heading(1, listOf(SafeMarkdownInline.Text("Payload B"))), third.blocks[0])
    }

    @Test
    fun fencedCodeBlockPreservesLiteralMarkdownAndHtml() {
        val md = """
            ```kotlin
            val x = "**not bold**"
            val html = "<script>alert(1)</script>"
            ```
        """.trimIndent()

        val doc = SafeMarkdownRenderer.parse(md)
        assertEquals(
            listOf(
                SafeMarkdownBlock.CodeBlock(
                    language = "kotlin",
                    code = "val x = \"**not bold**\"\nval html = \"<script>alert(1)</script>\""
                )
            ),
            doc.blocks
        )
    }

    @Test
    fun snakeCaseIdentifiersDoNotTriggerUnderscoreItalics() {
        val doc = SafeMarkdownRenderer.parse("Check foo_bar_baz and a_b_c values.")
        assertEquals(
            listOf(SafeMarkdownBlock.Paragraph(listOf(SafeMarkdownInline.Text("Check foo_bar_baz and a_b_c values.")))),
            doc.blocks
        )
    }

    @Test
    fun rawHtmlIsKeptStrictlyLiteralAndNeverParsed() {
        val htmlInputs = listOf(
            "<script>alert(1)</script>",
            "<img src=\"https://evil.test/track.png\" onerror=\"alert(1)\">",
            "<a href=\"https://evil.test\">click me</a>",
            "<b>bold</b> and <i>italic</i>"
        )

        for (raw in htmlInputs) {
            val doc = SafeMarkdownRenderer.parse(raw)
            assertEquals(
                listOf(SafeMarkdownBlock.Paragraph(listOf(SafeMarkdownInline.Text(raw)))),
                doc.blocks
            )
            assertEquals(raw, SafeMarkdownRenderer.renderPlainText(doc))
        }
    }

    @Test
    fun remoteImagesNeverAutoLoadAndRenderInspectablePlaceholder() {
        val md = "See ![architecture](https://evil.test/tracker.png) and ![](https://evil.test/pixel.gif)"
        val doc = SafeMarkdownRenderer.parse(md)

        assertEquals(
            listOf(
                SafeMarkdownBlock.Paragraph(
                    listOf(
                        SafeMarkdownInline.Text("See "),
                        SafeMarkdownInline.Image("architecture", "https://evil.test/tracker.png"),
                        SafeMarkdownInline.Text(" and "),
                        SafeMarkdownInline.Image("", "https://evil.test/pixel.gif")
                    )
                )
            ),
            doc.blocks
        )
        assertEquals(
            "See [Image: architecture (https://evil.test/tracker.png)] and [Image: (https://evil.test/pixel.gif)]",
            SafeMarkdownRenderer.renderPlainText(doc)
        )
    }

    @Test
    fun deceptiveLinkAlwaysRevealsDestinationUrl() {
        val md = "Verify [github.com](https://evil.test/phish) before approving."
        val doc = SafeMarkdownRenderer.parse(md)

        assertEquals(
            listOf(
                SafeMarkdownBlock.Paragraph(
                    listOf(
                        SafeMarkdownInline.Text("Verify "),
                        SafeMarkdownInline.Link("github.com", "https://evil.test/phish"),
                        SafeMarkdownInline.Text(" before approving.")
                    )
                )
            ),
            doc.blocks
        )
        val plain = SafeMarkdownRenderer.renderPlainText(doc)
        assertTrue(plain.contains("github.com (https://evil.test/phish)"))
    }

    @Test
    fun selfLabeledLinkDoesNotDuplicateUrl() {
        assertEquals(
            "https://example.com/report",
            SafeMarkdownRenderer.formatVisibleLinkText("https://example.com/report", "https://example.com/report")
        )
    }

    @Test
    fun unsafeLinkSchemesAreRejectedAndNotClickable() {
        val unsafeLinks = listOf(
            "[click](javascript:alert(1))",
            "[click](JAVASCRIPT:alert(1))",
            "[open](file:///etc/passwd)",
            "[payload](data:text/html,<script>alert(1)</script>)",
            "[call](tel:+15551234)",
            "[text](sms:+15551234)",
            "[mail](mailto:victim@example.com)",
            "[vb](vbscript:msgbox(1))",
            "[rel](/relative/path)"
        )

        for (md in unsafeLinks) {
            val doc = SafeMarkdownRenderer.parse(md)
            assertEquals(
                listOf(SafeMarkdownBlock.Paragraph(listOf(SafeMarkdownInline.Text(md)))),
                doc.blocks
            )
        }

        assertNull(SafeMarkdownRenderer.validatedLinkUrl("javascript:alert(1)"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("file:///etc/passwd"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("data:text/plain,hi"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("tel:+1555"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("sms:+1555"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("https://example.com/a b"))
        assertNull(SafeMarkdownRenderer.validatedLinkUrl("https://example.com/\nfoo"))
        assertNotNull(SafeMarkdownRenderer.validatedLinkUrl("https://github.com/openabdev/openab-sentinel/pull/487#issuecomment-1"))
        assertNotNull(SafeMarkdownRenderer.validatedLinkUrl("http://example.com/docs"))
    }

    @Test
    fun onlyCommentAndBodyFieldsUseMarkdownRendering() {
        assertTrue(SafeMarkdownRenderer.supportsMarkdown("Comment", "comment"))
        assertTrue(SafeMarkdownRenderer.supportsMarkdown("Body", "issue_create"))
        assertTrue(SafeMarkdownRenderer.supportsMarkdown("Body", "patch_edit"))
        assertTrue(SafeMarkdownRenderer.supportsMarkdown("Review Body", "review"))
        assertTrue(SafeMarkdownRenderer.supportsMarkdown("Review Comment", "comment"))

        assertFalse(SafeMarkdownRenderer.supportsMarkdown("Title", "issue_create"))
        assertFalse(SafeMarkdownRenderer.supportsMarkdown("Labels", "labels"))
        assertFalse(SafeMarkdownRenderer.supportsMarkdown("State", "patch_edit"))
        assertFalse(SafeMarkdownRenderer.supportsMarkdown("Commit Message", "pr_merge"))
        assertFalse(SafeMarkdownRenderer.supportsMarkdown("Payload (JSON)", "json_fallback"))
        assertFalse(SafeMarkdownRenderer.supportsMarkdown("Body", "json_fallback"))
    }

    @Test
    fun expandedCardStateDefaultsToRenderedTogglesToRawAndResetsOnEventSwitch() {
        val state = InlineExpandedCardState(activeEventId = "evt_1", isExpired = false)
        assertFalse(state.showRawPayload)

        state.toggleRawPayload()
        assertTrue(state.showRawPayload)

        state.toggleRawPayload()
        assertFalse(state.showRawPayload)

        state.toggleRawPayload()
        assertTrue(state.showRawPayload)
        state.resetForEvent(id = "evt_2", isExpired = false)
        assertFalse(state.showRawPayload)
    }
}
