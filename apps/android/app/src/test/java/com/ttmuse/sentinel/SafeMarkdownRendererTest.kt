package com.ttmuse.sentinel

import com.ttmuse.sentinel.ui.InlineExpandedCardState
import com.ttmuse.sentinel.ui.SafeMarkdownBlock
import com.ttmuse.sentinel.ui.SafeMarkdownInline
import com.ttmuse.sentinel.ui.SafeMarkdownRenderer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SafeMarkdownRendererTest {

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
