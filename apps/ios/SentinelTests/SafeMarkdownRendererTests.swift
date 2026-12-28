import SwiftUI
import XCTest
@testable import Sentinel

final class SafeMarkdownRendererTests: XCTestCase {

    // MARK: - Block & Inline Rendering

    func testParsesHeadingsBoldItalicInlineCodeAndLists() {
        let md = """
        # R2 Fix Report
        ## Summary

        Updated **parser** with *safe* `inline_code` and ***both*** plus ~~old~~.

        - First **bullet**
          - Nested item
        1. Step one
        2. Step two

        > Quoted reviewer note

        ---
        """

        let doc = SafeMarkdownRenderer.parse(md)
        XCTAssertEqual(doc.blocks.count, 9)

        XCTAssertEqual(doc.blocks[0], .heading(level: 1, inlines: [.text("R2 Fix Report")]))
        XCTAssertEqual(doc.blocks[1], .heading(level: 2, inlines: [.text("Summary")]))
        XCTAssertEqual(
            doc.blocks[2],
            .paragraph(inlines: [
                .text("Updated "),
                .bold([.text("parser")]),
                .text(" with "),
                .italic([.text("safe")]),
                .text(" "),
                .code("inline_code"),
                .text(" and "),
                .boldItalic([.text("both")]),
                .text(" plus "),
                .strikethrough([.text("old")]),
                .text(".")
            ])
        )
        XCTAssertEqual(doc.blocks[3], .bulletItem(indent: 0, inlines: [.text("First "), .bold([.text("bullet")])]))
        XCTAssertEqual(doc.blocks[4], .bulletItem(indent: 1, inlines: [.text("Nested item")]))
        XCTAssertEqual(doc.blocks[5], .numberedItem(number: "1.", indent: 0, inlines: [.text("Step one")]))
        XCTAssertEqual(doc.blocks[6], .numberedItem(number: "2.", indent: 0, inlines: [.text("Step two")]))
        XCTAssertEqual(doc.blocks[7], .blockquote(inlines: [.text("Quoted reviewer note")]))
        XCTAssertEqual(doc.blocks[8], .thematicBreak)
    }

    func testParsesAndRendersAllHeadingLevelsH1ThroughH6() {
        let md = """
        # Level 1
        ## Level 2
        ### Level 3
        #### Level 4
        ##### Level 5
        ###### Level 6
        """

        let doc = SafeMarkdownRenderer.parse(md)
        XCTAssertEqual(doc.blocks.count, 6)

        for level in 1...6 {
            XCTAssertEqual(doc.blocks[level - 1], .heading(level: level, inlines: [.text("Level \(level)")]))
            if case .heading(let parsedLevel, let inlines) = doc.blocks[level - 1] {
                let font = SafeMarkdownRenderer.headingFont(for: parsedLevel)
                let attr = SafeMarkdownRenderer.renderAttributedString(
                    inlines: inlines,
                    baseFont: font,
                    isBold: true
                )
                XCTAssertEqual(String(attr.characters), "Level \(level)")
                XCTAssertFalse(attr.runs.isEmpty)
            }
        }

        // Pin heading font tiers: H1 != H2 != H3 != H4, and H4 == H5 == H6
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 1), .headline.bold())
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 2), .subheadline.bold())
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 3), .footnote.bold())
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 4), .caption.bold())
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 5), .caption.bold())
        XCTAssertEqual(SafeMarkdownRenderer.headingFont(for: 6), .caption.bold())
    }

    func testFencedCodeBlockPreservesLiteralMarkdownAndHtml() {
        let md = """
        ```swift
        let x = "**not bold**"
        let html = "<script>alert(1)</script>"
        ```
        """

        let doc = SafeMarkdownRenderer.parse(md)
        XCTAssertEqual(
            doc.blocks,
            [
                .codeBlock(
                    language: "swift",
                    code: "let x = \"**not bold**\"\nlet html = \"<script>alert(1)</script>\""
                )
            ]
        )
    }

    func testSnakeCaseIdentifiersDoNotTriggerUnderscoreItalics() {
        let doc = SafeMarkdownRenderer.parse("Check foo_bar_baz and a_b_c values.")
        XCTAssertEqual(
            doc.blocks,
            [.paragraph(inlines: [.text("Check foo_bar_baz and a_b_c values.")])]
        )
    }

    // MARK: - Adversarial Complexity & Caching (B11 F1)

    func testAdversarialQuadraticInputsScaleNearLinearly() {
        let halfRepeats = 10_922 // ~32,766 chars
        let fullRepeats = 21_845 // ~65,535 chars (GitHub comment size class)

        let corpora: [(String, (Int) -> String)] = [
            ("unmatched_open_bracket", { String(repeating: "[a ", count: $0) }),
            ("unmatched_image_open", { String(repeating: "![a ", count: $0 / 2) }),
            ("unmatched_link_paren", { String(repeating: "[a](", count: $0 / 2) }),
            ("unmatched_star", { String(repeating: "*a ", count: $0) }),
            ("unmatched_double_star", { String(repeating: "**a ", count: $0 / 2) }),
            ("unmatched_tilde", { String(repeating: "~~a ", count: $0 / 2) }),
            ("unmatched_backtick", { String(repeating: "`a ", count: $0) }),
            ("nested_brackets", { String(repeating: "[", count: $0 / 2) + "a" + String(repeating: "]", count: $0 / 2) }),
            ("heading_trailing_hashes", { "# " + String(repeating: " #", count: $0 / 2) })
        ]

        for (name, builder) in corpora {
            let halfInput = builder(halfRepeats)
            let fullInput = builder(fullRepeats)

            let t0 = CFAbsoluteTimeGetCurrent()
            let halfResult = SafeMarkdownRenderer.parseWithStats(halfInput)
            let halfMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0

            let t1 = CFAbsoluteTimeGetCurrent()
            let fullResult = SafeMarkdownRenderer.parseWithStats(fullInput)
            let fullMs = (CFAbsoluteTimeGetCurrent() - t1) * 1000.0

            XCTAssertFalse(halfResult.document.blocks.isEmpty, "\(name) half parse must produce output")
            XCTAssertFalse(fullResult.document.blocks.isEmpty, "\(name) full parse must produce output")

            let stepRatio = Double(fullResult.workSteps) / Double(max(1, halfResult.workSteps))
            print(String(
                format: "IOS_ADVERSARIAL[%@]: halfLen=%d (%.2fms, steps=%d) fullLen=%d (%.2fms, steps=%d) stepRatio=%.2fx",
                name, halfInput.count, halfMs, halfResult.workSteps, fullInput.count, fullMs, fullResult.workSteps, stepRatio
            ))

            XCTAssertLessThanOrEqual(
                stepRatio,
                2.5,
                "\(name) work steps must scale near-linearly (got \(stepRatio)x)"
            )
            XCTAssertLessThan(
                fullMs,
                1500.0,
                "\(name) 65KB parse must complete quickly (got \(fullMs)ms)"
            )
        }
    }

    func testParseCachedReturnsConsistentDocumentAcrossPayloads() {
        SafeMarkdownRenderer.clearCache()
        let first = SafeMarkdownRenderer.parseCached("# Payload A\n\nHello **world**")
        let second = SafeMarkdownRenderer.parseCached("# Payload A\n\nHello **world**")
        let third = SafeMarkdownRenderer.parseCached("# Payload B\n\nDifferent")

        XCTAssertEqual(first, second)
        XCTAssertEqual(third.blocks.first, .heading(level: 1, inlines: [.text("Payload B")]))
    }

    // MARK: - Hard Security Boundaries

    func testRawHtmlIsKeptStrictlyLiteralAndNeverParsed() {
        let htmlInputs = [
            "<script>alert(1)</script>",
            "<img src=\"https://evil.test/track.png\" onerror=\"alert(1)\">",
            "<a href=\"https://evil.test\">click me</a>",
            "<b>bold</b> and <i>italic</i>"
        ]

        for raw in htmlInputs {
            let doc = SafeMarkdownRenderer.parse(raw)
            XCTAssertEqual(doc.blocks, [.paragraph(inlines: [.text(raw)])])
            let plain = SafeMarkdownRenderer.renderPlainText(doc)
            XCTAssertEqual(plain, raw)

            if case .paragraph(let inlines) = doc.blocks[0] {
                let attributed = SafeMarkdownRenderer.renderAttributedString(inlines: inlines)
                XCTAssertEqual(String(attributed.characters), raw)
                for run in attributed.runs {
                    XCTAssertNil(run.link, "Raw HTML must never produce clickable links: \(raw)")
                }
            }
        }
    }

    func testRemoteImagesNeverAutoLoadAndRenderInspectablePlaceholder() {
        let md = "See ![architecture](https://evil.test/tracker.png) and ![](https://evil.test/pixel.gif)"
        let doc = SafeMarkdownRenderer.parse(md)

        XCTAssertEqual(
            doc.blocks,
            [
                .paragraph(inlines: [
                    .text("See "),
                    .image(alt: "architecture", url: "https://evil.test/tracker.png"),
                    .text(" and "),
                    .image(alt: "", url: "https://evil.test/pixel.gif")
                ])
            ]
        )

        let plain = SafeMarkdownRenderer.renderPlainText(doc)
        XCTAssertEqual(
            plain,
            "See [Image: architecture (https://evil.test/tracker.png)] and [Image: (https://evil.test/pixel.gif)]"
        )

        if case .paragraph(let inlines) = doc.blocks[0] {
            let attributed = SafeMarkdownRenderer.renderAttributedString(inlines: inlines)
            for run in attributed.runs {
                XCTAssertNil(run.link, "Images must never become clickable links")
            }
        }
    }

    func testDeceptiveLinkAlwaysRevealsDestinationUrl() {
        let md = "Verify [github.com](https://evil.test/phish) before approving."
        let doc = SafeMarkdownRenderer.parse(md)
        let expectedURL = URL(string: "https://evil.test/phish")!

        XCTAssertEqual(
            doc.blocks,
            [
                .paragraph(inlines: [
                    .text("Verify "),
                    .link(label: "github.com", url: expectedURL),
                    .text(" before approving.")
                ])
            ]
        )

        if case .paragraph(let inlines) = doc.blocks[0] {
            let attributed = SafeMarkdownRenderer.renderAttributedString(inlines: inlines)
            let rendered = String(attributed.characters)
            XCTAssertTrue(rendered.contains("github.com (https://evil.test/phish)"))
            let linkRuns = attributed.runs.compactMap { $0.link }
            XCTAssertEqual(linkRuns, [expectedURL])
        }
    }

    func testSelfLabeledLinkDoesNotDuplicateUrl() {
        let url = URL(string: "https://example.com/report")!
        XCTAssertEqual(
            SafeMarkdownRenderer.formatVisibleLinkText(label: "https://example.com/report", url: url),
            "https://example.com/report"
        )
    }

    func testUnsafeLinkSchemesAreRejectedAndNotClickable() {
        let unsafeLinks = [
            "[click](javascript:alert(1))",
            "[click](JAVASCRIPT:alert(1))",
            "[open](file:///etc/passwd)",
            "[payload](data:text/html,<script>alert(1)</script>)",
            "[call](tel:+15551234)",
            "[text](sms:+15551234)",
            "[mail](mailto:victim@example.com)",
            "[vb](vbscript:msgbox(1))",
            "[rel](/relative/path)"
        ]

        for md in unsafeLinks {
            let doc = SafeMarkdownRenderer.parse(md)
            XCTAssertEqual(doc.blocks, [.paragraph(inlines: [.text(md)])], "Unsafe link must stay literal: \(md)")
            if case .paragraph(let inlines) = doc.blocks[0] {
                let attributed = SafeMarkdownRenderer.renderAttributedString(inlines: inlines)
                for run in attributed.runs {
                    XCTAssertNil(run.link, "Unsafe link must never be clickable: \(md)")
                }
            }
        }

        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("javascript:alert(1)"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("file:///etc/passwd"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("data:text/plain,hi"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("tel:+1555"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("sms:+1555"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("https://example.com/a b"))
        XCTAssertNil(SafeMarkdownRenderer.validatedLinkURL("https://example.com/\nfoo"))
        XCTAssertNotNil(SafeMarkdownRenderer.validatedLinkURL("https://github.com/openabdev/openab-sentinel/pull/487#issuecomment-1"))
        XCTAssertNotNil(SafeMarkdownRenderer.validatedLinkURL("http://example.com/docs"))
    }

    // MARK: - Field Scope & Toggle State

    func testOnlyCommentAndBodyFieldsUseMarkdownRendering() {
        XCTAssertTrue(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Comment", payloadKind: "comment"))
        XCTAssertTrue(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Body", payloadKind: "issue_create"))
        XCTAssertTrue(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Body", payloadKind: "patch_edit"))
        XCTAssertTrue(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Review Body", payloadKind: "review"))
        XCTAssertTrue(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Review Comment", payloadKind: "comment"))

        // Non-body fields and json_fallback remain untouched plain text
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Title", payloadKind: "issue_create"))
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Labels", payloadKind: "labels"))
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "State", payloadKind: "patch_edit"))
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Commit Message", payloadKind: "pr_merge"))
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Payload (JSON)", payloadKind: "json_fallback"))
        XCTAssertFalse(SafeMarkdownRenderer.supportsMarkdown(fieldLabel: "Body", payloadKind: "json_fallback"))
    }

    func testExpandedCardStateDefaultsToRenderedTogglesToRawAndResetsOnEventSwitch() {
        var state = InlineExpandedCardState(eventId: "evt_1", isExpired: false)
        XCTAssertFalse(state.showRawPayload)

        state.toggleRawPayload()
        XCTAssertTrue(state.showRawPayload)

        state.toggleRawPayload()
        XCTAssertFalse(state.showRawPayload)

        state.toggleRawPayload()
        XCTAssertTrue(state.showRawPayload)
        state.resetForEvent(id: "evt_2", isExpired: false)
        XCTAssertFalse(state.showRawPayload, "Switching to another event must reset to Rendered mode")
    }

    func testRenderedRawLocalizationStringsExistInEnAndZhHant() {
        XCTAssertEqual(L10n.t("detail_payload_mode_rendered", .en), "Rendered")
        XCTAssertEqual(L10n.t("detail_payload_mode_raw", .en), "Raw")
        XCTAssertEqual(L10n.t("detail_payload_mode_rendered", .zhHant), "渲染")
        XCTAssertEqual(L10n.t("detail_payload_mode_raw", .zhHant), "原始")
    }
}
