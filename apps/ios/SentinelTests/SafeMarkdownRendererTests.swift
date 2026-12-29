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

    // MARK: - GFM Task Lists (#489)

    func testParsesGfmTaskListsAcrossMarkersNestingAndInlineFormatting() {
        let md = """
        - [ ] Unchecked item
        - [x] Checked **bold** `code` [Docs](https://example.com/docs)
        - [X] Uppercase checked
          * [ ] Nested star task
          + [x] Nested plus task
        - [ ]
        - [ ]No space stays bullet
        - [y] Invalid marker stays bullet
        """

        let doc = SafeMarkdownRenderer.parse(md)
        XCTAssertEqual(doc.blocks.count, 8)
        XCTAssertEqual(doc.blocks[0], .taskItem(checked: false, indent: 0, inlines: [.text("Unchecked item")]))
        XCTAssertEqual(
            doc.blocks[1],
            .taskItem(
                checked: true,
                indent: 0,
                inlines: [
                    .text("Checked "),
                    .bold([.text("bold")]),
                    .text(" "),
                    .code("code"),
                    .text(" "),
                    .link(label: "Docs", url: URL(string: "https://example.com/docs")!)
                ]
            )
        )
        XCTAssertEqual(doc.blocks[2], .taskItem(checked: true, indent: 0, inlines: [.text("Uppercase checked")]))
        XCTAssertEqual(doc.blocks[3], .taskItem(checked: false, indent: 1, inlines: [.text("Nested star task")]))
        XCTAssertEqual(doc.blocks[4], .taskItem(checked: true, indent: 1, inlines: [.text("Nested plus task")]))
        XCTAssertEqual(doc.blocks[5], .taskItem(checked: false, indent: 0, inlines: []))
        XCTAssertEqual(doc.blocks[6], .bulletItem(indent: 0, inlines: [.text("[ ]No space stays bullet")]))
        XCTAssertEqual(doc.blocks[7], .bulletItem(indent: 0, inlines: [.text("[y] Invalid marker stays bullet")]))

        let plain = SafeMarkdownRenderer.renderPlainText(doc)
        XCTAssertTrue(plain.contains("☐ Unchecked item"))
        XCTAssertTrue(plain.contains("☑ Checked bold code Docs (https://example.com/docs)"))
        XCTAssertTrue(plain.contains("☑ Uppercase checked"))
    }

    func testTaskListPreservesSecurityBoundaries() {
        let md = """
        - [x] <script>alert(1)</script> [bad](javascript:alert(1)) ![px](https://evil.test/p.gif)
        """
        let doc = SafeMarkdownRenderer.parse(md)
        guard case .taskItem(let checked, _, let inlines) = doc.blocks.first else {
            return XCTFail("Expected taskItem block")
        }
        XCTAssertTrue(checked)
        let attr = SafeMarkdownRenderer.renderAttributedString(inlines: inlines)
        let rendered = String(attr.characters)
        XCTAssertTrue(rendered.contains("<script>alert(1)</script>"))
        XCTAssertTrue(rendered.contains("[bad](javascript:alert(1))"))
        XCTAssertTrue(rendered.contains("[Image: px (https://evil.test/p.gif)]"))
        for run in attr.runs {
            XCTAssertNil(run.link, "Unsafe link/HTML/image in task item must never be clickable")
        }
    }

    // MARK: - GFM Pipe Tables (#489)

    func testParsesGfmTableWithAlignmentsEscapedPipesAndInlineCodePipes() {
        let md = """
        Summary before table:
        | Feature | Status | Score |
        | :--- | :---: | ---: |
        | **Auth** | `a | b` | 100 |
        | Pipe \\| Test | [Spec](https://example.com/spec) | 95 |
        | Short row |
        | Extra | Col | Ignored | Overflow |
        """

        let doc = SafeMarkdownRenderer.parse(md)
        XCTAssertEqual(doc.blocks.count, 2)
        XCTAssertEqual(doc.blocks[0], .paragraph(inlines: [.text("Summary before table:")]))

        guard case .table(let headers, let alignments, let rows) = doc.blocks[1] else {
            return XCTFail("Expected table block")
        }
        XCTAssertEqual(headers, [[.text("Feature")], [.text("Status")], [.text("Score")]])
        XCTAssertEqual(alignments, [.left, .center, .right])
        XCTAssertEqual(rows.count, 4)

        XCTAssertEqual(rows[0][0], [.bold([.text("Auth")])])
        XCTAssertEqual(rows[0][1], [.code("a | b")])
        XCTAssertEqual(rows[0][2], [.text("100")])

        XCTAssertEqual(rows[1][0], [.text("Pipe | Test")])
        XCTAssertEqual(rows[1][1], [.link(label: "Spec", url: URL(string: "https://example.com/spec")!)])
        XCTAssertEqual(rows[1][2], [.text("95")])

        // Short row padded to column count
        XCTAssertEqual(rows[2], [[.text("Short row")], [], []])
        // Wide row truncated to column count
        XCTAssertEqual(rows[3], [[.text("Extra")], [.text("Col")], [.text("Ignored")]])

        let plain = SafeMarkdownRenderer.renderPlainText(doc)
        XCTAssertTrue(plain.contains("Feature | Status | Score"))
        XCTAssertTrue(plain.contains("Pipe | Test | Spec (https://example.com/spec) | 95"))
    }

    func testParsesTableWithoutOuterPipesAndHeaderOnlyTable() {
        let noOuter = """
        Col A | Col B
        --- | ---:
        val 1 | val 2
        """
        let doc1 = SafeMarkdownRenderer.parse(noOuter)
        guard case .table(let h1, let a1, let r1) = doc1.blocks.first else {
            return XCTFail("Expected table without outer pipes")
        }
        XCTAssertEqual(h1, [[.text("Col A")], [.text("Col B")]])
        XCTAssertEqual(a1, [.left, .right])
        XCTAssertEqual(r1.count, 1)

        let headerOnly = """
        | Only Header |
        | :---: |
        """
        let doc2 = SafeMarkdownRenderer.parse(headerOnly)
        guard case .table(let h2, let a2, let r2) = doc2.blocks.first else {
            return XCTFail("Expected header-only table")
        }
        XCTAssertEqual(h2, [[.text("Only Header")]])
        XCTAssertEqual(a2, [.center])
        XCTAssertTrue(r2.isEmpty)
    }

    func testInvalidTablesFallBackToParagraphAndTableCellsPreserveSecurityBoundaries() {
        let mismatched = """
        | A | B |
        | --- |
        | 1 | 2 |
        """
        let mismatchedDoc = SafeMarkdownRenderer.parse(mismatched)
        if case .table = mismatchedDoc.blocks.first {
            XCTFail("Mismatched header/delimiter column count must not parse as table")
        }

        let hostileTable = """
        | Payload | Link |
        | --- | --- |
        | <script>alert(1)</script> | [x](javascript:alert(1)) |
        | ![img](https://evil.test/t.png) | [github.com](https://evil.test/phish) |
        """
        let doc = SafeMarkdownRenderer.parse(hostileTable)
        guard case .table(_, _, let rows) = doc.blocks.first else {
            return XCTFail("Expected table block")
        }
        XCTAssertEqual(rows.count, 2)

        let htmlAttr = SafeMarkdownRenderer.renderAttributedString(inlines: rows[0][0])
        XCTAssertEqual(String(htmlAttr.characters), "<script>alert(1)</script>")
        XCTAssertTrue(htmlAttr.runs.allSatisfy { $0.link == nil })

        let unsafeLinkAttr = SafeMarkdownRenderer.renderAttributedString(inlines: rows[0][1])
        XCTAssertEqual(String(unsafeLinkAttr.characters), "[x](javascript:alert(1))")
        XCTAssertTrue(unsafeLinkAttr.runs.allSatisfy { $0.link == nil })

        let imgAttr = SafeMarkdownRenderer.renderAttributedString(inlines: rows[1][0])
        XCTAssertEqual(String(imgAttr.characters), "[Image: img (https://evil.test/t.png)]")
        XCTAssertTrue(imgAttr.runs.allSatisfy { $0.link == nil })

        let phishAttr = SafeMarkdownRenderer.renderAttributedString(inlines: rows[1][1])
        XCTAssertEqual(String(phishAttr.characters), "github.com (https://evil.test/phish)")
        XCTAssertEqual(phishAttr.runs.compactMap { $0.link }, [URL(string: "https://evil.test/phish")!])
    }

    func testTableColumnAndRowBoundsPreventDoSWithoutDroppingContent() {
        // Exceeding maxTableColumns falls back to paragraph
        let tooManyCols = SafeMarkdownRenderer.maxTableColumns + 5
        let header = "| " + (1...tooManyCols).map { "C\($0)" }.joined(separator: " | ") + " |"
        let delim = "| " + (1...tooManyCols).map { _ in "---" }.joined(separator: " | ") + " |"
        let wideDoc = SafeMarkdownRenderer.parse(header + "\n" + delim)
        XCTAssertFalse(wideDoc.blocks.contains { if case .table = $0 { return true }; return false })
        XCTAssertTrue(SafeMarkdownRenderer.renderPlainText(wideDoc).contains("C1"))

        // Exceeding maxTableRows caps table body rows and preserves trailing lines
        let extraRows = SafeMarkdownRenderer.maxTableRows + 20
        var lines = ["| K | V |", "| --- | --- |"]
        for i in 1...extraRows {
            lines.append("| k\(i) | v\(i) |")
        }
        let tallDoc = SafeMarkdownRenderer.parse(lines.joined(separator: "\n"))
        guard case .table(_, _, let rows) = tallDoc.blocks.first else {
            return XCTFail("Expected table block")
        }
        XCTAssertEqual(rows.count, SafeMarkdownRenderer.maxTableRows)
        XCTAssertTrue(SafeMarkdownRenderer.renderPlainText(tallDoc).contains("k\(extraRows)"))
    }

    func testTableInlineCodePreservesLiteralEscapedPipe() {
        let md = """
        | Expr | Status |
        | --- | --- |
        | `a \\| b` | ok |
        """
        let doc = SafeMarkdownRenderer.parse(md)
        guard case .table(_, _, let rows) = doc.blocks.first else {
            return XCTFail("Expected table block")
        }
        XCTAssertEqual(rows.count, 1)
        XCTAssertEqual(rows[0][0], [.code("a \\| b")], "Escaped pipe inside inline code span must stay literal")
        XCTAssertEqual(rows[0][1], [.text("ok")])
    }

    func testDocumentLevelTableCountAndTotalCellBudgetsPreventAggregateDoS() {
        // 1. Chaining more than maxTablesPerDocument small valid tables degrades excess tables to paragraphs
        let chainedCount = SafeMarkdownRenderer.maxTablesPerDocument + 14
        let chainedMd = (1...chainedCount).map { i in
            "| H\(i) | V\(i) |\n| --- | --- |\n| a\(i) | b\(i) |"
        }.joined(separator: "\n\n")

        let chainedDoc = SafeMarkdownRenderer.parse(chainedMd)
        let parsedTableCount = chainedDoc.blocks.filter { if case .table = $0 { return true }; return false }.count
        XCTAssertEqual(parsedTableCount, SafeMarkdownRenderer.maxTablesPerDocument)
        let chainedPlain = SafeMarkdownRenderer.renderPlainText(chainedDoc)
        XCTAssertTrue(chainedPlain.contains("H\(chainedCount)"), "Excess tables must degrade to text without data loss")

        // 2. Total cells across all tables in a document must never exceed maxTotalTableCellsPerDocument
        let cols = 10
        let rowsPerTable = 10 // 110 cells per table (header + 10 rows) -> 5 tables = 550 cells > 400 cap
        let header = "| " + (1...cols).map { "C\($0)" }.joined(separator: " | ") + " |"
        let delim = "| " + (1...cols).map { _ in "---" }.joined(separator: " | ") + " |"
        let body = (1...rowsPerTable).map { r in
            "| " + (1...cols).map { c in "v\(r)_\(c)" }.joined(separator: " | ") + " |"
        }.joined(separator: "\n")
        let singleTable = [header, delim, body].joined(separator: "\n")
        let multiMd = Array(repeating: singleTable, count: 5).joined(separator: "\n\n")

        let multiDoc = SafeMarkdownRenderer.parse(multiMd)
        let totalCells = multiDoc.blocks.reduce(0) { acc, block in
            if case .table(let headers, _, let rows) = block {
                return acc + headers.count * (1 + rows.count)
            }
            return acc
        }
        XCTAssertGreaterThan(totalCells, 0)
        XCTAssertLessThanOrEqual(totalCells, SafeMarkdownRenderer.maxTotalTableCellsPerDocument)
        XCTAssertTrue(SafeMarkdownRenderer.renderPlainText(multiDoc).contains("v10_10"))
    }

    func testAdversarialTablesAndTaskListsScaleNearLinearly() {
        let halfN = 10_000
        let fullN = 20_000

        // All table corpora include valid delimiter rows so they genuinely enter splitTableRow (B5 AC3).
        let corpora: [(String, (Int) -> String)] = [
            ("table_20k_pipes_with_delim", { String(repeating: "|a", count: $0) + "\n| --- |" }),
            ("table_16_cols_long_cells", { n in
                let cell = String(repeating: "x", count: max(10, n / 32))
                let h = "| " + (1...16).map { "H\($0)" }.joined(separator: " | ") + " |"
                let d = "| " + (1...16).map { _ in "---" }.joined(separator: " | ") + " |"
                let r = "| " + (1...16).map { _ in cell }.joined(separator: " | ") + " |"
                return [h, d, r].joined(separator: "\n")
            }),
            ("table_500_cols", { n in
                let cols = max(50, n / 40) // 250 cols vs 500 cols
                let h = String(repeating: "| col ", count: cols) + "|"
                let d = String(repeating: "| --- ", count: cols) + "|"
                let r = String(repeating: "| val ", count: cols) + "|"
                return [h, d, r].joined(separator: "\n")
            }),
            ("table_many_body_rows", { n in
                "| a | b | c |\n| --- | --- | --- |\n" + String(repeating: "| 1 | 2 | 3 |\n", count: n / 10)
            }),
            ("table_chained_many_tables", { n in
                String(repeating: "| a | b |\n| --- | --- |\n| 1 | 2 |\n\n", count: n / 30)
            }),
            ("table_unmatched_backticks_pipes", { n in
                String(repeating: "| `a | b ", count: n / 8) + "\n| --- | --- |"
            }),
            ("task_list_thousands", { n in
                String(repeating: "- [ ] todo **item** `x`\n- [x] done\n", count: n / 20)
            })
        ]

        for (name, builder) in corpora {
            let halfInput = builder(halfN)
            let fullInput = builder(fullN)

            let t0 = CFAbsoluteTimeGetCurrent()
            let halfResult = SafeMarkdownRenderer.parseWithStats(halfInput)
            let halfMs = (CFAbsoluteTimeGetCurrent() - t0) * 1000.0

            let t1 = CFAbsoluteTimeGetCurrent()
            let fullResult = SafeMarkdownRenderer.parseWithStats(fullInput)
            let fullMs = (CFAbsoluteTimeGetCurrent() - t1) * 1000.0

            XCTAssertFalse(halfResult.document.blocks.isEmpty)
            XCTAssertFalse(fullResult.document.blocks.isEmpty)

            let stepRatio = Double(fullResult.workSteps) / Double(max(1, halfResult.workSteps))
            print(String(
                format: "IOS_ADVERSARIAL_489[%@]: halfLen=%d (%.2fms, steps=%d) fullLen=%d (%.2fms, steps=%d) stepRatio=%.2fx",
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
                "\(name) parse must complete quickly (got \(fullMs)ms)"
            )
        }
    }
}
