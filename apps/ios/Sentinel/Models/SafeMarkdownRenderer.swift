import Foundation
import SwiftUI

/// Inline AST node produced by `SafeMarkdownRenderer` (`#487`).
/// Raw HTML is never parsed; it always stays literal `.text`.
/// Remote images never trigger network loads; they become `.image` placeholders.
enum SafeMarkdownInline: Equatable {
    case text(String)
    case bold([SafeMarkdownInline])
    case italic([SafeMarkdownInline])
    case boldItalic([SafeMarkdownInline])
    case strikethrough([SafeMarkdownInline])
    case code(String)
    case link(label: String, url: URL)
    case image(alt: String, url: String)
}

/// Block AST node produced by `SafeMarkdownRenderer` (`#487`).
enum SafeMarkdownBlock: Equatable {
    case heading(level: Int, inlines: [SafeMarkdownInline])
    case paragraph(inlines: [SafeMarkdownInline])
    case codeBlock(language: String?, code: String)
    case blockquote(inlines: [SafeMarkdownInline])
    case bulletItem(indent: Int, inlines: [SafeMarkdownInline])
    case numberedItem(number: String, indent: Int, inlines: [SafeMarkdownInline])
    case thematicBreak
}

/// Parsed native Markdown document (`#487`).
struct SafeMarkdownDocument: Equatable {
    let blocks: [SafeMarkdownBlock]
}

/// Deterministic, zero-network, zero-WebView native Markdown parser and renderer for
/// untrusted detail-view payload `comment` / `body` fields (`#487`).
///
/// Security invariants:
/// - Raw HTML tags (`<script>`, `<img ...>`, `<a ...>`, `<b>`, etc.) are NEVER parsed
///   and always render strictly as literal plain text.
/// - Markdown images (`![alt](url)`) NEVER trigger network fetches; they render as
///   inspectable plain-text placeholders `[Image: alt (url)]`.
/// - Markdown links (`[label](url)`) ONLY allow `https://` or `http://` with a non-empty
///   host, rejecting `javascript:`, `file:`, `data:`, `tel:`, `sms:`, `mailto:`, etc.
/// - Clickable links ALWAYS reveal their destination URL visibly when anchor text differs
///   from the destination URL so deceptive link text cannot hide phishing targets.
enum SafeMarkdownRenderer {
    private static let markdownFieldLabels: Set<String> = [
        "comment",
        "body",
        "review body",
        "review comment"
    ]

    /// Returns `true` only for detail-view payload fields that carry user/agent prose
    /// (`comment` / `body` fields). Non-body metadata fields (`Title`, `Labels`, `State`,
    /// `Payload (JSON)`, etc.) return `false` and remain verbatim plain text.
    static func supportsMarkdown(fieldLabel: String, payloadKind: String?) -> Bool {
        if let kind = payloadKind?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
           kind == "json_fallback" {
            return false
        }
        let normalized = fieldLabel.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return markdownFieldLabels.contains(normalized)
    }

    /// Strictly validates a Markdown link destination URL.
    /// Allows ONLY `https://` or `http://` with a non-empty host and no control chars,
    /// whitespace, or backslashes.
    static func validatedLinkURL(_ raw: String) -> URL? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if trimmed.unicodeScalars.contains(where: { $0.value < 0x20 || $0.value == 0x7F }) {
            return nil
        }
        if trimmed.contains(where: { $0.isWhitespace }) || trimmed.contains("\\") {
            return nil
        }
        guard let components = URLComponents(string: trimmed) else { return nil }
        guard let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http" else {
            return nil
        }
        guard let host = components.host, !host.isEmpty else {
            return nil
        }
        return components.url
    }

    static func validatedLinkURL(_ url: URL) -> URL? {
        validatedLinkURL(url.absoluteString)
    }

    /// Formats a safe, non-loading image placeholder string.
    static func formatImagePlaceholder(alt: String, url: String) -> String {
        let cleanAlt = alt.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanUrl = url.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleanAlt.isEmpty {
            return "[Image: (\(cleanUrl))]"
        }
        return "[Image: \(cleanAlt) (\(cleanUrl))]"
    }

    /// Formats a clickable link display string that visibly reveals the destination URL
    /// whenever the anchor label does not already match the URL.
    static func formatVisibleLinkText(label: String, url: URL) -> String {
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let dest = url.absoluteString
        if cleanLabel.isEmpty {
            return dest
        }
        if cleanLabel.lowercased() == dest.lowercased() {
            return cleanLabel
        }
        return "\(cleanLabel) (\(dest))"
    }

    // MARK: - Block Parser

    static func parse(_ source: String) -> SafeMarkdownDocument {
        let normalized = source
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.components(separatedBy: "\n")
        var blocks: [SafeMarkdownBlock] = []
        var index = 0

        while index < lines.count {
            let line = lines[index]
            let trimmed = line.trimmingCharacters(in: .whitespaces)

            if trimmed.isEmpty {
                index += 1
                continue
            }

            // 1. Fenced code block (``` or ~~~)
            if let fence = parseFenceStart(trimmed) {
                var codeLines: [String] = []
                index += 1
                while index < lines.count {
                    let candidate = lines[index]
                    if isFenceEnd(candidate.trimmingCharacters(in: .whitespaces), marker: fence.marker, minLength: fence.length) {
                        index += 1
                        break
                    }
                    codeLines.append(candidate)
                    index += 1
                }
                blocks.append(.codeBlock(language: fence.language, code: codeLines.joined(separator: "\n")))
                continue
            }

            // 2. ATX Heading (# .. ######)
            if let heading = parseHeading(trimmed) {
                blocks.append(.heading(level: heading.level, inlines: parseInlines(heading.text)))
                index += 1
                continue
            }

            // 3. Thematic break (---, ***, ___)
            if isThematicBreak(trimmed) {
                blocks.append(.thematicBreak)
                index += 1
                continue
            }

            // 4. Blockquote (> ...)
            if trimmed.hasPrefix(">") {
                var quoteLines: [String] = []
                while index < lines.count {
                    let qTrimmed = lines[index].trimmingCharacters(in: .whitespaces)
                    guard qTrimmed.hasPrefix(">") else { break }
                    var content = String(qTrimmed.dropFirst())
                    if content.hasPrefix(" ") {
                        content = String(content.dropFirst())
                    }
                    quoteLines.append(content)
                    index += 1
                }
                blocks.append(.blockquote(inlines: parseInlines(quoteLines.joined(separator: "\n"))))
                continue
            }

            // 5. Bullet list item (- / * / + followed by space)
            if let bullet = parseBulletItem(line) {
                blocks.append(.bulletItem(indent: bullet.indent, inlines: parseInlines(bullet.text)))
                index += 1
                continue
            }

            // 6. Numbered list item (1. / 2) followed by space)
            if let numbered = parseNumberedItem(line) {
                blocks.append(.numberedItem(number: numbered.number, indent: numbered.indent, inlines: parseInlines(numbered.text)))
                index += 1
                continue
            }

            // 7. Paragraph: gather consecutive plain lines until blank or another block starter
            var paraLines: [String] = [line]
            index += 1
            while index < lines.count {
                let nextLine = lines[index]
                let nextTrimmed = nextLine.trimmingCharacters(in: .whitespaces)
                if nextTrimmed.isEmpty
                    || parseFenceStart(nextTrimmed) != nil
                    || parseHeading(nextTrimmed) != nil
                    || isThematicBreak(nextTrimmed)
                    || nextTrimmed.hasPrefix(">")
                    || parseBulletItem(nextLine) != nil
                    || parseNumberedItem(nextLine) != nil {
                    break
                }
                paraLines.append(nextLine)
                index += 1
            }
            blocks.append(.paragraph(inlines: parseInlines(paraLines.joined(separator: "\n"))))
        }

        return SafeMarkdownDocument(blocks: blocks)
    }

    private struct FenceStart {
        let marker: Character
        let length: Int
        let language: String?
    }

    private static func parseFenceStart(_ trimmed: String) -> FenceStart? {
        guard let first = trimmed.first, first == "`" || first == "~" else { return nil }
        let count = trimmed.prefix(while: { $0 == first }).count
        guard count >= 3 else { return nil }
        let rest = String(trimmed.dropFirst(count)).trimmingCharacters(in: .whitespaces)
        // Backtick info strings cannot contain backticks (CommonMark)
        if first == "`" && rest.contains("`") {
            return nil
        }
        return FenceStart(marker: first, length: count, language: rest.isEmpty ? nil : rest)
    }

    private static func isFenceEnd(_ trimmed: String, marker: Character, minLength: Int) -> Bool {
        guard !trimmed.isEmpty else { return false }
        let count = trimmed.prefix(while: { $0 == marker }).count
        return count >= minLength && count == trimmed.count
    }

    private static func parseHeading(_ trimmed: String) -> (level: Int, text: String)? {
        let hashes = trimmed.prefix(while: { $0 == "#" }).count
        guard hashes >= 1 && hashes <= 6 else { return nil }
        let afterHashes = trimmed.dropFirst(hashes)
        guard afterHashes.first == " " || afterHashes.first == "\t" else { return nil }
        var text = String(afterHashes).trimmingCharacters(in: .whitespaces)
        // Strip optional closing ### sequence if preceded by whitespace
        while text.hasSuffix("#") {
            let withoutTrailing = text.dropLast(text.reversed().prefix(while: { $0 == "#" }).count)
            if withoutTrailing.isEmpty || withoutTrailing.last == " " || withoutTrailing.last == "\t" {
                text = String(withoutTrailing).trimmingCharacters(in: .whitespaces)
            } else {
                break
            }
        }
        return (hashes, text)
    }

    private static func isThematicBreak(_ trimmed: String) -> Bool {
        let compact = trimmed.filter { $0 != " " && $0 != "\t" }
        guard compact.count >= 3, let first = compact.first else { return false }
        guard first == "-" || first == "*" || first == "_" else { return false }
        return compact.allSatisfy { $0 == first }
    }

    private static func parseBulletItem(_ line: String) -> (indent: Int, text: String)? {
        let leadingSpaces = line.prefix(while: { $0 == " " || $0 == "\t" })
        let indent = leadingSpaces.reduce(0) { $0 + ($1 == "\t" ? 2 : 1) } / 2
        let rest = line.dropFirst(leadingSpaces.count)
        guard let marker = rest.first, marker == "-" || marker == "*" || marker == "+" else {
            return nil
        }
        let afterMarker = rest.dropFirst()
        guard afterMarker.first == " " || afterMarker.first == "\t" else { return nil }
        let text = String(afterMarker.dropFirst()).trimmingCharacters(in: .whitespaces)
        return (min(indent, 4), text)
    }

    private static func parseNumberedItem(_ line: String) -> (number: String, indent: Int, text: String)? {
        let leadingSpaces = line.prefix(while: { $0 == " " || $0 == "\t" })
        let indent = leadingSpaces.reduce(0) { $0 + ($1 == "\t" ? 2 : 1) } / 2
        let rest = line.dropFirst(leadingSpaces.count)
        let digits = rest.prefix(while: { $0.isASCII && $0.isNumber })
        guard !digits.isEmpty && digits.count <= 9 else { return nil }
        let afterDigits = rest.dropFirst(digits.count)
        guard let delim = afterDigits.first, delim == "." || delim == ")" else { return nil }
        let afterDelim = afterDigits.dropFirst()
        guard afterDelim.first == " " || afterDelim.first == "\t" else { return nil }
        let text = String(afterDelim.dropFirst()).trimmingCharacters(in: .whitespaces)
        return ("\(digits)\(delim)", min(indent, 4), text)
    }

    // MARK: - Inline Parser

    static func parseInlines(_ input: String) -> [SafeMarkdownInline] {
        var result: [SafeMarkdownInline] = []
        var buffer = ""
        let chars = Array(input)
        var i = 0

        func flushBuffer() {
            if !buffer.isEmpty {
                result.append(.text(buffer))
                buffer = ""
            }
        }

        while i < chars.count {
            let ch = chars[i]

            // 1. Inline code (`...`)
            if ch == "`" {
                var tickCount = 0
                while i + tickCount < chars.count && chars[i + tickCount] == "`" {
                    tickCount += 1
                }
                if let closeIdx = findClosingTicks(chars, from: i + tickCount, count: tickCount) {
                    flushBuffer()
                    let codeContent = String(chars[(i + tickCount)..<closeIdx])
                    result.append(.code(codeContent))
                    i = closeIdx + tickCount
                    continue
                }
            }

            // 2. Image: ![alt](url) -> NEVER auto-loads, renders as inspectable placeholder
            if ch == "!" && i + 1 < chars.count && chars[i + 1] == "[" {
                if let parsed = parseBracketParen(chars, openBracketIndex: i + 1) {
                    flushBuffer()
                    result.append(.image(alt: parsed.label, url: parsed.target))
                    i = parsed.nextIndex
                    continue
                }
            }

            // 3. Link: [label](url) -> strictly validated http/https; unsafe schemes stay literal
            if ch == "[" {
                if let parsed = parseBracketParen(chars, openBracketIndex: i) {
                    if let validURL = validatedLinkURL(parsed.target) {
                        flushBuffer()
                        result.append(.link(label: parsed.label, url: validURL))
                        i = parsed.nextIndex
                        continue
                    } else {
                        // Unsafe scheme or invalid URL: keep literal plain text, never clickable
                        buffer.append(contentsOf: chars[i..<parsed.nextIndex])
                        i = parsed.nextIndex
                        continue
                    }
                }
            }

            // 4. Bold+Italic (***text***)
            if ch == "*" && i + 2 < chars.count && chars[i + 1] == "*" && chars[i + 2] == "*" {
                if let closeIdx = findClosingDelimiter(chars, from: i + 3, delimiter: "***") {
                    flushBuffer()
                    let inner = String(chars[(i + 3)..<closeIdx])
                    result.append(.boldItalic(parseInlines(inner)))
                    i = closeIdx + 3
                    continue
                }
            }

            // 5. Bold (**text** or __text__)
            if (ch == "*" || ch == "_") && i + 1 < chars.count && chars[i + 1] == ch {
                let delim = String([ch, ch])
                let canOpen = ch == "*" || isWordBoundaryBefore(chars, index: i)
                if canOpen, let closeIdx = findClosingDelimiter(chars, from: i + 2, delimiter: delim, requireWordBoundaryAfter: ch == "_") {
                    flushBuffer()
                    let inner = String(chars[(i + 2)..<closeIdx])
                    result.append(.bold(parseInlines(inner)))
                    i = closeIdx + 2
                    continue
                }
            }

            // 6. Strikethrough (~~text~~)
            if ch == "~" && i + 1 < chars.count && chars[i + 1] == "~" {
                if let closeIdx = findClosingDelimiter(chars, from: i + 2, delimiter: "~~") {
                    flushBuffer()
                    let inner = String(chars[(i + 2)..<closeIdx])
                    result.append(.strikethrough(parseInlines(inner)))
                    i = closeIdx + 2
                    continue
                }
            }

            // 7. Italic (*text* or _text_)
            if ch == "*" || ch == "_" {
                let canOpen = (i + 1 < chars.count && !chars[i + 1].isWhitespace)
                    && (ch == "*" || isWordBoundaryBefore(chars, index: i))
                if canOpen, let closeIdx = findClosingSingleDelimiter(chars, from: i + 1, marker: ch, requireWordBoundaryAfter: ch == "_") {
                    flushBuffer()
                    let inner = String(chars[(i + 1)..<closeIdx])
                    result.append(.italic(parseInlines(inner)))
                    i = closeIdx + 1
                    continue
                }
            }

            buffer.append(ch)
            i += 1
        }

        flushBuffer()
        return result
    }

    private static func findClosingTicks(_ chars: [Character], from start: Int, count: Int) -> Int? {
        var j = start
        while j < chars.count {
            if chars[j] == "`" {
                var run = 0
                while j + run < chars.count && chars[j + run] == "`" {
                    run += 1
                }
                if run == count {
                    return j
                }
                j += run
                continue
            }
            j += 1
        }
        return nil
    }

    private static func parseBracketParen(
        _ chars: [Character],
        openBracketIndex: Int
    ) -> (label: String, target: String, nextIndex: Int)? {
        guard openBracketIndex < chars.count && chars[openBracketIndex] == "[" else { return nil }
        var j = openBracketIndex + 1
        var depth = 1
        while j < chars.count && depth > 0 {
            if chars[j] == "\n" { return nil }
            if chars[j] == "[" { depth += 1 }
            else if chars[j] == "]" { depth -= 1 }
            if depth > 0 { j += 1 }
        }
        guard depth == 0, j + 1 < chars.count, chars[j + 1] == "(" else { return nil }
        let label = String(chars[(openBracketIndex + 1)..<j])

        var k = j + 2
        var parenDepth = 1
        while k < chars.count && parenDepth > 0 {
            if chars[k] == "\n" { return nil }
            if chars[k] == "(" { parenDepth += 1 }
            else if chars[k] == ")" { parenDepth -= 1 }
            if parenDepth > 0 { k += 1 }
        }
        guard parenDepth == 0 else { return nil }
        let target = String(chars[(j + 2)..<k]).trimmingCharacters(in: .whitespaces)
        return (label, target, k + 1)
    }

    private static func findClosingDelimiter(
        _ chars: [Character],
        from start: Int,
        delimiter: String,
        requireWordBoundaryAfter: Bool = false
    ) -> Int? {
        let delimChars = Array(delimiter)
        let len = delimChars.count
        var j = start
        while j + len <= chars.count {
            var matched = true
            for k in 0..<len {
                if chars[j + k] != delimChars[k] {
                    matched = false
                    break
                }
            }
            if matched && j > start {
                let afterOk = !requireWordBoundaryAfter || isWordBoundaryAfter(chars, indexAfter: j + len)
                if afterOk {
                    return j
                }
            }
            j += 1
        }
        return nil
    }

    private static func findClosingSingleDelimiter(
        _ chars: [Character],
        from start: Int,
        marker: Character,
        requireWordBoundaryAfter: Bool
    ) -> Int? {
        var j = start
        while j < chars.count {
            if chars[j] == marker && j > start && !chars[j - 1].isWhitespace {
                let afterOk = !requireWordBoundaryAfter || isWordBoundaryAfter(chars, indexAfter: j + 1)
                if afterOk {
                    return j
                }
            }
            j += 1
        }
        return nil
    }

    private static func isWordBoundaryBefore(_ chars: [Character], index: Int) -> Bool {
        guard index > 0 else { return true }
        let prev = chars[index - 1]
        return !(prev.isLetter || prev.isNumber)
    }

    private static func isWordBoundaryAfter(_ chars: [Character], indexAfter: Int) -> Bool {
        guard indexAfter < chars.count else { return true }
        let next = chars[indexAfter]
        return !(next.isLetter || next.isNumber)
    }

    // MARK: - Native AttributedString Rendering

    static func renderAttributedString(
        inlines: [SafeMarkdownInline],
        baseFont: Font = .footnote,
        textColor: Color = .primary,
        secondaryColor: Color = .secondary,
        linkColor: Color = .accentColor,
        codeBackground: Color = Color.gray.opacity(0.16),
        isBold: Bool = false,
        isItalic: Bool = false,
        isStrikethrough: Bool = false
    ) -> AttributedString {
        var result = AttributedString()
        for inline in inlines {
            switch inline {
            case .text(let str):
                var part = AttributedString(str)
                part.font = styledFont(baseFont, bold: isBold, italic: isItalic)
                part.foregroundColor = textColor
                if isStrikethrough {
                    part.strikethroughStyle = .single
                }
                result.append(part)

            case .bold(let children):
                result.append(renderAttributedString(
                    inlines: children,
                    baseFont: baseFont,
                    textColor: textColor,
                    secondaryColor: secondaryColor,
                    linkColor: linkColor,
                    codeBackground: codeBackground,
                    isBold: true,
                    isItalic: isItalic,
                    isStrikethrough: isStrikethrough
                ))

            case .italic(let children):
                result.append(renderAttributedString(
                    inlines: children,
                    baseFont: baseFont,
                    textColor: textColor,
                    secondaryColor: secondaryColor,
                    linkColor: linkColor,
                    codeBackground: codeBackground,
                    isBold: isBold,
                    isItalic: true,
                    isStrikethrough: isStrikethrough
                ))

            case .boldItalic(let children):
                result.append(renderAttributedString(
                    inlines: children,
                    baseFont: baseFont,
                    textColor: textColor,
                    secondaryColor: secondaryColor,
                    linkColor: linkColor,
                    codeBackground: codeBackground,
                    isBold: true,
                    isItalic: true,
                    isStrikethrough: isStrikethrough
                ))

            case .strikethrough(let children):
                result.append(renderAttributedString(
                    inlines: children,
                    baseFont: baseFont,
                    textColor: textColor,
                    secondaryColor: secondaryColor,
                    linkColor: linkColor,
                    codeBackground: codeBackground,
                    isBold: isBold,
                    isItalic: isItalic,
                    isStrikethrough: true
                ))

            case .code(let code):
                var part = AttributedString(" \(code) ")
                part.font = .footnote.monospaced()
                part.foregroundColor = textColor
                part.backgroundColor = codeBackground
                result.append(part)

            case .link(let label, let url):
                let visible = formatVisibleLinkText(label: label, url: url)
                var part = AttributedString(visible)
                part.font = styledFont(baseFont, bold: isBold, italic: isItalic)
                part.foregroundColor = linkColor
                part.underlineStyle = .single
                part.link = url
                result.append(part)

            case .image(let alt, let url):
                var part = AttributedString(formatImagePlaceholder(alt: alt, url: url))
                part.font = .caption.monospaced()
                part.foregroundColor = secondaryColor
                part.backgroundColor = codeBackground
                result.append(part)
            }
        }
        return result
    }

    private static func styledFont(_ base: Font, bold: Bool, italic: Bool) -> Font {
        var font = base
        if bold { font = font.bold() }
        if italic { font = font.italic() }
        return font
    }

    /// Flattens a parsed document into plain rendered text (for accessibility & unit tests).
    static func renderPlainText(_ document: SafeMarkdownDocument) -> String {
        document.blocks.map { block in
            switch block {
            case .heading(_, let inlines):
                return flattenInlines(inlines)
            case .paragraph(let inlines):
                return flattenInlines(inlines)
            case .codeBlock(_, let code):
                return code
            case .blockquote(let inlines):
                return flattenInlines(inlines)
            case .bulletItem(_, let inlines):
                return "• " + flattenInlines(inlines)
            case .numberedItem(let number, _, let inlines):
                return "\(number) " + flattenInlines(inlines)
            case .thematicBreak:
                return "---"
            }
        }.joined(separator: "\n")
    }

    private static func flattenInlines(_ inlines: [SafeMarkdownInline]) -> String {
        inlines.map { inline in
            switch inline {
            case .text(let s): return s
            case .bold(let c), .italic(let c), .boldItalic(let c), .strikethrough(let c):
                return flattenInlines(c)
            case .code(let c): return c
            case .link(let label, let url): return formatVisibleLinkText(label: label, url: url)
            case .image(let alt, let url): return formatImagePlaceholder(alt: alt, url: url)
            }
        }.joined()
    }
}
