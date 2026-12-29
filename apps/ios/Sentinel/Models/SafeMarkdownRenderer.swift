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

/// Column alignment for GFM pipe tables (`#489`).
enum SafeMarkdownTableAlignment: Equatable {
    case left
    case center
    case right
}

/// Block AST node produced by `SafeMarkdownRenderer` (`#487`, `#489`).
enum SafeMarkdownBlock: Equatable {
    case heading(level: Int, inlines: [SafeMarkdownInline])
    case paragraph(inlines: [SafeMarkdownInline])
    case codeBlock(language: String?, code: String)
    case blockquote(inlines: [SafeMarkdownInline])
    case bulletItem(indent: Int, inlines: [SafeMarkdownInline])
    case taskItem(checked: Bool, indent: Int, inlines: [SafeMarkdownInline])
    case numberedItem(number: String, indent: Int, inlines: [SafeMarkdownInline])
    case table(
        headers: [[SafeMarkdownInline]],
        alignments: [SafeMarkdownTableAlignment],
        rows: [[[SafeMarkdownInline]]]
    )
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
/// - Parsing is linear / work-bounded (pre-indexed bracket/delimiter lookup + bounded
///   recursion depth + operation budget proportional to input length) so adversarial
///   untrusted payloads cannot stall the UI thread.
///
/// GFM extensions (`#489`):
/// - GFM task lists (`- [ ]` / `- [x]` / `- [X]`) render as read-only visual checkboxes.
/// - GFM pipe tables (`| col | col |`) render natively with bounded column/row limits
///   (`maxTableColumns`, `maxTableRows`) and strictly O(n) single-pass cell splitting.
enum SafeMarkdownRenderer {
    private static let markdownFieldLabels: Set<String> = [
        "comment",
        "body",
        "review body",
        "review comment"
    ]

    private static let maxInlineDepth = 16
    static let maxTableColumns = 16
    static let maxTableRows = 100
    static let maxTablesPerDocument = 16
    static let maxTotalTableCellsPerDocument = 400

    private final class CachedDocument: NSObject {
        let document: SafeMarkdownDocument
        init(_ document: SafeMarkdownDocument) {
            self.document = document
        }
    }

    private static let documentCache: NSCache<NSString, CachedDocument> = {
        let cache = NSCache<NSString, CachedDocument>()
        cache.countLimit = 32
        return cache
    }()

    /// Returns a cached `SafeMarkdownDocument` for `source`, parsing once per distinct payload
    /// so SwiftUI view re-layouts do not re-parse on every render pass.
    static func parseCached(_ source: String) -> SafeMarkdownDocument {
        let key = source as NSString
        if let cached = documentCache.object(forKey: key) {
            return cached.document
        }
        let parsed = parse(source)
        documentCache.setObject(CachedDocument(parsed), forKey: key)
        return parsed
    }

    /// Clears the parsed document cache (for unit tests).
    static func clearCache() {
        documentCache.removeAllObjects()
    }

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

    /// Returns the native SwiftUI `Font` for a heading level (`1...6`).
    static func headingFont(for level: Int) -> Font {
        switch level {
        case 1: return .headline.bold()
        case 2: return .subheadline.bold()
        case 3: return .footnote.bold()
        default: return .caption.bold()
        }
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
        let cleanURL = url.trimmingCharacters(in: .whitespacesAndNewlines)
        switch (cleanAlt.isEmpty, cleanURL.isEmpty) {
        case (false, false):
            return "[Image: \(cleanAlt) (\(cleanURL))]"
        case (false, true):
            return "[Image: \(cleanAlt)]"
        case (true, false):
            return "[Image: (\(cleanURL))]"
        case (true, true):
            return "[Image]"
        }
    }

    /// Formats a clickable link label so the destination URL is always visibly disclosed
    /// unless the anchor text already matches the destination URL.
    static func formatVisibleLinkText(label: String, url: URL) -> String {
        let cleanLabel = label.trimmingCharacters(in: .whitespacesAndNewlines)
        let dest = url.absoluteString
        if cleanLabel.isEmpty {
            return dest
        }
        if cleanLabel.caseInsensitiveCompare(dest) == .orderedSame {
            return dest
        }
        return "\(cleanLabel) (\(dest))"
    }

    // MARK: - Block Parser

    static func parse(_ source: String) -> SafeMarkdownDocument {
        parseWithStats(source).document
    }

    /// Parses `source` and returns both the AST and total work steps executed
    /// (used by adversarial complexity tests to verify near-linear scaling).
    static func parseWithStats(_ source: String) -> (document: SafeMarkdownDocument, workSteps: Int) {
        let normalized = source
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
        let lines = normalized.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)

        var blocks: [SafeMarkdownBlock] = []
        var index = 0
        var totalWorkSteps = lines.count
        var tableCount = 0
        var totalTableCells = 0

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
                let (inlines, steps) = parseInlinesWithStats(heading.text)
                totalWorkSteps += steps
                blocks.append(.heading(level: heading.level, inlines: inlines))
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
                let (inlines, steps) = parseInlinesWithStats(quoteLines.joined(separator: "\n"))
                totalWorkSteps += steps
                blocks.append(.blockquote(inlines: inlines))
                continue
            }

            // 5. Bullet or GFM task list item (- / * / + followed by space)
            if let bullet = parseBulletItem(line) {
                if let task = parseTaskPrefix(bullet.text) {
                    let (inlines, steps) = parseInlinesWithStats(task.text)
                    totalWorkSteps += steps
                    blocks.append(.taskItem(checked: task.checked, indent: bullet.indent, inlines: inlines))
                } else {
                    let (inlines, steps) = parseInlinesWithStats(bullet.text)
                    totalWorkSteps += steps
                    blocks.append(.bulletItem(indent: bullet.indent, inlines: inlines))
                }
                index += 1
                continue
            }

            // 6. Numbered list item (1. / 2) followed by space)
            if let numbered = parseNumberedItem(line) {
                let (inlines, steps) = parseInlinesWithStats(numbered.text)
                totalWorkSteps += steps
                blocks.append(.numberedItem(number: numbered.number, indent: numbered.indent, inlines: inlines))
                index += 1
                continue
            }

            // 7. GFM Pipe Table (header row + delimiter row + optional body rows),
            // bounded by both per-table limits and document-level table/cell budgets (#489 B11 F1).
            if tableCount < maxTablesPerDocument && totalTableCells < maxTotalTableCellsPerDocument,
               let tableResult = parseTable(
                lines: lines,
                startIndex: index,
                remainingCellBudget: maxTotalTableCellsPerDocument - totalTableCells,
                workSteps: &totalWorkSteps
               ) {
                blocks.append(tableResult.block)
                tableCount += 1
                totalTableCells += tableResult.cellCount
                index = tableResult.nextIndex
                continue
            }

            // 8. Paragraph: gather consecutive plain lines until blank or another block starter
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
                    || parseNumberedItem(nextLine) != nil
                    || (tableCount < maxTablesPerDocument
                        && totalTableCells < maxTotalTableCellsPerDocument
                        && isTableStart(lines: lines, at: index, workSteps: &totalWorkSteps)) {
                    break
                }
                paraLines.append(nextLine)
                index += 1
            }
            let (inlines, steps) = parseInlinesWithStats(paraLines.joined(separator: "\n"))
            totalWorkSteps += steps
            blocks.append(.paragraph(inlines: inlines))
        }

        return (SafeMarkdownDocument(blocks: blocks), totalWorkSteps)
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
        let chars = Array(trimmed)
        var hashes = 0
        while hashes < chars.count && chars[hashes] == "#" {
            hashes += 1
        }
        guard hashes >= 1 && hashes <= 6 else { return nil }
        guard hashes < chars.count && (chars[hashes] == " " || chars[hashes] == "\t") else { return nil }
        // Single-pass O(n) trim of optional closing ### sequences preceded by whitespace
        var start = hashes
        var end = chars.count
        while start < end && (chars[start] == " " || chars[start] == "\t") { start += 1 }
        while end > start && (chars[end - 1] == " " || chars[end - 1] == "\t") { end -= 1 }
        while end > start && chars[end - 1] == "#" {
            var candidateEnd = end
            while candidateEnd > start && chars[candidateEnd - 1] == "#" {
                candidateEnd -= 1
            }
            if candidateEnd == start || chars[candidateEnd - 1] == " " || chars[candidateEnd - 1] == "\t" {
                end = candidateEnd
                while end > start && (chars[end - 1] == " " || chars[end - 1] == "\t") {
                    end -= 1
                }
            } else {
                break
            }
        }
        return (hashes, String(chars[start..<end]))
    }

    private static func isThematicBreak(_ trimmed: String) -> Bool {
        var marker: Character?
        var count = 0
        for ch in trimmed {
            if ch == " " || ch == "\t" { continue }
            if let m = marker {
                if ch != m { return false }
            } else {
                guard ch == "-" || ch == "*" || ch == "_" else { return false }
                marker = ch
            }
            count += 1
        }
        return count >= 3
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

    private static func parseTaskPrefix(_ text: String) -> (checked: Bool, text: String)? {
        let checked: Bool
        if text.hasPrefix("[ ]") {
            checked = false
        } else if text.hasPrefix("[x]") || text.hasPrefix("[X]") {
            checked = true
        } else {
            return nil
        }
        let rest = text.dropFirst(3)
        if rest.isEmpty {
            return (checked, "")
        }
        guard rest.first == " " || rest.first == "\t" else { return nil }
        let remainder = String(rest.dropFirst()).trimmingCharacters(in: .whitespaces)
        return (checked, remainder)
    }

    private static func isTableStart(lines: [String], at index: Int, workSteps: inout Int) -> Bool {
        guard index + 1 < lines.count else { return false }
        let headerLine = lines[index]
        guard headerLine.contains("|") else { return false }
        guard let alignments = parseTableDelimiterRow(lines[index + 1], workSteps: &workSteps) else {
            return false
        }
        guard let headerCells = splitTableRow(
            headerLine,
            maxCells: maxTableColumns,
            rejectOverflow: true,
            workSteps: &workSteps
        ) else {
            return false
        }
        return headerCells.count == alignments.count
    }

    private static func parseTable(
        lines: [String],
        startIndex: Int,
        remainingCellBudget: Int,
        workSteps: inout Int
    ) -> (block: SafeMarkdownBlock, nextIndex: Int, cellCount: Int)? {
        guard startIndex + 1 < lines.count else { return nil }
        let headerLine = lines[startIndex]
        guard headerLine.contains("|") else { return nil }
        guard let alignments = parseTableDelimiterRow(lines[startIndex + 1], workSteps: &workSteps) else {
            return nil
        }
        guard alignments.count <= remainingCellBudget else { return nil }
        guard let headerRawCells = splitTableRow(
            headerLine,
            maxCells: maxTableColumns,
            rejectOverflow: true,
            workSteps: &workSteps
        ), headerRawCells.count == alignments.count else {
            return nil
        }

        let columnCount = alignments.count
        var usedCells = columnCount
        var parsedHeaders: [[SafeMarkdownInline]] = []
        parsedHeaders.reserveCapacity(columnCount)
        for cell in headerRawCells {
            let (inlines, steps) = parseInlinesWithStats(cell)
            workSteps += steps
            parsedHeaders.append(inlines)
        }

        var parsedRows: [[[SafeMarkdownInline]]] = []
        var rowIndex = startIndex + 2
        while rowIndex < lines.count
            && parsedRows.count < maxTableRows
            && usedCells + columnCount <= remainingCellBudget {
            let rowLine = lines[rowIndex]
            let rowTrimmed = rowLine.trimmingCharacters(in: .whitespaces)
            if rowTrimmed.isEmpty
                || parseFenceStart(rowTrimmed) != nil
                || parseHeading(rowTrimmed) != nil
                || isThematicBreak(rowTrimmed)
                || rowTrimmed.hasPrefix(">")
                || parseBulletItem(rowLine) != nil
                || parseNumberedItem(rowLine) != nil
                || !rowLine.contains("|") {
                break
            }
            guard let rawCells = splitTableRow(
                rowLine,
                maxCells: columnCount,
                rejectOverflow: false,
                workSteps: &workSteps
            ) else {
                break
            }

            var rowInlines: [[SafeMarkdownInline]] = []
            rowInlines.reserveCapacity(columnCount)
            for col in 0..<columnCount {
                if col < rawCells.count && !rawCells[col].isEmpty {
                    let (inlines, steps) = parseInlinesWithStats(rawCells[col])
                    workSteps += steps
                    rowInlines.append(inlines)
                } else {
                    rowInlines.append([])
                }
            }
            parsedRows.append(rowInlines)
            usedCells += columnCount
            rowIndex += 1
        }

        return (.table(headers: parsedHeaders, alignments: alignments, rows: parsedRows), rowIndex, usedCells)
    }

    private static func parseTableDelimiterRow(
        _ line: String,
        workSteps: inout Int
    ) -> [SafeMarkdownTableAlignment]? {
        var hasDash = false
        var pipeCount = 0
        for ch in line {
            workSteps += 1
            switch ch {
            case "-":
                hasDash = true
            case "|":
                pipeCount += 1
                if pipeCount > maxTableColumns + 2 {
                    return nil
                }
            case ":", " ", "\t":
                break
            default:
                return nil
            }
        }
        guard hasDash else { return nil }
        guard let cells = splitTableRow(
            line,
            maxCells: maxTableColumns,
            rejectOverflow: true,
            workSteps: &workSteps
        ), !cells.isEmpty else {
            return nil
        }

        var alignments: [SafeMarkdownTableAlignment] = []
        alignments.reserveCapacity(cells.count)
        for cell in cells {
            guard !cell.isEmpty else { return nil }
            let chars = Array(cell)
            var s = 0
            var e = chars.count
            let leadingColon = chars[s] == ":"
            if leadingColon { s += 1 }
            let trailingColon = e > s && chars[e - 1] == ":"
            if trailingColon { e -= 1 }
            guard s < e else { return nil }
            for idx in s..<e {
                if chars[idx] != "-" { return nil }
            }
            if leadingColon && trailingColon {
                alignments.append(.center)
            } else if trailingColon {
                alignments.append(.right)
            } else {
                alignments.append(.left)
            }
        }
        return alignments
    }

    /// Single-pass O(L) GFM table row splitter that respects escaped pipes (`\|`)
    /// and inline code spans (`` `a | b` ``), and stops early once `maxCells` is exceeded.
    private static func splitTableRow(
        _ line: String,
        maxCells: Int,
        rejectOverflow: Bool,
        workSteps: inout Int
    ) -> [String]? {
        let trimmed = line.trimmingCharacters(in: .whitespaces)
        let chars = Array(trimmed)
        guard !chars.isEmpty else { return nil }

        var start = 0
        var end = chars.count
        if chars[start] == "|" {
            start += 1
        }
        if end > start && chars[end - 1] == "|" {
            var backslashes = 0
            var k = end - 2
            while k >= start && chars[k] == "\\" {
                backslashes += 1
                k -= 1
            }
            if backslashes % 2 == 0 {
                end -= 1
            }
        }
        if start == end && chars.count == 1 {
            return nil
        }

        // Pre-index last occurrence of each backtick run length ONLY if line contains backticks (O(L))
        var lastTickPos: [Int: Int] = [:]
        var hasBacktick = false
        var scan = start
        while scan < end {
            workSteps += 1
            if chars[scan] == "`" {
                hasBacktick = true
                break
            }
            scan += 1
        }
        if hasBacktick {
            var j = start
            while j < end {
                workSteps += 1
                if chars[j] == "`" {
                    var run = 1
                    while j + run < end && chars[j + run] == "`" {
                        run += 1
                    }
                    lastTickPos[run] = j
                    j += run
                } else {
                    j += 1
                }
            }
        }

        var cells: [String] = []
        var current = ""
        var inCodeTicks = 0
        var i = start

        while i < end {
            workSteps += 1
            let ch = chars[i]

            if inCodeTicks == 0 {
                if ch == "`" {
                    var run = 1
                    while i + run < end && chars[i + run] == "`" {
                        run += 1
                    }
                    if let last = lastTickPos[run], last > i {
                        inCodeTicks = run
                    }
                    current.append(contentsOf: chars[i..<(i + run)])
                    i += run
                    continue
                }
                if ch == "\\" && i + 1 < end && chars[i + 1] == "|" {
                    current.append("|")
                    i += 2
                    continue
                }
                if ch == "|" {
                    cells.append(current.trimmingCharacters(in: .whitespaces))
                    current = ""
                    if cells.count >= maxCells {
                        return rejectOverflow ? nil : cells
                    }
                    i += 1
                    continue
                }
            } else {
                if ch == "`" {
                    var run = 1
                    while i + run < end && chars[i + run] == "`" {
                        run += 1
                    }
                    current.append(contentsOf: chars[i..<(i + run)])
                    if run == inCodeTicks {
                        inCodeTicks = 0
                    }
                    i += run
                    continue
                }
            }

            current.append(ch)
            i += 1
        }

        cells.append(current.trimmingCharacters(in: .whitespaces))
        return cells
    }

    // MARK: - Linear / Work-Bounded Inline Parser

    /// Precomputed O(n) index of matching brackets, parentheses, backtick runs, and
    /// closing delimiter positions so inline parsing never rescans the tail of the input.
    private struct InlineIndex {
        let matchingCloseBracket: [Int]
        let matchingCloseParen: [Int]
        let tickRunsByLength: [Int: [Int]]
        let tripleStar: [Int]
        let doubleStar: [Int]
        let doubleUnder: [Int]
        let doubleTilde: [Int]
        let singleStar: [Int]
        let singleUnder: [Int]

        init(_ chars: [Character]) {
            let n = chars.count
            var closeBracket = [Int](repeating: -1, count: n)
            var closeParen = [Int](repeating: -1, count: n)
            var bracketStack: [Int] = []
            var parenStack: [Int] = []
            var ticks: [Int: [Int]] = [:]
            var tripleStar: [Int] = []
            var doubleStar: [Int] = []
            var doubleUnder: [Int] = []
            var doubleTilde: [Int] = []
            var singleStar: [Int] = []
            var singleUnder: [Int] = []

            var i = 0
            while i < n {
                let ch = chars[i]
                switch ch {
                case "\n":
                    bracketStack.removeAll(keepingCapacity: true)
                    parenStack.removeAll(keepingCapacity: true)
                case "[":
                    bracketStack.append(i)
                case "]":
                    if let open = bracketStack.popLast() {
                        closeBracket[open] = i
                    }
                case "(":
                    parenStack.append(i)
                case ")":
                    if let open = parenStack.popLast() {
                        closeParen[open] = i
                    }
                case "`":
                    var run = 1
                    while i + run < n && chars[i + run] == "`" {
                        run += 1
                    }
                    ticks[run, default: []].append(i)
                    i += run
                    continue
                case "*":
                    if i + 2 < n && chars[i + 1] == "*" && chars[i + 2] == "*" {
                        tripleStar.append(i)
                    }
                    if i + 1 < n && chars[i + 1] == "*" {
                        doubleStar.append(i)
                    }
                    if i > 0 && !chars[i - 1].isWhitespace {
                        singleStar.append(i)
                    }
                case "_":
                    if i + 1 < n && chars[i + 1] == "_" && SafeMarkdownRenderer.isWordBoundaryAfter(chars, indexAfter: i + 2) {
                        doubleUnder.append(i)
                    }
                    if i > 0 && !chars[i - 1].isWhitespace && SafeMarkdownRenderer.isWordBoundaryAfter(chars, indexAfter: i + 1) {
                        singleUnder.append(i)
                    }
                case "~":
                    if i + 1 < n && chars[i + 1] == "~" {
                        doubleTilde.append(i)
                    }
                default:
                    break
                }
                i += 1
            }

            self.matchingCloseBracket = closeBracket
            self.matchingCloseParen = closeParen
            self.tickRunsByLength = ticks
            self.tripleStar = tripleStar
            self.doubleStar = doubleStar
            self.doubleUnder = doubleUnder
            self.doubleTilde = doubleTilde
            self.singleStar = singleStar
            self.singleUnder = singleUnder
        }

        func firstInSorted(_ list: [Int], minInclusive: Int, maxInclusive: Int) -> Int? {
            guard !list.isEmpty, minInclusive <= maxInclusive else { return nil }
            guard let last = list.last, last >= minInclusive else { return nil }
            var lo = 0
            var hi = list.count
            while lo < hi {
                let mid = lo + (hi - lo) / 2
                if list[mid] < minInclusive {
                    lo = mid + 1
                } else {
                    hi = mid
                }
            }
            guard lo < list.count, list[lo] <= maxInclusive else { return nil }
            return list[lo]
        }

        func findClosingTicks(from start: Int, count: Int, rangeEnd: Int) -> Int? {
            guard let list = tickRunsByLength[count] else { return nil }
            return firstInSorted(list, minInclusive: start, maxInclusive: rangeEnd - count)
        }
    }

    static func parseInlines(_ input: String) -> [SafeMarkdownInline] {
        parseInlinesWithStats(input).inlines
    }

    private static func parseInlinesWithStats(_ input: String) -> (inlines: [SafeMarkdownInline], workSteps: Int) {
        let chars = Array(input)
        guard !chars.isEmpty else { return ([], 0) }
        let index = InlineIndex(chars)
        var budget = max(4096, chars.count * 16)
        var workSteps = chars.count
        let inlines = parseInlinesRange(
            chars,
            rangeStart: 0,
            rangeEnd: chars.count,
            index: index,
            depth: 0,
            budget: &budget,
            workSteps: &workSteps
        )
        return (inlines, workSteps)
    }

    private static func parseInlinesRange(
        _ chars: [Character],
        rangeStart: Int,
        rangeEnd: Int,
        index: InlineIndex,
        depth: Int,
        budget: inout Int,
        workSteps: inout Int
    ) -> [SafeMarkdownInline] {
        guard rangeStart < rangeEnd else { return [] }
        if depth >= maxInlineDepth || budget <= 0 {
            return [.text(String(chars[rangeStart..<rangeEnd]))]
        }

        var result: [SafeMarkdownInline] = []
        var buffer = ""
        var i = rangeStart

        func flushBuffer() {
            if !buffer.isEmpty {
                result.append(.text(buffer))
                buffer = ""
            }
        }

        while i < rangeEnd {
            if budget <= 0 {
                buffer.append(contentsOf: chars[i..<rangeEnd])
                break
            }
            budget -= 1
            workSteps += 1

            let ch = chars[i]

            // 1. Inline code (`...`)
            if ch == "`" {
                var tickCount = 0
                while i + tickCount < rangeEnd && chars[i + tickCount] == "`" {
                    tickCount += 1
                }
                if let closeIdx = index.findClosingTicks(from: i + tickCount, count: tickCount, rangeEnd: rangeEnd) {
                    flushBuffer()
                    let codeContent = String(chars[(i + tickCount)..<closeIdx])
                    result.append(.code(codeContent))
                    i = closeIdx + tickCount
                    continue
                }
            }

            // 2. Image: ![alt](url) -> NEVER auto-loads, renders as inspectable placeholder
            if ch == "!" && i + 1 < rangeEnd && chars[i + 1] == "[" {
                if let parsed = parseBracketParen(chars, openBracketIndex: i + 1, rangeEnd: rangeEnd, index: index) {
                    flushBuffer()
                    result.append(.image(alt: parsed.label, url: parsed.target))
                    i = parsed.nextIndex
                    continue
                }
            }

            // 3. Link: [label](url) -> strictly validated http/https; unsafe schemes stay literal
            if ch == "[" {
                if let parsed = parseBracketParen(chars, openBracketIndex: i, rangeEnd: rangeEnd, index: index) {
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
            if ch == "*" && i + 2 < rangeEnd && chars[i + 1] == "*" && chars[i + 2] == "*" {
                if let closeIdx = index.firstInSorted(index.tripleStar, minInclusive: i + 4, maxInclusive: rangeEnd - 3) {
                    flushBuffer()
                    let children = parseInlinesRange(
                        chars,
                        rangeStart: i + 3,
                        rangeEnd: closeIdx,
                        index: index,
                        depth: depth + 1,
                        budget: &budget,
                        workSteps: &workSteps
                    )
                    result.append(.boldItalic(children))
                    i = closeIdx + 3
                    continue
                }
            }

            // 5. Bold (**text** or __text__)
            if (ch == "*" || ch == "_") && i + 1 < rangeEnd && chars[i + 1] == ch {
                let canOpen = ch == "*" || isWordBoundaryBefore(chars, index: i)
                let list = ch == "*" ? index.doubleStar : index.doubleUnder
                if canOpen, let closeIdx = index.firstInSorted(list, minInclusive: i + 3, maxInclusive: rangeEnd - 2) {
                    flushBuffer()
                    let children = parseInlinesRange(
                        chars,
                        rangeStart: i + 2,
                        rangeEnd: closeIdx,
                        index: index,
                        depth: depth + 1,
                        budget: &budget,
                        workSteps: &workSteps
                    )
                    result.append(.bold(children))
                    i = closeIdx + 2
                    continue
                }
            }

            // 6. Strikethrough (~~text~~)
            if ch == "~" && i + 1 < rangeEnd && chars[i + 1] == "~" {
                if let closeIdx = index.firstInSorted(index.doubleTilde, minInclusive: i + 3, maxInclusive: rangeEnd - 2) {
                    flushBuffer()
                    let children = parseInlinesRange(
                        chars,
                        rangeStart: i + 2,
                        rangeEnd: closeIdx,
                        index: index,
                        depth: depth + 1,
                        budget: &budget,
                        workSteps: &workSteps
                    )
                    result.append(.strikethrough(children))
                    i = closeIdx + 2
                    continue
                }
            }

            // 7. Italic (*text* or _text_)
            if ch == "*" || ch == "_" {
                let canOpen = (i + 1 < rangeEnd && !chars[i + 1].isWhitespace)
                    && (ch == "*" || isWordBoundaryBefore(chars, index: i))
                let list = ch == "*" ? index.singleStar : index.singleUnder
                if canOpen, let closeIdx = index.firstInSorted(list, minInclusive: i + 2, maxInclusive: rangeEnd - 1) {
                    flushBuffer()
                    let children = parseInlinesRange(
                        chars,
                        rangeStart: i + 1,
                        rangeEnd: closeIdx,
                        index: index,
                        depth: depth + 1,
                        budget: &budget,
                        workSteps: &workSteps
                    )
                    result.append(.italic(children))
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

    private static func parseBracketParen(
        _ chars: [Character],
        openBracketIndex: Int,
        rangeEnd: Int,
        index: InlineIndex
    ) -> (label: String, target: String, nextIndex: Int)? {
        guard openBracketIndex < rangeEnd, chars[openBracketIndex] == "[" else { return nil }
        let closeBracket = index.matchingCloseBracket[openBracketIndex]
        guard closeBracket >= 0, closeBracket < rangeEnd else { return nil }
        let openParen = closeBracket + 1
        guard openParen < rangeEnd, chars[openParen] == "(" else { return nil }
        let closeParen = index.matchingCloseParen[openParen]
        guard closeParen >= 0, closeParen < rangeEnd else { return nil }
        let label = String(chars[(openBracketIndex + 1)..<closeBracket])
        let target = String(chars[(openParen + 1)..<closeParen]).trimmingCharacters(in: .whitespaces)
        return (label, target, closeParen + 1)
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
            case .taskItem(let checked, _, let inlines):
                return (checked ? "☑ " : "☐ ") + flattenInlines(inlines)
            case .numberedItem(let number, _, let inlines):
                return "\(number) " + flattenInlines(inlines)
            case .table(let headers, _, let rows):
                var lines = [headers.map { flattenInlines($0) }.joined(separator: " | ")]
                for row in rows {
                    lines.append(row.map { flattenInlines($0) }.joined(separator: " | "))
                }
                return lines.joined(separator: "\n")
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
