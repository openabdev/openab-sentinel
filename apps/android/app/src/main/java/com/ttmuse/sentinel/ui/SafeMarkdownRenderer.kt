package com.ttmuse.sentinel.ui

import android.content.Intent
import android.graphics.Color
import android.graphics.Typeface
import android.net.Uri
import android.text.Selection
import android.text.Spannable
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextPaint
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
import android.view.MotionEvent
import android.view.View
import android.widget.TextView
import java.net.URI

/**
 * Inline AST node produced by [SafeMarkdownRenderer] (`#487`).
 * Raw HTML is never parsed; it always stays literal [Text].
 * Remote images never trigger network loads; they become [Image] placeholders.
 */
sealed class SafeMarkdownInline {
    data class Text(val value: String) : SafeMarkdownInline()
    data class Bold(val children: List<SafeMarkdownInline>) : SafeMarkdownInline()
    data class Italic(val children: List<SafeMarkdownInline>) : SafeMarkdownInline()
    data class BoldItalic(val children: List<SafeMarkdownInline>) : SafeMarkdownInline()
    data class Strikethrough(val children: List<SafeMarkdownInline>) : SafeMarkdownInline()
    data class Code(val value: String) : SafeMarkdownInline()
    data class Link(val label: String, val url: String) : SafeMarkdownInline()
    data class Image(val alt: String, val url: String) : SafeMarkdownInline()
}

/**
 * Column alignment for GFM pipe tables (`#489`).
 */
enum class SafeMarkdownTableAlignment {
    LEFT,
    CENTER,
    RIGHT
}

/**
 * Block AST node produced by [SafeMarkdownRenderer] (`#487`, `#489`).
 */
sealed class SafeMarkdownBlock {
    data class Heading(val level: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class Paragraph(val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class CodeBlock(val language: String?, val code: String) : SafeMarkdownBlock()
    data class Blockquote(val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class BulletItem(val indent: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class TaskItem(val checked: Boolean, val indent: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class NumberedItem(val number: String, val indent: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class Table(
        val headers: List<List<SafeMarkdownInline>>,
        val alignments: List<SafeMarkdownTableAlignment>,
        val rows: List<List<List<SafeMarkdownInline>>>
    ) : SafeMarkdownBlock()
    data object ThematicBreak : SafeMarkdownBlock()
}

/**
 * Parsed native Markdown document (`#487`).
 */
data class SafeMarkdownDocument(
    val blocks: List<SafeMarkdownBlock>
)

/**
 * Visual styling palette for [SafeMarkdownRenderer.renderToSpannable].
 */
data class SafeMarkdownStyle(
    val primaryTextColor: Int,
    val secondaryTextColor: Int,
    val linkColor: Int,
    val codeBackgroundColor: Int,
    val quoteAccentColor: Int,
    val density: Float
)

/**
 * Pure-Kotlin representation of a single span emitted by [SafeMarkdownRenderer.renderToSpanModel]
 * and applied verbatim to [SpannableStringBuilder] by [SafeMarkdownRenderer.renderToSpannable].
 * Keeping this model explicit lets JVM unit tests verify exact rendered text, span ranges,
 * heading scales, code/quote/list styling, and link click callbacks without Android framework stubs.
 */
sealed class RenderedMarkdownSpan {
    abstract val start: Int
    abstract val end: Int

    data class Style(override val start: Int, override val end: Int, val typefaceStyle: Int) : RenderedMarkdownSpan()
    data class RelativeSize(override val start: Int, override val end: Int, val proportion: Float) : RenderedMarkdownSpan()
    data class Monospace(override val start: Int, override val end: Int) : RenderedMarkdownSpan()
    data class BackgroundColor(override val start: Int, override val end: Int, val color: Int) : RenderedMarkdownSpan()
    data class ForegroundColor(override val start: Int, override val end: Int, val color: Int) : RenderedMarkdownSpan()
    data class Strikethrough(override val start: Int, override val end: Int) : RenderedMarkdownSpan()
    data class LeadingMargin(override val start: Int, override val end: Int, val first: Int, val rest: Int) : RenderedMarkdownSpan()
    data class ClickableLink(
        override val start: Int,
        override val end: Int,
        val url: String,
        val linkColor: Int,
        val onClick: (String) -> Unit
    ) : RenderedMarkdownSpan()
}

/**
 * Pure-Kotlin rendered text + spans produced by [SafeMarkdownRenderer.renderToSpanModel].
 */
data class RenderedMarkdownText(
    val text: String,
    val spans: List<RenderedMarkdownSpan>
)

/**
 * Minimal abstraction over [TextView] configuration so unit tests can verify that
 * [SafeMarkdownRenderer.configureRenderedMarkdownTextView] always enables text selection
 * BEFORE installing [SelectableLinkMovementMethod] (preventing AOSP `setTextIsSelectable(true)`
 * from clobbering link clicks with plain [ArrowKeyMovementMethod]).
 */
internal interface MarkdownTextViewHost {
    var textValue: CharSequence
    var textSizeSp: Float
    var primaryTextColor: Int
    var lineSpacingAdd: Float
    var lineSpacingMult: Float
    var highlightColorValue: Int
    var linksClickableValue: Boolean
    var movementMethodValue: MovementMethod?
    fun setTextIsSelectableFlag(selectable: Boolean)
}

/**
 * MovementMethod that preserves full text selection (long-press copy / selection handles via
 * [ArrowKeyMovementMethod]) while also dispatching single-tap clicks on [ClickableSpan]s.
 */
class SelectableLinkMovementMethod : ArrowKeyMovementMethod() {

    override fun onTouchEvent(widget: TextView, buffer: Spannable, event: MotionEvent): Boolean {
        if (event.action == MotionEvent.ACTION_UP) {
            val layout = widget.layout
            if (layout != null) {
                val x = event.x - widget.totalPaddingLeft + widget.scrollX
                val y = (event.y - widget.totalPaddingTop + widget.scrollY).toInt()
                val line = layout.getLineForVertical(y)
                val withinBounds = x >= layout.getLineLeft(line) && x <= layout.getLineRight(line)
                val offset = layout.getOffsetForHorizontal(line, x)
                val links = buffer.getSpans(offset, offset, ClickableSpan::class.java)
                val handled = dispatchClickableSpanAtOffset(
                    selectionStart = Selection.getSelectionStart(buffer),
                    selectionEnd = Selection.getSelectionEnd(buffer),
                    isWithinLineHorizontalBounds = withinBounds,
                    spansAtOffset = links.map { span -> { span.onClick(widget) } }
                )
                if (handled) {
                    return true
                }
            }
        }
        return super.onTouchEvent(widget, buffer, event)
    }

    companion object {
        val instance: SelectableLinkMovementMethod by lazy { SelectableLinkMovementMethod() }

        internal fun dispatchClickableSpanAtOffset(
            selectionStart: Int,
            selectionEnd: Int,
            isWithinLineHorizontalBounds: Boolean,
            spansAtOffset: List<() -> Unit>
        ): Boolean {
            if (selectionStart != selectionEnd) return false
            if (!isWithinLineHorizontalBounds) return false
            val first = spansAtOffset.firstOrNull() ?: return false
            first()
            return true
        }
    }
}

/**
 * Deterministic, zero-network, zero-WebView, zero-`Html.fromHtml` native Markdown parser
 * and renderer for untrusted detail-view payload `comment` / `body` fields (`#487`).
 *
 * Security invariants:
 * - Raw HTML tags (`<script>`, `<img ...>`, `<a ...>`, `<b>`, etc.) are NEVER parsed
 *   and always render strictly as literal plain text.
 * - Markdown images (`![alt](url)`) NEVER trigger network fetches; they render as
 *   inspectable plain-text placeholders `[Image: alt (url)]`.
 * - Markdown links (`[label](url)`) ONLY allow `https://` or `http://` with a non-empty
 *   host, rejecting `javascript:`, `file:`, `data:`, `tel:`, `sms:`, `mailto:`, etc.
 * - Clickable links ALWAYS reveal their destination URL visibly when anchor text differs
 *   from the destination URL so deceptive link text cannot hide phishing targets.
 * - Parsing is linear / work-bounded (pre-indexed bracket/delimiter lookup + bounded
 *   recursion depth + operation budget proportional to input length) so adversarial
 *   untrusted payloads cannot stall the UI thread.
 *
 * GFM extensions (`#489`):
 * - GFM task lists (`- [ ]` / `- [x]` / `- [X]`) render as read-only visual checkboxes.
 * - GFM pipe tables (`| col | col |`) render natively with bounded column/row limits
 *   ([MAX_TABLE_COLUMNS], [MAX_TABLE_ROWS]) and strictly O(n) single-pass cell splitting.
 */
object SafeMarkdownRenderer {

    private val MARKDOWN_FIELD_LABELS = setOf(
        "comment",
        "body",
        "review body",
        "review comment"
    )

    private const val MAX_INLINE_DEPTH = 16
    private const val MAX_CACHE_ENTRIES = 32
    const val MAX_TABLE_COLUMNS = 16
    const val MAX_TABLE_ROWS = 100

    private val documentCacheLock = Any()
    private val documentCache = object : LinkedHashMap<String, SafeMarkdownDocument>(
        MAX_CACHE_ENTRIES,
        0.75f,
        true
    ) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, SafeMarkdownDocument>?): Boolean {
            return size > MAX_CACHE_ENTRIES
        }
    }

    /**
     * Returns a cached [SafeMarkdownDocument] for [source], parsing once per distinct payload
     * so Android view re-renders do not re-parse on every layout pass.
     */
    fun parseCached(source: String): SafeMarkdownDocument {
        synchronized(documentCacheLock) {
            documentCache[source]?.let { return it }
        }
        val parsed = parse(source)
        synchronized(documentCacheLock) {
            documentCache[source] = parsed
        }
        return parsed
    }

    /**
     * Clears the parsed document cache (for unit tests).
     */
    fun clearCache() {
        synchronized(documentCacheLock) {
            documentCache.clear()
        }
    }

    /**
     * Configures a [TextView] to display rendered Markdown with BOTH text selection and
     * clickable [ClickableSpan] links.
     *
     * IMPORTANT: [TextView.setTextIsSelectable] internally replaces `movementMethod` with
     * [ArrowKeyMovementMethod], so it MUST be called BEFORE setting
     * [SelectableLinkMovementMethod.instance].
     */
    fun configureRenderedMarkdownTextView(
        textView: TextView,
        renderedText: CharSequence,
        primaryTextColor: Int
    ) {
        applyRenderedMarkdownTextViewConfig(
            host = object : MarkdownTextViewHost {
                override var textValue: CharSequence
                    get() = textView.text
                    set(value) { textView.text = value }
                override var textSizeSp: Float
                    get() = textView.textSize
                    set(value) { textView.textSize = value }
                override var primaryTextColor: Int
                    get() = textView.currentTextColor
                    set(value) { textView.setTextColor(value) }
                override var lineSpacingAdd: Float = 0f
                override var lineSpacingMult: Float = 1.15f
                override var highlightColorValue: Int
                    get() = textView.highlightColor
                    set(value) { textView.highlightColor = value }
                override var linksClickableValue: Boolean
                    get() = textView.linksClickable
                    set(value) { textView.linksClickable = value }
                override var movementMethodValue: MovementMethod?
                    get() = textView.movementMethod
                    set(value) { textView.movementMethod = value }
                override fun setTextIsSelectableFlag(selectable: Boolean) {
                    textView.setTextIsSelectable(selectable)
                }
            },
            renderedText = renderedText,
            primaryTextColor = primaryTextColor
        )
        textView.setLineSpacing(0f, 1.15f)
    }

    internal fun applyRenderedMarkdownTextViewConfig(
        host: MarkdownTextViewHost,
        renderedText: CharSequence,
        primaryTextColor: Int
    ) {
        host.textValue = renderedText
        host.textSizeSp = 13f
        host.primaryTextColor = primaryTextColor
        host.lineSpacingAdd = 0f
        host.lineSpacingMult = 1.15f
        host.highlightColorValue = Color.TRANSPARENT
        // Must enable selection BEFORE installing SelectableLinkMovementMethod,
        // because setTextIsSelectable(true) overwrites movementMethod with ArrowKeyMovementMethod.
        host.setTextIsSelectableFlag(true)
        host.linksClickableValue = true
        host.movementMethodValue = SelectableLinkMovementMethod.instance
    }

    /**
     * Returns `true` only for detail-view payload fields that carry user/agent prose
     * (`comment` / `body` fields). Non-body metadata fields (`Title`, `Labels`, `State`,
     * `Payload (JSON)`, etc.) return `false` and remain verbatim plain text.
     */
    fun supportsMarkdown(fieldLabel: String, payloadKind: String?): Boolean {
        if (payloadKind?.trim()?.lowercase() == "json_fallback") {
            return false
        }
        val normalized = fieldLabel.trim().lowercase()
        return normalized in MARKDOWN_FIELD_LABELS
    }

    /**
     * Returns the [RelativeSizeSpan] scale factor for heading levels `1..6`.
     */
    fun headingScale(level: Int): Float = when (level) {
        1 -> 1.30f
        2 -> 1.18f
        3 -> 1.08f
        else -> 1.02f
    }

    /**
     * Strictly validates a Markdown link destination URL.
     * Allows ONLY `https://` or `http://` with a non-empty host and no control chars,
     * whitespace, or backslashes.
     */
    fun validatedLinkUrl(raw: String): String? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        for (ch in trimmed) {
            if (ch.code < 0x20 || ch.code == 0x7F || ch.isWhitespace() || ch == '\\') {
                return null
            }
        }
        val uri = try {
            URI(trimmed)
        } catch (_: Exception) {
            return null
        }
        val scheme = uri.scheme?.lowercase() ?: return null
        if (scheme != "https" && scheme != "http") return null
        val host = uri.host ?: return null
        if (host.isBlank()) return null
        return trimmed
    }

    /**
     * Builds an `ACTION_VIEW` browser Intent ONLY for validated `http`/`https` URLs.
     */
    fun buildExternalBrowserIntent(rawUrl: String): Intent? {
        val valid = validatedLinkUrl(rawUrl) ?: return null
        return Intent(Intent.ACTION_VIEW, Uri.parse(valid))
    }

    /**
     * Formats a safe, non-loading image placeholder string.
     */
    fun formatImagePlaceholder(alt: String, url: String): String {
        val cleanAlt = alt.trim()
        val cleanUrl = url.trim()
        return when {
            cleanAlt.isNotEmpty() && cleanUrl.isNotEmpty() -> "[Image: $cleanAlt ($cleanUrl)]"
            cleanAlt.isNotEmpty() -> "[Image: $cleanAlt]"
            cleanUrl.isNotEmpty() -> "[Image: ($cleanUrl)]"
            else -> "[Image]"
        }
    }

    /**
     * Formats a clickable link label so the destination URL is always visibly disclosed
     * unless the anchor text already matches the destination URL.
     */
    fun formatVisibleLinkText(label: String, url: String): String {
        val cleanLabel = label.trim()
        if (cleanLabel.isEmpty()) return url
        if (cleanLabel.equals(url, ignoreCase = true)) return url
        return "$cleanLabel ($url)"
    }

    // MARK: - Block Parser

    fun parse(source: String): SafeMarkdownDocument = parseWithStats(source).first

    /**
     * Parses [source] and returns both the AST and total work steps executed
     * (used by adversarial complexity tests to verify near-linear scaling).
     */
    fun parseWithStats(source: String): Pair<SafeMarkdownDocument, Int> {
        val normalized = source.replace("\r\n", "\n").replace("\r", "\n")
        val lines = normalized.split("\n")

        val blocks = mutableListOf<SafeMarkdownBlock>()
        var index = 0
        var totalWorkSteps = lines.size

        while (index < lines.size) {
            val line = lines[index]
            val trimmed = line.trim()

            if (trimmed.isEmpty()) {
                index += 1
                continue
            }

            // 1. Fenced code block (``` or ~~~)
            val fence = parseFenceStart(trimmed)
            if (fence != null) {
                val codeLines = mutableListOf<String>()
                index += 1
                while (index < lines.size) {
                    val candidate = lines[index]
                    if (isFenceEnd(candidate.trim(), fence.marker, fence.length)) {
                        index += 1
                        break
                    }
                    codeLines.add(candidate)
                    index += 1
                }
                blocks.add(SafeMarkdownBlock.CodeBlock(fence.language, codeLines.joinToString("\n")))
                continue
            }

            // 2. ATX Heading (# .. ######)
            val heading = parseHeading(trimmed)
            if (heading != null) {
                val (inlines, steps) = parseInlinesWithStats(heading.second)
                totalWorkSteps += steps
                blocks.add(SafeMarkdownBlock.Heading(heading.first, inlines))
                index += 1
                continue
            }

            // 3. Thematic break (---, ***, ___)
            if (isThematicBreak(trimmed)) {
                blocks.add(SafeMarkdownBlock.ThematicBreak)
                index += 1
                continue
            }

            // 4. Blockquote (> ...)
            if (trimmed.startsWith(">")) {
                val quoteLines = mutableListOf<String>()
                while (index < lines.size) {
                    val qTrimmed = lines[index].trim()
                    if (!qTrimmed.startsWith(">")) break
                    var content = qTrimmed.substring(1)
                    if (content.startsWith(" ")) content = content.substring(1)
                    quoteLines.add(content)
                    index += 1
                }
                val (inlines, steps) = parseInlinesWithStats(quoteLines.joinToString("\n"))
                totalWorkSteps += steps
                blocks.add(SafeMarkdownBlock.Blockquote(inlines))
                continue
            }

            // 5. Bullet or GFM task list item (- / * / + followed by space)
            val bullet = parseBulletItem(line)
            if (bullet != null) {
                val task = parseTaskPrefix(bullet.second)
                if (task != null) {
                    val (inlines, steps) = parseInlinesWithStats(task.second)
                    totalWorkSteps += steps
                    blocks.add(SafeMarkdownBlock.TaskItem(task.first, bullet.first, inlines))
                } else {
                    val (inlines, steps) = parseInlinesWithStats(bullet.second)
                    totalWorkSteps += steps
                    blocks.add(SafeMarkdownBlock.BulletItem(bullet.first, inlines))
                }
                index += 1
                continue
            }

            // 6. Numbered list item (1. / 2) followed by space)
            val numbered = parseNumberedItem(line)
            if (numbered != null) {
                val (inlines, steps) = parseInlinesWithStats(numbered.third)
                totalWorkSteps += steps
                blocks.add(SafeMarkdownBlock.NumberedItem(numbered.first, numbered.second, inlines))
                index += 1
                continue
            }

            // 7. GFM Pipe Table (header row + delimiter row + optional body rows)
            val workCounter = intArrayOf(totalWorkSteps)
            val tableResult = parseTable(lines, index, workCounter)
            totalWorkSteps = workCounter[0]
            if (tableResult != null) {
                blocks.add(tableResult.first)
                index = tableResult.second
                continue
            }

            // 8. Paragraph: gather consecutive plain lines until blank or another block starter
            val paraLines = mutableListOf(line)
            index += 1
            while (index < lines.size) {
                val nextLine = lines[index]
                val nextTrimmed = nextLine.trim()
                if (nextTrimmed.isEmpty()
                    || parseFenceStart(nextTrimmed) != null
                    || parseHeading(nextTrimmed) != null
                    || isThematicBreak(nextTrimmed)
                    || nextTrimmed.startsWith(">")
                    || parseBulletItem(nextLine) != null
                    || parseNumberedItem(nextLine) != null
                ) {
                    break
                }
                val tableCheckCounter = intArrayOf(totalWorkSteps)
                val startsTable = isTableStart(lines, index, tableCheckCounter)
                totalWorkSteps = tableCheckCounter[0]
                if (startsTable) {
                    break
                }
                paraLines.add(nextLine)
                index += 1
            }
            val (inlines, steps) = parseInlinesWithStats(paraLines.joinToString("\n"))
            totalWorkSteps += steps
            blocks.add(SafeMarkdownBlock.Paragraph(inlines))
        }

        return SafeMarkdownDocument(blocks) to totalWorkSteps
    }

    private data class FenceStart(val marker: Char, val length: Int, val language: String?)

    private fun parseFenceStart(trimmed: String): FenceStart? {
        if (trimmed.isEmpty()) return null
        val first = trimmed[0]
        if (first != '`' && first != '~') return null
        var count = 0
        while (count < trimmed.length && trimmed[count] == first) {
            count += 1
        }
        if (count < 3) return null
        val rest = trimmed.substring(count).trim()
        if (first == '`' && rest.contains('`')) return null
        return FenceStart(first, count, rest.ifEmpty { null })
    }

    private fun isFenceEnd(trimmed: String, marker: Char, minLength: Int): Boolean {
        if (trimmed.isEmpty()) return false
        var count = 0
        while (count < trimmed.length && trimmed[count] == marker) {
            count += 1
        }
        return count >= minLength && count == trimmed.length
    }

    private fun parseHeading(trimmed: String): Pair<Int, String>? {
        var hashes = 0
        while (hashes < trimmed.length && trimmed[hashes] == '#') {
            hashes += 1
        }
        if (hashes !in 1..6) return null
        if (hashes >= trimmed.length) return null
        val after = trimmed[hashes]
        if (after != ' ' && after != '\t') return null

        // Single-pass O(n) trim of optional closing ### sequences preceded by whitespace
        var start = hashes
        var end = trimmed.length
        while (start < end && (trimmed[start] == ' ' || trimmed[start] == '\t')) start += 1
        while (end > start && (trimmed[end - 1] == ' ' || trimmed[end - 1] == '\t')) end -= 1
        while (end > start && trimmed[end - 1] == '#') {
            var candidateEnd = end
            while (candidateEnd > start && trimmed[candidateEnd - 1] == '#') {
                candidateEnd -= 1
            }
            if (candidateEnd == start || trimmed[candidateEnd - 1] == ' ' || trimmed[candidateEnd - 1] == '\t') {
                end = candidateEnd
                while (end > start && (trimmed[end - 1] == ' ' || trimmed[end - 1] == '\t')) {
                    end -= 1
                }
            } else {
                break
            }
        }
        return hashes to trimmed.substring(start, end)
    }

    private fun isThematicBreak(trimmed: String): Boolean {
        var marker: Char? = null
        var count = 0
        for (ch in trimmed) {
            if (ch == ' ' || ch == '\t') continue
            if (marker != null) {
                if (ch != marker) return false
            } else {
                if (ch != '-' && ch != '*' && ch != '_') return false
                marker = ch
            }
            count += 1
        }
        return count >= 3
    }

    private fun parseBulletItem(line: String): Pair<Int, String>? {
        var pos = 0
        var spaceWeight = 0
        while (pos < line.length && (line[pos] == ' ' || line[pos] == '\t')) {
            spaceWeight += if (line[pos] == '\t') 2 else 1
            pos += 1
        }
        if (pos >= line.length) return null
        val marker = line[pos]
        if (marker != '-' && marker != '*' && marker != '+') return null
        if (pos + 1 >= line.length) return null
        val after = line[pos + 1]
        if (after != ' ' && after != '\t') return null
        val indent = (spaceWeight / 2).coerceAtMost(4)
        val text = line.substring(pos + 2).trim()
        return indent to text
    }

    private fun parseNumberedItem(line: String): Triple<String, Int, String>? {
        var pos = 0
        var spaceWeight = 0
        while (pos < line.length && (line[pos] == ' ' || line[pos] == '\t')) {
            spaceWeight += if (line[pos] == '\t') 2 else 1
            pos += 1
        }
        val digitStart = pos
        while (pos < line.length && line[pos] in '0'..'9') {
            pos += 1
        }
        val digitCount = pos - digitStart
        if (digitCount == 0 || digitCount > 9) return null
        if (pos >= line.length) return null
        val delim = line[pos]
        if (delim != '.' && delim != ')') return null
        if (pos + 1 >= line.length) return null
        val after = line[pos + 1]
        if (after != ' ' && after != '\t') return null
        val number = line.substring(digitStart, pos + 1)
        val indent = (spaceWeight / 2).coerceAtMost(4)
        val text = line.substring(pos + 2).trim()
        return Triple(number, indent, text)
    }

    private fun parseTaskPrefix(text: String): Pair<Boolean, String>? {
        if (text.length < 3 || text[0] != '[' || text[2] != ']') return null
        val checked = when (text[1]) {
            ' ' -> false
            'x', 'X' -> true
            else -> return null
        }
        if (text.length == 3) return checked to ""
        if (text[3] != ' ' && text[3] != '\t') return null
        return checked to text.substring(4).trim()
    }

    private fun isTableStart(lines: List<String>, index: Int, workCounter: IntArray): Boolean {
        if (index + 1 >= lines.size) return false
        val headerLine = lines[index]
        if (!headerLine.contains('|')) return false
        val alignments = parseTableDelimiterRow(lines[index + 1], workCounter) ?: return false
        val headerCells = splitTableRow(
            line = headerLine,
            maxCells = MAX_TABLE_COLUMNS,
            rejectOverflow = true,
            workCounter = workCounter
        ) ?: return false
        return headerCells.size == alignments.size
    }

    private fun parseTable(
        lines: List<String>,
        startIndex: Int,
        workCounter: IntArray
    ): Pair<SafeMarkdownBlock.Table, Int>? {
        if (startIndex + 1 >= lines.size) return null
        val headerLine = lines[startIndex]
        if (!headerLine.contains('|')) return null
        val alignments = parseTableDelimiterRow(lines[startIndex + 1], workCounter) ?: return null
        val headerRawCells = splitTableRow(
            line = headerLine,
            maxCells = MAX_TABLE_COLUMNS,
            rejectOverflow = true,
            workCounter = workCounter
        ) ?: return null
        if (headerRawCells.size != alignments.size) return null

        val columnCount = alignments.size
        val parsedHeaders = ArrayList<List<SafeMarkdownInline>>(columnCount)
        for (cell in headerRawCells) {
            val (inlines, steps) = parseInlinesWithStats(cell)
            workCounter[0] += steps
            parsedHeaders.add(inlines)
        }

        val parsedRows = mutableListOf<List<List<SafeMarkdownInline>>>()
        var rowIndex = startIndex + 2
        while (rowIndex < lines.size && parsedRows.size < MAX_TABLE_ROWS) {
            val rowLine = lines[rowIndex]
            val rowTrimmed = rowLine.trim()
            if (rowTrimmed.isEmpty()
                || parseFenceStart(rowTrimmed) != null
                || parseHeading(rowTrimmed) != null
                || isThematicBreak(rowTrimmed)
                || rowTrimmed.startsWith(">")
                || parseBulletItem(rowLine) != null
                || parseNumberedItem(rowLine) != null
                || !rowLine.contains('|')
            ) {
                break
            }
            val rawCells = splitTableRow(
                line = rowLine,
                maxCells = columnCount,
                rejectOverflow = false,
                workCounter = workCounter
            ) ?: break

            val rowInlines = ArrayList<List<SafeMarkdownInline>>(columnCount)
            for (col in 0 until columnCount) {
                if (col < rawCells.size && rawCells[col].isNotEmpty()) {
                    val (inlines, steps) = parseInlinesWithStats(rawCells[col])
                    workCounter[0] += steps
                    rowInlines.add(inlines)
                } else {
                    rowInlines.add(emptyList())
                }
            }
            parsedRows.add(rowInlines)
            rowIndex += 1
        }

        return SafeMarkdownBlock.Table(parsedHeaders, alignments, parsedRows) to rowIndex
    }

    private fun parseTableDelimiterRow(
        line: String,
        workCounter: IntArray
    ): List<SafeMarkdownTableAlignment>? {
        var hasDash = false
        var pipeCount = 0
        for (ch in line) {
            workCounter[0] += 1
            when (ch) {
                '-' -> hasDash = true
                '|' -> {
                    pipeCount += 1
                    if (pipeCount > MAX_TABLE_COLUMNS + 2) return null
                }
                ':', ' ', '\t' -> Unit
                else -> return null
            }
        }
        if (!hasDash) return null
        val cells = splitTableRow(
            line = line,
            maxCells = MAX_TABLE_COLUMNS,
            rejectOverflow = true,
            workCounter = workCounter
        ) ?: return null
        if (cells.isEmpty()) return null

        val alignments = ArrayList<SafeMarkdownTableAlignment>(cells.size)
        for (cell in cells) {
            if (cell.isEmpty()) return null
            var s = 0
            var e = cell.length
            val leadingColon = cell[s] == ':'
            if (leadingColon) s += 1
            val trailingColon = e > s && cell[e - 1] == ':'
            if (trailingColon) e -= 1
            if (s >= e) return null
            for (idx in s until e) {
                if (cell[idx] != '-') return null
            }
            val align = when {
                leadingColon && trailingColon -> SafeMarkdownTableAlignment.CENTER
                trailingColon -> SafeMarkdownTableAlignment.RIGHT
                else -> SafeMarkdownTableAlignment.LEFT
            }
            alignments.add(align)
        }
        return alignments
    }

    /**
     * Single-pass O(L) GFM table row splitter that respects escaped pipes (`\|`)
     * and inline code spans (`` `a | b` ``), and stops early once [maxCells] is exceeded.
     */
    private fun splitTableRow(
        line: String,
        maxCells: Int,
        rejectOverflow: Boolean,
        workCounter: IntArray
    ): List<String>? {
        val trimmed = line.trim()
        if (trimmed.isEmpty()) return null

        var start = 0
        var end = trimmed.length
        if (trimmed[start] == '|') {
            start += 1
        }
        if (end > start && trimmed[end - 1] == '|') {
            var backslashes = 0
            var k = end - 2
            while (k >= start && trimmed[k] == '\\') {
                backslashes += 1
                k -= 1
            }
            if (backslashes % 2 == 0) {
                end -= 1
            }
        }
        if (start == end && trimmed.length == 1) return null

        // Pre-index last occurrence of each backtick run length ONLY if line contains backticks (O(L))
        var lastTickPos: HashMap<Int, Int>? = null
        var scan = start
        while (scan < end) {
            if (trimmed[scan] == '`') {
                lastTickPos = HashMap()
                var j = start
                while (j < end) {
                    workCounter[0] += 1
                    if (trimmed[j] == '`') {
                        var run = 1
                        while (j + run < end && trimmed[j + run] == '`') {
                            run += 1
                        }
                        lastTickPos[run] = j
                        j += run
                    } else {
                        j += 1
                    }
                }
                break
            }
            scan += 1
        }

        val cells = mutableListOf<String>()
        val current = StringBuilder()
        var inCodeTicks = 0
        var i = start

        while (i < end) {
            workCounter[0] += 1
            val ch = trimmed[i]

            if (inCodeTicks == 0) {
                if (ch == '`') {
                    var run = 1
                    while (i + run < end && trimmed[i + run] == '`') {
                        run += 1
                    }
                    val last = lastTickPos?.get(run) ?: -1
                    if (last > i) {
                        inCodeTicks = run
                    }
                    current.append(trimmed, i, i + run)
                    i += run
                    continue
                }
                if (ch == '\\' && i + 1 < end && trimmed[i + 1] == '|') {
                    current.append('|')
                    i += 2
                    continue
                }
                if (ch == '|') {
                    cells.add(current.toString().trim())
                    current.setLength(0)
                    if (cells.size >= maxCells) {
                        return if (rejectOverflow) null else cells
                    }
                    i += 1
                    continue
                }
            } else {
                if (ch == '`') {
                    var run = 1
                    while (i + run < end && trimmed[i + run] == '`') {
                        run += 1
                    }
                    current.append(trimmed, i, i + run)
                    if (run == inCodeTicks) {
                        inCodeTicks = 0
                    }
                    i += run
                    continue
                }
                if (ch == '\\' && i + 1 < end && trimmed[i + 1] == '|') {
                    current.append('|')
                    i += 2
                    continue
                }
            }

            current.append(ch)
            i += 1
        }

        cells.add(current.toString().trim())
        return cells
    }

    // MARK: - Linear / Work-Bounded Inline Parser

    /**
     * Precomputed O(n) index of matching brackets, parentheses, backtick runs, and
     * closing delimiter positions so inline parsing never rescans the tail of the input.
     */
    private class InlineIndex(input: String) {
        val matchingCloseBracket = IntArray(input.length) { -1 }
        val matchingCloseParen = IntArray(input.length) { -1 }
        val tickRunsByLength = HashMap<Int, ArrayList<Int>>()
        val tripleStar = ArrayList<Int>()
        val doubleStar = ArrayList<Int>()
        val doubleUnder = ArrayList<Int>()
        val doubleTilde = ArrayList<Int>()
        val singleStar = ArrayList<Int>()
        val singleUnder = ArrayList<Int>()

        init {
            val n = input.length
            var bracketList = IntArray(minOf(n, 64).coerceAtLeast(16))
            var bracketTop = 0
            var parenList = IntArray(minOf(n, 64).coerceAtLeast(16))
            var parenTop = 0

            var i = 0
            while (i < n) {
                when (input[i]) {
                    '\n' -> {
                        bracketTop = 0
                        parenTop = 0
                    }
                    '[' -> {
                        if (bracketTop == bracketList.size) {
                            bracketList = bracketList.copyOf(bracketList.size * 2)
                        }
                        bracketList[bracketTop++] = i
                    }
                    ']' -> {
                        if (bracketTop > 0) {
                            val open = bracketList[--bracketTop]
                            matchingCloseBracket[open] = i
                        }
                    }
                    '(' -> {
                        if (parenTop == parenList.size) {
                            parenList = parenList.copyOf(parenList.size * 2)
                        }
                        parenList[parenTop++] = i
                    }
                    ')' -> {
                        if (parenTop > 0) {
                            val open = parenList[--parenTop]
                            matchingCloseParen[open] = i
                        }
                    }
                    '`' -> {
                        var run = 1
                        while (i + run < n && input[i + run] == '`') {
                            run += 1
                        }
                        tickRunsByLength.getOrPut(run) { ArrayList() }.add(i)
                        i += run
                        continue
                    }
                    '*' -> {
                        if (i + 2 < n && input[i + 1] == '*' && input[i + 2] == '*') {
                            tripleStar.add(i)
                        }
                        if (i + 1 < n && input[i + 1] == '*') {
                            doubleStar.add(i)
                        }
                        if (i > 0 && !input[i - 1].isWhitespace()) {
                            singleStar.add(i)
                        }
                    }
                    '_' -> {
                        if (i + 1 < n && input[i + 1] == '_' && isWordBoundaryAfter(input, i + 2)) {
                            doubleUnder.add(i)
                        }
                        if (i > 0 && !input[i - 1].isWhitespace() && isWordBoundaryAfter(input, i + 1)) {
                            singleUnder.add(i)
                        }
                    }
                    '~' -> {
                        if (i + 1 < n && input[i + 1] == '~') {
                            doubleTilde.add(i)
                        }
                    }
                }
                i += 1
            }
        }

        fun firstInSorted(list: List<Int>, minInclusive: Int, maxInclusive: Int): Int? {
            if (list.isEmpty() || minInclusive > maxInclusive) return null
            if (list[list.size - 1] < minInclusive) return null
            var lo = 0
            var hi = list.size
            while (lo < hi) {
                val mid = lo + ((hi - lo) ushr 1)
                if (list[mid] < minInclusive) {
                    lo = mid + 1
                } else {
                    hi = mid
                }
            }
            if (lo >= list.size) return null
            val candidate = list[lo]
            return if (candidate <= maxInclusive) candidate else null
        }

        fun findClosingTicks(start: Int, count: Int, rangeEnd: Int): Int? {
            val list = tickRunsByLength[count] ?: return null
            return firstInSorted(list, start, rangeEnd - count)
        }
    }

    private class ParseWorkState(var budget: Int, var workSteps: Int)

    fun parseInlines(input: String): List<SafeMarkdownInline> = parseInlinesWithStats(input).first

    private fun parseInlinesWithStats(input: String): Pair<List<SafeMarkdownInline>, Int> {
        if (input.isEmpty()) return emptyList<SafeMarkdownInline>() to 0
        val index = InlineIndex(input)
        val state = ParseWorkState(
            budget = maxOf(4096, input.length * 16),
            workSteps = input.length
        )
        val inlines = parseInlinesRange(
            input = input,
            rangeStart = 0,
            rangeEnd = input.length,
            index = index,
            depth = 0,
            state = state
        )
        return inlines to state.workSteps
    }

    private fun parseInlinesRange(
        input: String,
        rangeStart: Int,
        rangeEnd: Int,
        index: InlineIndex,
        depth: Int,
        state: ParseWorkState
    ): List<SafeMarkdownInline> {
        if (rangeStart >= rangeEnd) return emptyList()
        if (depth >= MAX_INLINE_DEPTH || state.budget <= 0) {
            return listOf(SafeMarkdownInline.Text(input.substring(rangeStart, rangeEnd)))
        }

        val result = mutableListOf<SafeMarkdownInline>()
        val buffer = StringBuilder()
        var i = rangeStart

        fun flushBuffer() {
            if (buffer.isNotEmpty()) {
                result.add(SafeMarkdownInline.Text(buffer.toString()))
                buffer.setLength(0)
            }
        }

        while (i < rangeEnd) {
            if (state.budget <= 0) {
                buffer.append(input, i, rangeEnd)
                break
            }
            state.budget -= 1
            state.workSteps += 1

            val ch = input[i]

            // 1. Inline code (`...`)
            if (ch == '`') {
                var tickCount = 0
                while (i + tickCount < rangeEnd && input[i + tickCount] == '`') {
                    tickCount += 1
                }
                val closeIdx = index.findClosingTicks(i + tickCount, tickCount, rangeEnd)
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Code(input.substring(i + tickCount, closeIdx)))
                    i = closeIdx + tickCount
                    continue
                }
            }

            // 2. Image: ![alt](url) -> NEVER auto-loads, renders as inspectable placeholder
            if (ch == '!' && i + 1 < rangeEnd && input[i + 1] == '[') {
                val parsed = parseBracketParen(input, i + 1, rangeEnd, index)
                if (parsed != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Image(parsed.label, parsed.target))
                    i = parsed.nextIndex
                    continue
                }
            }

            // 3. Link: [label](url) -> strictly validated http/https; unsafe schemes stay literal
            if (ch == '[') {
                val parsed = parseBracketParen(input, i, rangeEnd, index)
                if (parsed != null) {
                    val validUrl = validatedLinkUrl(parsed.target)
                    if (validUrl != null) {
                        flushBuffer()
                        result.add(SafeMarkdownInline.Link(parsed.label, validUrl))
                        i = parsed.nextIndex
                        continue
                    } else {
                        // Unsafe scheme or invalid URL: keep literal plain text, never clickable
                        buffer.append(input, i, parsed.nextIndex)
                        i = parsed.nextIndex
                        continue
                    }
                }
            }

            // 4. Bold+Italic (***text***)
            if (ch == '*' && i + 2 < rangeEnd && input[i + 1] == '*' && input[i + 2] == '*') {
                val closeIdx = index.firstInSorted(index.tripleStar, i + 4, rangeEnd - 3)
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(
                        SafeMarkdownInline.BoldItalic(
                            parseInlinesRange(input, i + 3, closeIdx, index, depth + 1, state)
                        )
                    )
                    i = closeIdx + 3
                    continue
                }
            }

            // 5. Bold (**text** or __text__)
            if ((ch == '*' || ch == '_') && i + 1 < rangeEnd && input[i + 1] == ch) {
                val canOpen = ch == '*' || isWordBoundaryBefore(input, i)
                val list = if (ch == '*') index.doubleStar else index.doubleUnder
                val closeIdx = if (canOpen) index.firstInSorted(list, i + 3, rangeEnd - 2) else null
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(
                        SafeMarkdownInline.Bold(
                            parseInlinesRange(input, i + 2, closeIdx, index, depth + 1, state)
                        )
                    )
                    i = closeIdx + 2
                    continue
                }
            }

            // 6. Strikethrough (~~text~~)
            if (ch == '~' && i + 1 < rangeEnd && input[i + 1] == '~') {
                val closeIdx = index.firstInSorted(index.doubleTilde, i + 3, rangeEnd - 2)
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(
                        SafeMarkdownInline.Strikethrough(
                            parseInlinesRange(input, i + 2, closeIdx, index, depth + 1, state)
                        )
                    )
                    i = closeIdx + 2
                    continue
                }
            }

            // 7. Italic (*text* or _text_)
            if (ch == '*' || ch == '_') {
                val canOpen = (i + 1 < rangeEnd && !input[i + 1].isWhitespace()) &&
                    (ch == '*' || isWordBoundaryBefore(input, i))
                val list = if (ch == '*') index.singleStar else index.singleUnder
                val closeIdx = if (canOpen) index.firstInSorted(list, i + 2, rangeEnd - 1) else null
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(
                        SafeMarkdownInline.Italic(
                            parseInlinesRange(input, i + 1, closeIdx, index, depth + 1, state)
                        )
                    )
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

    private data class BracketParen(val label: String, val target: String, val nextIndex: Int)

    private fun parseBracketParen(
        input: String,
        openBracketIndex: Int,
        rangeEnd: Int,
        index: InlineIndex
    ): BracketParen? {
        if (openBracketIndex >= rangeEnd || input[openBracketIndex] != '[') return null
        val closeBracket = index.matchingCloseBracket[openBracketIndex]
        if (closeBracket < 0 || closeBracket >= rangeEnd) return null
        val openParen = closeBracket + 1
        if (openParen >= rangeEnd || input[openParen] != '(') return null
        val closeParen = index.matchingCloseParen[openParen]
        if (closeParen < 0 || closeParen >= rangeEnd) return null
        val label = input.substring(openBracketIndex + 1, closeBracket)
        val target = input.substring(openParen + 1, closeParen).trim()
        return BracketParen(label, target, closeParen + 1)
    }

    private fun isWordBoundaryBefore(input: String, index: Int): Boolean {
        if (index <= 0) return true
        val prev = input[index - 1]
        return !prev.isLetterOrDigit()
    }

    private fun isWordBoundaryAfter(input: String, indexAfter: Int): Boolean {
        if (indexAfter >= input.length) return true
        val next = input[indexAfter]
        return !next.isLetterOrDigit()
    }

    // MARK: - Plain Text Summary (Accessibility & JVM Tests)

    fun renderPlainText(document: SafeMarkdownDocument): String =
        document.blocks.joinToString("\n") { block ->
            when (block) {
                is SafeMarkdownBlock.Heading -> flattenInlines(block.inlines)
                is SafeMarkdownBlock.Paragraph -> flattenInlines(block.inlines)
                is SafeMarkdownBlock.CodeBlock -> block.code
                is SafeMarkdownBlock.Blockquote -> flattenInlines(block.inlines)
                is SafeMarkdownBlock.BulletItem -> "• " + flattenInlines(block.inlines)
                is SafeMarkdownBlock.TaskItem -> (if (block.checked) "☑ " else "☐ ") + flattenInlines(block.inlines)
                is SafeMarkdownBlock.NumberedItem -> "${block.number} " + flattenInlines(block.inlines)
                is SafeMarkdownBlock.Table -> {
                    val rowLines = mutableListOf(block.headers.joinToString(" | ") { flattenInlines(it) })
                    for (row in block.rows) {
                        rowLines.add(row.joinToString(" | ") { flattenInlines(it) })
                    }
                    rowLines.joinToString("\n")
                }
                is SafeMarkdownBlock.ThematicBreak -> "---"
            }
        }

    private fun flattenInlines(inlines: List<SafeMarkdownInline>): String =
        inlines.joinToString("") { inline ->
            when (inline) {
                is SafeMarkdownInline.Text -> inline.value
                is SafeMarkdownInline.Bold -> flattenInlines(inline.children)
                is SafeMarkdownInline.Italic -> flattenInlines(inline.children)
                is SafeMarkdownInline.BoldItalic -> flattenInlines(inline.children)
                is SafeMarkdownInline.Strikethrough -> flattenInlines(inline.children)
                is SafeMarkdownInline.Code -> inline.value
                is SafeMarkdownInline.Link -> formatVisibleLinkText(inline.label, inline.url)
                is SafeMarkdownInline.Image -> formatImagePlaceholder(inline.alt, inline.url)
            }
        }

    // MARK: - Native Android SpannableStringBuilder Rendering (NO Html.fromHtml, NO WebView)

    fun renderToSpanModel(
        source: String,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ): RenderedMarkdownText = renderBlocksToSpanModel(parseCached(source).blocks, style, onLinkClick)

    fun renderBlocksToSpanModel(
        blocks: List<SafeMarkdownBlock>,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ): RenderedMarkdownText {
        val out = StringBuilder()
        val spans = mutableListOf<RenderedMarkdownSpan>()
        val indentUnitPx = (12 * style.density).toInt().coerceAtLeast(8)

        blocks.forEachIndexed { idx, block ->
            if (idx > 0) {
                out.append("\n")
                val prev = blocks[idx - 1]
                val prevIsUnordered = prev is SafeMarkdownBlock.BulletItem || prev is SafeMarkdownBlock.TaskItem
                val currIsUnordered = block is SafeMarkdownBlock.BulletItem || block is SafeMarkdownBlock.TaskItem
                val tightList = (prevIsUnordered && currIsUnordered) ||
                    (prev is SafeMarkdownBlock.NumberedItem && block is SafeMarkdownBlock.NumberedItem)
                if (!tightList) {
                    out.append("\n")
                }
            }

            val blockStart = out.length
            when (block) {
                is SafeMarkdownBlock.Heading -> {
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    spans.add(RenderedMarkdownSpan.Style(blockStart, blockEnd, Typeface.BOLD))
                    spans.add(RenderedMarkdownSpan.RelativeSize(blockStart, blockEnd, headingScale(block.level)))
                }

                is SafeMarkdownBlock.Paragraph -> {
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                }

                is SafeMarkdownBlock.CodeBlock -> {
                    if (!block.language.isNullOrBlank()) {
                        val langStart = out.length
                        out.append(block.language).append("\n")
                        spans.add(RenderedMarkdownSpan.ForegroundColor(langStart, out.length, style.secondaryTextColor))
                        spans.add(RenderedMarkdownSpan.RelativeSize(langStart, out.length, 0.85f))
                    }
                    val codeStart = out.length
                    out.append(block.code)
                    val codeEnd = out.length
                    spans.add(RenderedMarkdownSpan.Monospace(codeStart, codeEnd))
                    spans.add(RenderedMarkdownSpan.RelativeSize(codeStart, codeEnd, 0.92f))
                    spans.add(RenderedMarkdownSpan.BackgroundColor(blockStart, codeEnd, style.codeBackgroundColor))
                }

                is SafeMarkdownBlock.Blockquote -> {
                    val prefixStart = out.length
                    out.append("▎ ")
                    spans.add(RenderedMarkdownSpan.ForegroundColor(prefixStart, out.length, style.quoteAccentColor))
                    val textStart = out.length
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    spans.add(RenderedMarkdownSpan.Style(textStart, blockEnd, Typeface.ITALIC))
                    spans.add(RenderedMarkdownSpan.ForegroundColor(textStart, blockEnd, style.secondaryTextColor))
                    spans.add(RenderedMarkdownSpan.LeadingMargin(blockStart, blockEnd, indentUnitPx, indentUnitPx))
                }

                is SafeMarkdownBlock.BulletItem -> {
                    val prefixStart = out.length
                    out.append("• ")
                    spans.add(RenderedMarkdownSpan.ForegroundColor(prefixStart, out.length, style.secondaryTextColor))
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val firstMargin = block.indent * indentUnitPx
                    val restMargin = firstMargin + indentUnitPx
                    spans.add(RenderedMarkdownSpan.LeadingMargin(blockStart, blockEnd, firstMargin, restMargin))
                }

                is SafeMarkdownBlock.TaskItem -> {
                    val prefixStart = out.length
                    out.append(if (block.checked) "☑ " else "☐ ")
                    val prefixColor = if (block.checked) style.linkColor else style.secondaryTextColor
                    spans.add(RenderedMarkdownSpan.ForegroundColor(prefixStart, out.length, prefixColor))
                    if (block.checked) {
                        spans.add(RenderedMarkdownSpan.Style(prefixStart, out.length, Typeface.BOLD))
                    }
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val firstMargin = block.indent * indentUnitPx
                    val restMargin = firstMargin + indentUnitPx
                    spans.add(RenderedMarkdownSpan.LeadingMargin(blockStart, blockEnd, firstMargin, restMargin))
                }

                is SafeMarkdownBlock.Table -> {
                    appendTableToModel(out, spans, block, style, onLinkClick)
                }

                is SafeMarkdownBlock.NumberedItem -> {
                    val prefixStart = out.length
                    out.append(block.number).append(" ")
                    spans.add(RenderedMarkdownSpan.ForegroundColor(prefixStart, out.length, style.secondaryTextColor))
                    spans.add(RenderedMarkdownSpan.Style(prefixStart, out.length, Typeface.BOLD))
                    appendInlinesToModel(out, spans, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val firstMargin = block.indent * indentUnitPx
                    val restMargin = firstMargin + indentUnitPx
                    spans.add(RenderedMarkdownSpan.LeadingMargin(blockStart, blockEnd, firstMargin, restMargin))
                }

                is SafeMarkdownBlock.ThematicBreak -> {
                    out.append("──────────")
                    spans.add(RenderedMarkdownSpan.ForegroundColor(blockStart, out.length, style.secondaryTextColor))
                }
            }
        }

        return RenderedMarkdownText(text = out.toString(), spans = spans)
    }

    fun renderToSpannable(
        source: String,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ): SpannableStringBuilder = applySpanModel(renderToSpanModel(source, style, onLinkClick))

    fun renderBlocksToSpannable(
        blocks: List<SafeMarkdownBlock>,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ): SpannableStringBuilder = applySpanModel(renderBlocksToSpanModel(blocks, style, onLinkClick))

    fun renderInlinesToSpannable(
        inlines: List<SafeMarkdownInline>,
        style: SafeMarkdownStyle,
        bold: Boolean = false,
        onLinkClick: (String) -> Unit
    ): SpannableStringBuilder {
        val out = StringBuilder()
        val spans = mutableListOf<RenderedMarkdownSpan>()
        appendInlinesToModel(out, spans, inlines, style, onLinkClick)
        if (bold && out.isNotEmpty()) {
            spans.add(RenderedMarkdownSpan.Style(0, out.length, Typeface.BOLD))
        }
        return applySpanModel(RenderedMarkdownText(out.toString(), spans))
    }

    private fun applySpanModel(model: RenderedMarkdownText): SpannableStringBuilder {
        val out = SpannableStringBuilder(model.text)
        for (span in model.spans) {
            out.setSpan(toAndroidSpan(span), span.start, span.end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
        }
        return out
    }

    private fun appendTableToModel(
        out: StringBuilder,
        spans: MutableList<RenderedMarkdownSpan>,
        table: SafeMarkdownBlock.Table,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ) {
        val colCount = table.headers.size
        if (colCount == 0) return

        val colWidths = IntArray(colCount) { col ->
            flattenInlines(table.headers[col]).length.coerceIn(3, 24)
        }
        for (row in table.rows) {
            for (col in 0 until minOf(colCount, row.size)) {
                val len = flattenInlines(row[col]).length.coerceIn(3, 24)
                if (len > colWidths[col]) colWidths[col] = len
            }
        }

        val headerStart = out.length
        appendTableRowToModel(out, spans, table.headers, table.alignments, colWidths, style, onLinkClick)
        val headerEnd = out.length
        spans.add(RenderedMarkdownSpan.Style(headerStart, headerEnd, Typeface.BOLD))
        spans.add(RenderedMarkdownSpan.BackgroundColor(headerStart, headerEnd, style.codeBackgroundColor))
        spans.add(RenderedMarkdownSpan.Monospace(headerStart, headerEnd))

        out.append("\n")
        val sepStart = out.length
        for (col in 0 until colCount) {
            if (col > 0) out.append("─┼─")
            out.append("─".repeat(colWidths[col]))
        }
        val sepEnd = out.length
        spans.add(RenderedMarkdownSpan.Monospace(sepStart, sepEnd))
        spans.add(RenderedMarkdownSpan.ForegroundColor(sepStart, sepEnd, style.secondaryTextColor))

        for (row in table.rows) {
            out.append("\n")
            val rowStart = out.length
            appendTableRowToModel(out, spans, row, table.alignments, colWidths, style, onLinkClick)
            spans.add(RenderedMarkdownSpan.Monospace(rowStart, out.length))
        }
    }

    private fun appendTableRowToModel(
        out: StringBuilder,
        spans: MutableList<RenderedMarkdownSpan>,
        cells: List<List<SafeMarkdownInline>>,
        alignments: List<SafeMarkdownTableAlignment>,
        colWidths: IntArray,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ) {
        for (col in colWidths.indices) {
            if (col > 0) {
                val divStart = out.length
                out.append(" │ ")
                spans.add(RenderedMarkdownSpan.ForegroundColor(divStart, out.length, style.secondaryTextColor))
            }
            val cellInlines = if (col < cells.size) cells[col] else emptyList()
            val plainLen = flattenInlines(cellInlines).length
            val pad = (colWidths[col] - plainLen).coerceAtLeast(0)
            val align = if (col < alignments.size) alignments[col] else SafeMarkdownTableAlignment.LEFT
            val leftPad = when (align) {
                SafeMarkdownTableAlignment.LEFT -> 0
                SafeMarkdownTableAlignment.CENTER -> pad / 2
                SafeMarkdownTableAlignment.RIGHT -> pad
            }
            val rightPad = pad - leftPad
            if (leftPad > 0) out.append(" ".repeat(leftPad))
            appendInlinesToModel(out, spans, cellInlines, style, onLinkClick)
            if (rightPad > 0) out.append(" ".repeat(rightPad))
        }
    }

    internal fun toAndroidSpan(span: RenderedMarkdownSpan): Any = when (span) {
        is RenderedMarkdownSpan.Style -> StyleSpan(span.typefaceStyle)
        is RenderedMarkdownSpan.RelativeSize -> RelativeSizeSpan(span.proportion)
        is RenderedMarkdownSpan.Monospace -> TypefaceSpan("monospace")
        is RenderedMarkdownSpan.BackgroundColor -> BackgroundColorSpan(span.color)
        is RenderedMarkdownSpan.ForegroundColor -> ForegroundColorSpan(span.color)
        is RenderedMarkdownSpan.Strikethrough -> StrikethroughSpan()
        is RenderedMarkdownSpan.LeadingMargin -> LeadingMarginSpan.Standard(span.first, span.rest)
        is RenderedMarkdownSpan.ClickableLink -> object : ClickableSpan() {
            override fun onClick(widget: View) {
                span.onClick(span.url)
            }

            override fun updateDrawState(ds: TextPaint) {
                super.updateDrawState(ds)
                ds.color = span.linkColor
                ds.isUnderlineText = true
            }
        }
    }

    private fun appendInlinesToModel(
        out: StringBuilder,
        spans: MutableList<RenderedMarkdownSpan>,
        inlines: List<SafeMarkdownInline>,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ) {
        for (inline in inlines) {
            when (inline) {
                is SafeMarkdownInline.Text -> {
                    out.append(inline.value)
                }

                is SafeMarkdownInline.Bold -> {
                    val start = out.length
                    appendInlinesToModel(out, spans, inline.children, style, onLinkClick)
                    spans.add(RenderedMarkdownSpan.Style(start, out.length, Typeface.BOLD))
                }

                is SafeMarkdownInline.Italic -> {
                    val start = out.length
                    appendInlinesToModel(out, spans, inline.children, style, onLinkClick)
                    spans.add(RenderedMarkdownSpan.Style(start, out.length, Typeface.ITALIC))
                }

                is SafeMarkdownInline.BoldItalic -> {
                    val start = out.length
                    appendInlinesToModel(out, spans, inline.children, style, onLinkClick)
                    spans.add(RenderedMarkdownSpan.Style(start, out.length, Typeface.BOLD_ITALIC))
                }

                is SafeMarkdownInline.Strikethrough -> {
                    val start = out.length
                    appendInlinesToModel(out, spans, inline.children, style, onLinkClick)
                    spans.add(RenderedMarkdownSpan.Strikethrough(start, out.length))
                }

                is SafeMarkdownInline.Code -> {
                    val start = out.length
                    out.append(" ").append(inline.value).append(" ")
                    val end = out.length
                    spans.add(RenderedMarkdownSpan.Monospace(start, end))
                    spans.add(RenderedMarkdownSpan.BackgroundColor(start, end, style.codeBackgroundColor))
                }

                is SafeMarkdownInline.Link -> {
                    val visible = formatVisibleLinkText(inline.label, inline.url)
                    val start = out.length
                    out.append(visible)
                    val end = out.length
                    val safeUrl = validatedLinkUrl(inline.url)
                    if (safeUrl != null) {
                        spans.add(
                            RenderedMarkdownSpan.ClickableLink(
                                start = start,
                                end = end,
                                url = safeUrl,
                                linkColor = style.linkColor,
                                onClick = onLinkClick
                            )
                        )
                    }
                }

                is SafeMarkdownInline.Image -> {
                    val start = out.length
                    out.append(formatImagePlaceholder(inline.alt, inline.url))
                    val end = out.length
                    spans.add(RenderedMarkdownSpan.Monospace(start, end))
                    spans.add(RenderedMarkdownSpan.ForegroundColor(start, end, style.secondaryTextColor))
                    spans.add(RenderedMarkdownSpan.BackgroundColor(start, end, style.codeBackgroundColor))
                }
            }
        }
    }
}
