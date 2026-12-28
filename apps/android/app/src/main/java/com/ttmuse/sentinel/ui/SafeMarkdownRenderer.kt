package com.ttmuse.sentinel.ui

import android.content.Intent
import android.graphics.Typeface
import android.net.Uri
import android.text.SpannableStringBuilder
import android.text.Spanned
import android.text.TextPaint
import android.text.style.BackgroundColorSpan
import android.text.style.ClickableSpan
import android.text.style.ForegroundColorSpan
import android.text.style.LeadingMarginSpan
import android.text.style.RelativeSizeSpan
import android.text.style.StrikethroughSpan
import android.text.style.StyleSpan
import android.text.style.TypefaceSpan
import android.view.View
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
 * Block AST node produced by [SafeMarkdownRenderer] (`#487`).
 */
sealed class SafeMarkdownBlock {
    data class Heading(val level: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class Paragraph(val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class CodeBlock(val language: String?, val code: String) : SafeMarkdownBlock()
    data class Blockquote(val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class BulletItem(val indent: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
    data class NumberedItem(val number: String, val indent: Int, val inlines: List<SafeMarkdownInline>) : SafeMarkdownBlock()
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
 */
object SafeMarkdownRenderer {

    private val MARKDOWN_FIELD_LABELS = setOf(
        "comment",
        "body",
        "review body",
        "review comment"
    )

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
     * Strictly validates a Markdown link destination URL.
     * Allows ONLY `https://` or `http://` with a non-empty host and no control chars,
     * whitespace, or backslashes.
     */
    fun validatedLinkUrl(raw: String?): String? {
        if (raw.isNullOrEmpty()) return null
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        for (ch in trimmed) {
            val code = ch.code
            if (code < 0x20 || code == 0x7F || ch.isWhitespace() || ch == '\\') {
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
        val host = uri.host
        if (host.isNullOrEmpty()) return null
        return trimmed
    }

    /**
     * Builds a safe external-browser [Intent] for a validated Markdown link URL.
     * Returns `null` if the URL fails [validatedLinkUrl].
     */
    fun buildExternalBrowserIntent(rawUrl: String?): Intent? {
        val validUrl = validatedLinkUrl(rawUrl) ?: return null
        return Intent(Intent.ACTION_VIEW, Uri.parse(validUrl)).apply {
            addCategory(Intent.CATEGORY_BROWSABLE)
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }

    /**
     * Formats a safe, non-loading image placeholder string.
     */
    fun formatImagePlaceholder(alt: String, url: String): String {
        val cleanAlt = alt.trim()
        val cleanUrl = url.trim()
        return if (cleanAlt.isEmpty()) {
            "[Image: ($cleanUrl)]"
        } else {
            "[Image: $cleanAlt ($cleanUrl)]"
        }
    }

    /**
     * Formats a clickable link display string that visibly reveals the destination URL
     * whenever the anchor label does not already match the URL.
     */
    fun formatVisibleLinkText(label: String, url: String): String {
        val cleanLabel = label.trim()
        if (cleanLabel.isEmpty()) return url
        if (cleanLabel.equals(url, ignoreCase = true)) return cleanLabel
        return "$cleanLabel ($url)"
    }

    // MARK: - Block Parser

    fun parse(source: String): SafeMarkdownDocument {
        val normalized = source.replace("\r\n", "\n").replace("\r", "\n")
        val lines = normalized.split("\n")
        val blocks = mutableListOf<SafeMarkdownBlock>()
        var index = 0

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
                blocks.add(SafeMarkdownBlock.Heading(heading.first, parseInlines(heading.second)))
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
                    if (content.startsWith(" ")) {
                        content = content.substring(1)
                    }
                    quoteLines.add(content)
                    index += 1
                }
                blocks.add(SafeMarkdownBlock.Blockquote(parseInlines(quoteLines.joinToString("\n"))))
                continue
            }

            // 5. Bullet list item (- / * / + followed by space)
            val bullet = parseBulletItem(line)
            if (bullet != null) {
                blocks.add(SafeMarkdownBlock.BulletItem(bullet.first, parseInlines(bullet.second)))
                index += 1
                continue
            }

            // 6. Numbered list item (1. / 2) followed by space)
            val numbered = parseNumberedItem(line)
            if (numbered != null) {
                blocks.add(SafeMarkdownBlock.NumberedItem(numbered.first, numbered.second, parseInlines(numbered.third)))
                index += 1
                continue
            }

            // 7. Paragraph: gather consecutive plain lines until blank or another block starter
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
                paraLines.add(nextLine)
                index += 1
            }
            blocks.add(SafeMarkdownBlock.Paragraph(parseInlines(paraLines.joinToString("\n"))))
        }

        return SafeMarkdownDocument(blocks)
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
        var text = trimmed.substring(hashes).trim()
        while (text.endsWith("#")) {
            var trailing = 0
            while (trailing < text.length && text[text.length - 1 - trailing] == '#') {
                trailing += 1
            }
            val without = text.substring(0, text.length - trailing)
            if (without.isEmpty() || without.last() == ' ' || without.last() == '\t') {
                text = without.trim()
            } else {
                break
            }
        }
        return hashes to text
    }

    private fun isThematicBreak(trimmed: String): Boolean {
        val compact = trimmed.filter { it != ' ' && it != '\t' }
        if (compact.length < 3) return false
        val first = compact[0]
        if (first != '-' && first != '*' && first != '_') return false
        return compact.all { it == first }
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

    // MARK: - Inline Parser

    fun parseInlines(input: String): List<SafeMarkdownInline> {
        val result = mutableListOf<SafeMarkdownInline>()
        val buffer = StringBuilder()
        var i = 0

        fun flushBuffer() {
            if (buffer.isNotEmpty()) {
                result.add(SafeMarkdownInline.Text(buffer.toString()))
                buffer.setLength(0)
            }
        }

        while (i < input.length) {
            val ch = input[i]

            // 1. Inline code (`...`)
            if (ch == '`') {
                var tickCount = 0
                while (i + tickCount < input.length && input[i + tickCount] == '`') {
                    tickCount += 1
                }
                val closeIdx = findClosingTicks(input, i + tickCount, tickCount)
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Code(input.substring(i + tickCount, closeIdx)))
                    i = closeIdx + tickCount
                    continue
                }
            }

            // 2. Image: ![alt](url) -> NEVER auto-loads, renders as inspectable placeholder
            if (ch == '!' && i + 1 < input.length && input[i + 1] == '[') {
                val parsed = parseBracketParen(input, i + 1)
                if (parsed != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Image(parsed.label, parsed.target))
                    i = parsed.nextIndex
                    continue
                }
            }

            // 3. Link: [label](url) -> strictly validated http/https; unsafe schemes stay literal
            if (ch == '[') {
                val parsed = parseBracketParen(input, i)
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
            if (ch == '*' && i + 2 < input.length && input[i + 1] == '*' && input[i + 2] == '*') {
                val closeIdx = findClosingDelimiter(input, i + 3, "***")
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.BoldItalic(parseInlines(input.substring(i + 3, closeIdx))))
                    i = closeIdx + 3
                    continue
                }
            }

            // 5. Bold (**text** or __text__)
            if ((ch == '*' || ch == '_') && i + 1 < input.length && input[i + 1] == ch) {
                val delim = "$ch$ch"
                val canOpen = ch == '*' || isWordBoundaryBefore(input, i)
                val closeIdx = if (canOpen) {
                    findClosingDelimiter(input, i + 2, delim, requireWordBoundaryAfter = ch == '_')
                } else {
                    null
                }
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Bold(parseInlines(input.substring(i + 2, closeIdx))))
                    i = closeIdx + 2
                    continue
                }
            }

            // 6. Strikethrough (~~text~~)
            if (ch == '~' && i + 1 < input.length && input[i + 1] == '~') {
                val closeIdx = findClosingDelimiter(input, i + 2, "~~")
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Strikethrough(parseInlines(input.substring(i + 2, closeIdx))))
                    i = closeIdx + 2
                    continue
                }
            }

            // 7. Italic (*text* or _text_)
            if (ch == '*' || ch == '_') {
                val canOpen = (i + 1 < input.length && !input[i + 1].isWhitespace()) &&
                    (ch == '*' || isWordBoundaryBefore(input, i))
                val closeIdx = if (canOpen) {
                    findClosingSingleDelimiter(input, i + 1, ch, requireWordBoundaryAfter = ch == '_')
                } else {
                    null
                }
                if (closeIdx != null) {
                    flushBuffer()
                    result.add(SafeMarkdownInline.Italic(parseInlines(input.substring(i + 1, closeIdx))))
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

    private fun findClosingTicks(input: String, start: Int, count: Int): Int? {
        var j = start
        while (j < input.length) {
            if (input[j] == '`') {
                var run = 0
                while (j + run < input.length && input[j + run] == '`') {
                    run += 1
                }
                if (run == count) return j
                j += run
                continue
            }
            j += 1
        }
        return null
    }

    private data class BracketParen(val label: String, val target: String, val nextIndex: Int)

    private fun parseBracketParen(input: String, openBracketIndex: Int): BracketParen? {
        if (openBracketIndex >= input.length || input[openBracketIndex] != '[') return null
        var j = openBracketIndex + 1
        var depth = 1
        while (j < input.length && depth > 0) {
            val c = input[j]
            if (c == '\n') return null
            if (c == '[') depth += 1
            else if (c == ']') depth -= 1
            if (depth > 0) j += 1
        }
        if (depth != 0 || j + 1 >= input.length || input[j + 1] != '(') return null
        val label = input.substring(openBracketIndex + 1, j)

        var k = j + 2
        var parenDepth = 1
        while (k < input.length && parenDepth > 0) {
            val c = input[k]
            if (c == '\n') return null
            if (c == '(') parenDepth += 1
            else if (c == ')') parenDepth -= 1
            if (parenDepth > 0) k += 1
        }
        if (parenDepth != 0) return null
        val target = input.substring(j + 2, k).trim()
        return BracketParen(label, target, k + 1)
    }

    private fun findClosingDelimiter(
        input: String,
        start: Int,
        delimiter: String,
        requireWordBoundaryAfter: Boolean = false
    ): Int? {
        val len = delimiter.length
        var j = start
        while (j + len <= input.length) {
            if (j > start && input.regionMatches(j, delimiter, 0, len)) {
                val afterOk = !requireWordBoundaryAfter || isWordBoundaryAfter(input, j + len)
                if (afterOk) return j
            }
            j += 1
        }
        return null
    }

    private fun findClosingSingleDelimiter(
        input: String,
        start: Int,
        marker: Char,
        requireWordBoundaryAfter: Boolean
    ): Int? {
        var j = start
        while (j < input.length) {
            if (input[j] == marker && j > start && !input[j - 1].isWhitespace()) {
                val afterOk = !requireWordBoundaryAfter || isWordBoundaryAfter(input, j + 1)
                if (afterOk) return j
            }
            j += 1
        }
        return null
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
                is SafeMarkdownBlock.NumberedItem -> "${block.number} " + flattenInlines(block.inlines)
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

    fun renderToSpannable(
        source: String,
        style: SafeMarkdownStyle,
        onLinkClick: (String) -> Unit
    ): SpannableStringBuilder {
        val doc = parse(source)
        val out = SpannableStringBuilder()
        val indentUnitPx = (12 * style.density).toInt().coerceAtLeast(8)

        doc.blocks.forEachIndexed { idx, block ->
            if (idx > 0) {
                out.append("\n")
                val prev = doc.blocks[idx - 1]
                val tightList = (prev is SafeMarkdownBlock.BulletItem && block is SafeMarkdownBlock.BulletItem) ||
                    (prev is SafeMarkdownBlock.NumberedItem && block is SafeMarkdownBlock.NumberedItem)
                if (!tightList) {
                    out.append("\n")
                }
            }

            val blockStart = out.length
            when (block) {
                is SafeMarkdownBlock.Heading -> {
                    appendInlines(out, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val scale = when (block.level) {
                        1 -> 1.30f
                        2 -> 1.18f
                        3 -> 1.08f
                        else -> 1.02f
                    }
                    out.setSpan(StyleSpan(Typeface.BOLD), blockStart, blockEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(RelativeSizeSpan(scale), blockStart, blockEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownBlock.Paragraph -> {
                    appendInlines(out, block.inlines, style, onLinkClick)
                }

                is SafeMarkdownBlock.CodeBlock -> {
                    if (!block.language.isNullOrBlank()) {
                        val langStart = out.length
                        out.append(block.language).append("\n")
                        out.setSpan(
                            ForegroundColorSpan(style.secondaryTextColor),
                            langStart,
                            out.length,
                            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                        )
                        out.setSpan(
                            RelativeSizeSpan(0.85f),
                            langStart,
                            out.length,
                            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                        )
                    }
                    val codeStart = out.length
                    out.append(block.code)
                    val codeEnd = out.length
                    out.setSpan(TypefaceSpan("monospace"), codeStart, codeEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(RelativeSizeSpan(0.92f), codeStart, codeEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(
                        BackgroundColorSpan(style.codeBackgroundColor),
                        blockStart,
                        codeEnd,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }

                is SafeMarkdownBlock.Blockquote -> {
                    val prefixStart = out.length
                    out.append("▎ ")
                    out.setSpan(
                        ForegroundColorSpan(style.quoteAccentColor),
                        prefixStart,
                        out.length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    val textStart = out.length
                    appendInlines(out, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    out.setSpan(StyleSpan(Typeface.ITALIC), textStart, blockEnd, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(
                        ForegroundColorSpan(style.secondaryTextColor),
                        textStart,
                        blockEnd,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    out.setSpan(
                        LeadingMarginSpan.Standard(indentUnitPx / 2, indentUnitPx),
                        blockStart,
                        blockEnd,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }

                is SafeMarkdownBlock.BulletItem -> {
                    val bulletGlyph = if (block.indent > 0) "◦ " else "• "
                    val glyphStart = out.length
                    out.append(bulletGlyph)
                    out.setSpan(
                        ForegroundColorSpan(style.secondaryTextColor),
                        glyphStart,
                        out.length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    appendInlines(out, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val firstMargin = block.indent * indentUnitPx
                    val restMargin = firstMargin + indentUnitPx
                    out.setSpan(
                        LeadingMarginSpan.Standard(firstMargin, restMargin),
                        blockStart,
                        blockEnd,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }

                is SafeMarkdownBlock.NumberedItem -> {
                    val numStart = out.length
                    out.append("${block.number} ")
                    out.setSpan(StyleSpan(Typeface.BOLD), numStart, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(
                        ForegroundColorSpan(style.secondaryTextColor),
                        numStart,
                        out.length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                    appendInlines(out, block.inlines, style, onLinkClick)
                    val blockEnd = out.length
                    val firstMargin = block.indent * indentUnitPx
                    val restMargin = firstMargin + indentUnitPx
                    out.setSpan(
                        LeadingMarginSpan.Standard(firstMargin, restMargin),
                        blockStart,
                        blockEnd,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }

                is SafeMarkdownBlock.ThematicBreak -> {
                    out.append("──────────")
                    out.setSpan(
                        ForegroundColorSpan(style.secondaryTextColor),
                        blockStart,
                        out.length,
                        Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                    )
                }
            }
        }

        return out
    }

    private fun appendInlines(
        out: SpannableStringBuilder,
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
                    appendInlines(out, inline.children, style, onLinkClick)
                    out.setSpan(StyleSpan(Typeface.BOLD), start, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownInline.Italic -> {
                    val start = out.length
                    appendInlines(out, inline.children, style, onLinkClick)
                    out.setSpan(StyleSpan(Typeface.ITALIC), start, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownInline.BoldItalic -> {
                    val start = out.length
                    appendInlines(out, inline.children, style, onLinkClick)
                    out.setSpan(StyleSpan(Typeface.BOLD_ITALIC), start, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownInline.Strikethrough -> {
                    val start = out.length
                    appendInlines(out, inline.children, style, onLinkClick)
                    out.setSpan(StrikethroughSpan(), start, out.length, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownInline.Code -> {
                    val start = out.length
                    out.append(" ").append(inline.value).append(" ")
                    val end = out.length
                    out.setSpan(TypefaceSpan("monospace"), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(BackgroundColorSpan(style.codeBackgroundColor), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }

                is SafeMarkdownInline.Link -> {
                    val visible = formatVisibleLinkText(inline.label, inline.url)
                    val start = out.length
                    out.append(visible)
                    val end = out.length
                    val safeUrl = validatedLinkUrl(inline.url)
                    if (safeUrl != null) {
                        out.setSpan(
                            object : ClickableSpan() {
                                override fun onClick(widget: View) {
                                    onLinkClick(safeUrl)
                                }

                                override fun updateDrawState(ds: TextPaint) {
                                    super.updateDrawState(ds)
                                    ds.color = style.linkColor
                                    ds.isUnderlineText = true
                                }
                            },
                            start,
                            end,
                            Spanned.SPAN_EXCLUSIVE_EXCLUSIVE
                        )
                    }
                }

                is SafeMarkdownInline.Image -> {
                    val start = out.length
                    out.append(formatImagePlaceholder(inline.alt, inline.url))
                    val end = out.length
                    out.setSpan(TypefaceSpan("monospace"), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(ForegroundColorSpan(style.secondaryTextColor), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                    out.setSpan(BackgroundColorSpan(style.codeBackgroundColor), start, end, Spanned.SPAN_EXCLUSIVE_EXCLUSIVE)
                }
            }
        }
    }
}
