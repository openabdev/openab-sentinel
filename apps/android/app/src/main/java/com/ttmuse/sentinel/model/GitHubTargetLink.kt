package com.ttmuse.sentinel.model

import android.content.Intent
import android.net.Uri
import java.net.URI

enum class GitHubTargetKind(val apiSegment: String, val webSegment: String) {
    PULL("pulls", "pull"),
    ISSUE("issues", "issues")
}

/**
 * Canonical, strictly validated GitHub PR/issue target derived from a GateEvent request path (`#469`).
 *
 * Security invariants:
 * - Only `https://github.com/{owner}/{repo}/pull/{n}` or `https://github.com/{owner}/{repo}/issues/{n}`.
 * - Strict allowlists on owner, repo, kind, and positive integer number.
 * - Rejects arbitrary schemes (`javascript:`, `file:`, `http:`, `intent:`, `data:`), userinfo,
 *   custom ports, query/fragment, percent-encoding, backslashes, control characters, and `..` traversal.
 */
data class GitHubTargetLink(
    val owner: String,
    val repo: String,
    val kind: GitHubTargetKind,
    val number: Long,
    val url: String
) {
    companion object {
        private val HTTP_METHOD_REGEX = Regex("^[A-Z]+$")
        private val OWNER_REGEX = Regex("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
        private val REPO_REGEX = Regex("^[A-Za-z0-9._-]{1,100}$")
        private val NUMBER_REGEX = Regex("^[1-9][0-9]{0,9}$")

        /**
         * Derives a canonical [GitHubTargetLink] from a request `raw_action` string such as:
         * - `PUT /repos/openabdev/openab-sentinel/pulls/461/merge`
         * - `POST /repos/openabdev/openab-sentinel/issues/1875/labels`
         * - `/github/repos/org/repo/pulls/42`
         * - `/api/v3/repos/org/repo/issues/7`
         *
         * Returns `null` for requests that do not target a numbered PR/issue or fail validation.
         */
        fun fromRawAction(rawAction: String?): GitHubTargetLink? {
            if (rawAction.isNullOrBlank()) return null
            if (containsControlChar(rawAction)) return null
            val trimmed = rawAction.trim()

            val tokens = trimmed.split(Regex("\\s+"))
            val rawPath = when (tokens.size) {
                1 -> tokens[0]
                2 -> {
                    if (!HTTP_METHOD_REGEX.matches(tokens[0])) return null
                    tokens[1]
                }
                else -> return null
            }

            if (!rawPath.startsWith("/")) return null
            // Reject encoded traversal/slashes, backslashes, or matrix/path tricks.
            if (rawPath.contains('\\') || rawPath.contains('%') || rawPath.contains("..")) return null

            val cleanPath = rawPath.substringBefore('?').substringBefore('#')
            if (cleanPath.contains(';')) return null

            val rawSegments = cleanPath.split('/').filter { it.isNotEmpty() }
            if (rawSegments.any { it == "." || it == ".." }) return null

            val offset = when {
                rawSegments.size >= 2 && rawSegments[0] == "api" && rawSegments[1] == "v3" -> 2
                rawSegments.isNotEmpty() && rawSegments[0] == "github" -> 1
                else -> 0
            }

            // Need at least: repos / {owner} / {repo} / {pulls|issues} / {number}
            if (rawSegments.size - offset < 5) return null
            if (rawSegments[offset] != "repos") return null

            val owner = rawSegments[offset + 1]
            val repo = rawSegments[offset + 2]
            val kindSeg = rawSegments[offset + 3]
            val numSeg = rawSegments[offset + 4]

            if (!isValidOwner(owner) || !isValidRepo(repo)) return null
            val kind = when (kindSeg) {
                "pulls" -> GitHubTargetKind.PULL
                "issues" -> GitHubTargetKind.ISSUE
                else -> return null
            }
            if (!NUMBER_REGEX.matches(numSeg)) return null
            val number = numSeg.toLongOrNull()?.takeIf { it > 0L } ?: return null

            val canonicalUrl = "https://github.com/$owner/$repo/${kind.webSegment}/$number"
            val validated = validatedWebUrl(canonicalUrl) ?: return null
            return GitHubTargetLink(
                owner = owner,
                repo = repo,
                kind = kind,
                number = number,
                url = validated
            )
        }

        /**
         * Strictly validates that [rawUrl] is a canonical GitHub PR or issue web URL:
         * `https://github.com/{owner}/{repo}/pull/{n}` or `https://github.com/{owner}/{repo}/issues/{n}`.
         *
         * Returns the canonical URL string if valid, or `null` otherwise.
         */
        fun validatedWebUrl(rawUrl: String?): String? {
            if (rawUrl.isNullOrBlank()) return null
            val trimmed = rawUrl.trim()
            if (containsControlChar(trimmed) ||
                trimmed.any { it.isWhitespace() } ||
                trimmed.contains('\\') ||
                trimmed.contains('%') ||
                trimmed.contains("..")
            ) {
                return null
            }

            val uri = try {
                URI(trimmed)
            } catch (_: Exception) {
                return null
            }

            if (uri.scheme != "https") return null
            if (uri.rawUserInfo != null) return null
            if (uri.port != -1) return null
            if (uri.rawQuery != null || uri.rawFragment != null) return null
            if (uri.host?.lowercase() != "github.com") return null

            val path = uri.rawPath ?: return null
            if (!path.startsWith("/") || path.endsWith("/")) return null
            val segments = path.substring(1).split('/')
            if (segments.size != 4) return null

            val owner = segments[0]
            val repo = segments[1]
            val kindSeg = segments[2]
            val numSeg = segments[3]

            if (!isValidOwner(owner) || !isValidRepo(repo)) return null
            if (kindSeg != "pull" && kindSeg != "issues") return null
            if (!NUMBER_REGEX.matches(numSeg)) return null
            val number = numSeg.toLongOrNull()?.takeIf { it > 0L } ?: return null

            val canonical = "https://github.com/$owner/$repo/$kindSeg/$number"
            return if (canonical == trimmed) canonical else null
        }

        /**
         * Finds non-overlapping character index ranges in [text] representing [target]'s PR/issue reference
         * (e.g. `PR #461`, `issue #1875`, `owner/repo#461`, or `#461`), matching ONLY [target.number].
         */
        fun findReferenceRanges(text: String, target: GitHubTargetLink): List<IntRange> {
            if (text.isEmpty()) return emptyList()
            val num = target.number.toString()
            val escapedOwner = Regex.escape(target.owner)
            val escapedRepo = Regex.escape(target.repo)
            val pattern = Regex(
                "(?i)(?:(?<![A-Za-z0-9_./-])$escapedOwner/$escapedRepo#$num(?![0-9])" +
                    "|(?<![A-Za-z0-9_])(?:pull\\s+request|pr|issue)\\s*#$num(?![0-9])" +
                    "|(?<![A-Za-z0-9_#])#$num(?![0-9]))"
            )
            return pattern.findAll(text).map { it.range }.toList()
        }

        /**
         * Builds an external browser [Intent] for a strictly validated GitHub PR/issue URL,
         * or returns `null` if [rawUrl] fails validation.
         */
        fun buildExternalBrowserIntent(rawUrl: String?): Intent? {
            val validUrl = validatedWebUrl(rawUrl) ?: return null
            return Intent(Intent.ACTION_VIEW, Uri.parse(validUrl))
                .addCategory(Intent.CATEGORY_BROWSABLE)
        }

        private fun isValidOwner(owner: String): Boolean =
            OWNER_REGEX.matches(owner)

        private fun isValidRepo(repo: String): Boolean =
            repo != "." && repo != ".." && !repo.contains("..") && REPO_REGEX.matches(repo)

        private fun containsControlChar(value: String): Boolean =
            value.any { it.code < 0x20 || it.code == 0x7F }
    }
}
