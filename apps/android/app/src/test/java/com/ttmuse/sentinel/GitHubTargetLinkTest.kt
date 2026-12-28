package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.BridgeError
import com.ttmuse.sentinel.bridge.DismissExpiredBridgeRequest
import com.ttmuse.sentinel.bridge.OpenEventBridgeRequest
import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.bridge.SentinelBridgeDelegate
import com.ttmuse.sentinel.bridge.SignDecisionBridgeRequest
import com.ttmuse.sentinel.bridge.WebViewNavigationDecision
import com.ttmuse.sentinel.bridge.WebViewOriginAllowlist
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.GitHubTargetKind
import com.ttmuse.sentinel.model.GitHubTargetLink
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

class GitHubTargetLinkTest {

    // MARK: - Parsing raw_action into canonical GitHub URLs

    @Test
    fun parsesPullRequestMergePath() {
        val target = GitHubTargetLink.fromRawAction("PUT /repos/openabdev/openab-sentinel/pulls/461/merge")
        assertNotNull(target)
        assertEquals("openabdev", target!!.owner)
        assertEquals("openab-sentinel", target.repo)
        assertEquals(GitHubTargetKind.PULL, target.kind)
        assertEquals(461L, target.number)
        assertEquals("https://github.com/openabdev/openab-sentinel/pull/461", target.url)
    }

    @Test
    fun parsesIssueLabelsAndCommentsPaths() {
        val labelTarget = GitHubTargetLink.fromRawAction("POST /repos/openabdev/openab-sentinel/issues/1875/labels")
        assertNotNull(labelTarget)
        assertEquals(GitHubTargetKind.ISSUE, labelTarget!!.kind)
        assertEquals(1875L, labelTarget.number)
        assertEquals("https://github.com/openabdev/openab-sentinel/issues/1875", labelTarget.url)

        val patchTarget = GitHubTargetLink.fromRawAction("PATCH /repos/org-1/repo.name_2/issues/7")
        assertNotNull(patchTarget)
        assertEquals("https://github.com/org-1/repo.name_2/issues/7", patchTarget!!.url)
    }

    @Test
    fun parsesPrefixedAndBarePathsWithQueryOrFragment() {
        assertEquals(
            "https://github.com/org/repo/pull/42",
            GitHubTargetLink.fromRawAction("POST /github/repos/org/repo/pulls/42/reviews?event=APPROVE")?.url
        )
        assertEquals(
            "https://github.com/org/repo/issues/99",
            GitHubTargetLink.fromRawAction("POST /api/v3/repos/org/repo/issues/99/comments#frag")?.url
        )
        assertEquals(
            "https://github.com/org/repo/pull/12",
            GitHubTargetLink.fromRawAction("/repos/org/repo/pulls/12")?.url
        )
    }

    @Test
    fun returnsNullForNonPrOrNonIssueRequests() {
        val nonTargets = listOf(
            null,
            "",
            "   ",
            "POST /repos/openabdev/openab-sentinel/issues",
            "POST /repos/openabdev/openab-sentinel/pulls",
            "PUT /repos/openabdev/openab-sentinel/contents/README.md",
            "POST /graphql",
            "DELETE /repos/openabdev/openab-sentinel/git/refs/heads/feat",
            "pull_request.merge"
        )
        for (raw in nonTargets) {
            assertNull("Expected null for $raw", GitHubTargetLink.fromRawAction(raw))
        }
    }

    @Test
    fun rejectsMalformedNonNumericAndTraversalRawActions() {
        val hostile = listOf(
            "PUT /repos/openabdev/openab-sentinel/pulls/abc/merge",
            "PUT /repos/openabdev/openab-sentinel/pulls/0/merge",
            "PUT /repos/openabdev/openab-sentinel/pulls/-5/merge",
            "PUT /repos/openabdev/openab-sentinel/pulls/042/merge",
            "PUT /repos/openabdev/openab-sentinel/pulls/99999999999/merge",
            "PUT /repos/../evil/pulls/42/merge",
            "PUT /repos/openabdev/../pulls/42/merge",
            "PUT /repos/openabdev/repo..evil/pulls/42/merge",
            "PUT /repos/openabdev/./pulls/42/merge",
            "PUT /repos/openabdev/openab-sentinel/pulls/42%2f..%2fsettings",
            "PUT /repos/openabdev/openab-sentinel/pulls/42\\settings",
            "PUT /repos/openabdev/openab-sentinel/pulls/42;x=1/merge",
            "PUT /repos/-badowner/repo/pulls/42/merge",
            "PUT /repos/badowner-/repo/pulls/42/merge",
            "PUT /repos/owner/repo/pulls/42\nINJECT",
            "PUT /repos/owner/repo/pulls/42 extra"
        )
        for (raw in hostile) {
            assertNull("Must reject hostile raw_action: $raw", GitHubTargetLink.fromRawAction(raw))
        }
    }

    // MARK: - Strict URL allowlist validation

    @Test
    fun validatesCanonicalGitHubUrlsAndRejectsHostileSchemesOrMutations() {
        assertEquals(
            "https://github.com/openabdev/openab-sentinel/pull/461",
            GitHubTargetLink.validatedWebUrl("https://github.com/openabdev/openab-sentinel/pull/461")
        )
        assertEquals(
            "https://github.com/openabdev/openab-sentinel/issues/1875",
            GitHubTargetLink.validatedWebUrl("https://github.com/openabdev/openab-sentinel/issues/1875")
        )

        val rejected = listOf(
            null,
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "intent://github.com/openabdev/openab-sentinel/pull/461#Intent;scheme=https;end",
            "http://github.com/openabdev/openab-sentinel/pull/461",
            "https://evil.com/openabdev/openab-sentinel/pull/461",
            "https://github.com.evil.com/openabdev/openab-sentinel/pull/461",
            "https://user@github.com/openabdev/openab-sentinel/pull/461",
            "https://github.com:443/openabdev/openab-sentinel/pull/461",
            "https://github.com/openabdev/openab-sentinel/pull/461?foo=bar",
            "https://github.com/openabdev/openab-sentinel/pull/461#discussion",
            "https://github.com/openabdev/openab-sentinel/pull/461/",
            "https://github.com/openabdev/openab-sentinel/pull/461/files",
            "https://github.com/openabdev/openab-sentinel/pulls/461",
            "https://github.com/openabdev/openab-sentinel/issue/461",
            "https://github.com/openabdev/../pull/461",
            "https://github.com/openabdev/openab-sentinel/pull/461%23x",
            "https://github.com/openabdev/openab-sentinel/pull/0",
            "https://github.com/openabdev/openab-sentinel/pull/abc"
        )
        for (url in rejected) {
            assertNull("Must reject URL: $url", GitHubTargetLink.validatedWebUrl(url))
        }
    }

    // MARK: - Display text reference span extraction

    @Test
    fun extractsExactPrAndIssueReferenceRangesWithoutFalsePositives() {
        val prTarget = GitHubTargetLink.fromRawAction("PUT /repos/openabdev/openab-sentinel/pulls/461/merge")!!
        val zhPrText = "合併 PR #461"
        val zhPrRanges = GitHubTargetLink.findReferenceRanges(zhPrText, prTarget)
        assertEquals(listOf("PR #461"), zhPrRanges.map { zhPrText.substring(it) })

        val ownerRepoText = "Review openabdev/openab-sentinel#461 before merge"
        val ownerRepoRanges = GitHubTargetLink.findReferenceRanges(ownerRepoText, prTarget)
        assertEquals(listOf("openabdev/openab-sentinel#461"), ownerRepoRanges.map { ownerRepoText.substring(it) })

        val bareHashText = "Merge #461 (not #4610 or #46)"
        val bareHashRanges = GitHubTargetLink.findReferenceRanges(bareHashText, prTarget)
        assertEquals(listOf("#461"), bareHashRanges.map { bareHashText.substring(it) })

        val issueTarget = GitHubTargetLink.fromRawAction("POST /repos/openabdev/openab-sentinel/issues/1875/labels")!!
        val issueText = "改 issue #1875 label staging"
        val issueRanges = GitHubTargetLink.findReferenceRanges(issueText, issueTarget)
        assertEquals(listOf("issue #1875"), issueRanges.map { issueText.substring(it) })

        // Reaction ID #999 must NOT be linked to issue #1875
        val reactionText = "刪 issue #1875 reaction #999"
        val reactionRanges = GitHubTargetLink.findReferenceRanges(reactionText, issueTarget)
        assertEquals(listOf("issue #1875"), reactionRanges.map { reactionText.substring(it) })

        // Negative boundary cases: must NOT match
        val prNonMatches = listOf(
            "PRs#461",
            "##461",
            "PR #4610",
            "xopenabdev/openab-sentinel#461",
            "issue#461",
            "PR#461",
            "reaction #999"
        )
        for (text in prNonMatches) {
            assertEquals("Must not link '$text'", emptyList<IntRange>(), GitHubTargetLink.findReferenceRanges(text, prTarget))
        }
        assertEquals(emptyList<IntRange>(), GitHubTargetLink.findReferenceRanges("issues#1875", issueTarget))
    }

    // MARK: - GateEvent wiring & WebView navigation isolation

    @Test
    fun gateEventDerivesGitHubTargetLinkFromRawAction() {
        val event = GateEvent(
            id = "evt_469",
            caller = "agent",
            target = "openabdev/openab-sentinel",
            action = "合併 PR #461",
            title = "PR #461",
            reason = "Ship feature",
            expiry = "2099-01-01T00:00:00Z",
            rawAction = "PUT /repos/openabdev/openab-sentinel/pulls/461/merge"
        )
        assertEquals(
            "https://github.com/openabdev/openab-sentinel/pull/461",
            event.githubTargetLink?.url
        )
        assertEquals(
            "PUT /repos/openabdev/openab-sentinel/pulls/461/merge",
            event.toSpaJson().getString("raw_action")
        )
    }

    @Test
    fun webViewNavigationOpensValidatedGitHubExternallyWithoutTriggeringDecisions() {
        var decisionCalls = 0
        var openEventCalls = 0
        val delegate = object : SentinelBridgeDelegate {
            override fun onSignDecision(request: SignDecisionBridgeRequest) { decisionCalls++ }
            override fun onOpenEvent(request: OpenEventBridgeRequest) { openEventCalls++ }
            override fun onDismissExpired(request: DismissExpiredBridgeRequest) {}
            override fun onRejected(error: BridgeError, method: String) {}
        }
        // Bridge stays strictly 3 methods; link tap routes through WebView navigation policy, never bridge decisions.
        assertEquals(setOf("signDecision", "openEvent", "dismissExpired"), SentinelBridge.ALLOWED_METHODS)
        assertNotNull(SentinelBridge(delegate))

        val decision = WebViewOriginAllowlist.decideNavigation(
            url = "https://github.com/openabdev/openab-sentinel/pull/461",
            allowedPairedOrigin = "https://sentinel.example",
            hasUserGesture = true
        )
        assertEquals(
            WebViewNavigationDecision.OpenExternalGitHub("https://github.com/openabdev/openab-sentinel/pull/461"),
            decision
        )
        assertEquals(0, decisionCalls)
        assertEquals(0, openEventCalls)

        // Fail closed when hasUserGesture is false (e.g. programmatic redirect or deprecated String overload).
        assertEquals(
            WebViewNavigationDecision.Block,
            WebViewOriginAllowlist.decideNavigation(
                url = "https://github.com/openabdev/openab-sentinel/pull/461",
                allowedPairedOrigin = "https://sentinel.example",
                hasUserGesture = false
            )
        )
        assertEquals(
            WebViewNavigationDecision.Block,
            WebViewOriginAllowlist.decideNavigation(
                url = "https://github.com/openabdev/openab-sentinel/pull/461",
                allowedPairedOrigin = "https://sentinel.example"
            )
        )

        // Malicious links are strictly blocked even with hasUserGesture = true.
        assertEquals(
            WebViewNavigationDecision.Block,
            WebViewOriginAllowlist.decideNavigation("javascript:alert(1)", "https://sentinel.example", hasUserGesture = true)
        )
        assertEquals(
            WebViewNavigationDecision.Block,
            WebViewOriginAllowlist.decideNavigation("http://github.com/openabdev/openab-sentinel/pull/461", "https://sentinel.example", hasUserGesture = true)
        )
        assertEquals(
            WebViewNavigationDecision.Block,
            WebViewOriginAllowlist.decideNavigation("https://evil.com/openabdev/openab-sentinel/pull/461", "https://sentinel.example", hasUserGesture = true)
        )
        assertEquals(
            WebViewNavigationDecision.AllowInWebView,
            WebViewOriginAllowlist.decideNavigation(WebViewOriginAllowlist.PLACEHOLDER_ASSET_URL, null, hasUserGesture = false)
        )
    }

    @Test
    fun placeholderCardHtmlWiresLinkificationAndSwipeIsolation() {
        val html = File("src/main/assets/placeholder-card.html").readText()
        assertTrue(html.contains("function parseGitHubTargetLink(rawAction)"))
        assertTrue(html.contains("function isAllowedGitHubWebUrl(rawUrl)"))
        assertTrue(html.contains("function linkifyGitHubRef(rawText, target)"))
        assertTrue(html.contains("class=\"sg-gh-link\""))
        assertTrue(html.contains("target.closest('button, a')"))
        assertFalse(html.contains("target.closest('button')"))
        assertTrue(html.contains("container.querySelectorAll('a.sg-gh-link')"))
    }
}
