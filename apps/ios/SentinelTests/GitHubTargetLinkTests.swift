import JavaScriptCore
import SwiftUI
import WebKit
import XCTest
@testable import Sentinel

final class GitHubTargetLinkTests: XCTestCase {

    // MARK: - Parsing raw_action into canonical GitHub URLs

    func testParsesPullRequestMergePath() {
        let target = GitHubTargetLink.fromRawAction("PUT /repos/openabdev/openab-sentinel/pulls/461/merge")
        XCTAssertNotNil(target)
        XCTAssertEqual(target?.owner, "openabdev")
        XCTAssertEqual(target?.repo, "openab-sentinel")
        XCTAssertEqual(target?.kind, .pull)
        XCTAssertEqual(target?.number, 461)
        XCTAssertEqual(target?.url.absoluteString, "https://github.com/openabdev/openab-sentinel/pull/461")
    }

    func testParsesIssueLabelsAndCommentsPaths() {
        let labelTarget = GitHubTargetLink.fromRawAction("POST /repos/openabdev/openab-sentinel/issues/1875/labels")
        XCTAssertEqual(labelTarget?.kind, .issue)
        XCTAssertEqual(labelTarget?.number, 1875)
        XCTAssertEqual(labelTarget?.url.absoluteString, "https://github.com/openabdev/openab-sentinel/issues/1875")

        let patchTarget = GitHubTargetLink.fromRawAction("PATCH /repos/org-1/repo.name_2/issues/7")
        XCTAssertEqual(patchTarget?.url.absoluteString, "https://github.com/org-1/repo.name_2/issues/7")
    }

    func testParsesPrefixedAndBarePathsWithQueryOrFragment() {
        XCTAssertEqual(
            GitHubTargetLink.fromRawAction("POST /github/repos/org/repo/pulls/42/reviews?event=APPROVE")?.url.absoluteString,
            "https://github.com/org/repo/pull/42"
        )
        XCTAssertEqual(
            GitHubTargetLink.fromRawAction("POST /api/v3/repos/org/repo/issues/99/comments#frag")?.url.absoluteString,
            "https://github.com/org/repo/issues/99"
        )
        XCTAssertEqual(
            GitHubTargetLink.fromRawAction("/repos/org/repo/pulls/12")?.url.absoluteString,
            "https://github.com/org/repo/pull/12"
        )
    }

    func testReturnsNilForNonPrOrNonIssueRequests() {
        let nonTargets: [String?] = [
            nil,
            "",
            "   ",
            "POST /repos/openabdev/openab-sentinel/issues",
            "POST /repos/openabdev/openab-sentinel/pulls",
            "PUT /repos/openabdev/openab-sentinel/contents/README.md",
            "POST /graphql",
            "DELETE /repos/openabdev/openab-sentinel/git/refs/heads/feat",
            "pull_request.merge"
        ]
        for raw in nonTargets {
            XCTAssertNil(GitHubTargetLink.fromRawAction(raw), "Expected nil for \(String(describing: raw))")
        }
    }

    func testRejectsMalformedNonNumericAndTraversalRawActions() {
        let hostile = [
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
        ]
        for raw in hostile {
            XCTAssertNil(GitHubTargetLink.fromRawAction(raw), "Must reject hostile raw_action: \(raw)")
        }
    }

    // MARK: - Strict URL allowlist validation

    func testValidatesCanonicalGitHubUrlsAndRejectsHostileUrls() {
        XCTAssertEqual(
            GitHubTargetLink.validatedWebUrl("https://github.com/openabdev/openab-sentinel/pull/461")?.absoluteString,
            "https://github.com/openabdev/openab-sentinel/pull/461"
        )
        XCTAssertEqual(
            GitHubTargetLink.validatedWebUrl("https://github.com/openabdev/openab-sentinel/issues/1875")?.absoluteString,
            "https://github.com/openabdev/openab-sentinel/issues/1875"
        )

        let rejected: [String?] = [
            nil,
            "",
            "javascript:alert(1)",
            "file:///etc/passwd",
            "data:text/html,<script>alert(1)</script>",
            "tel:+1234567890",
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
        ]
        for url in rejected {
            XCTAssertNil(GitHubTargetLink.validatedWebUrl(url), "Must reject URL: \(String(describing: url))")
        }
    }

    // MARK: - Reference span extraction & AttributedString

    func testExtractsExactPrAndIssueReferenceRangesAndBuildsAttributedLinks() throws {
        let prTarget = try XCTUnwrap(GitHubTargetLink.fromRawAction("PUT /repos/openabdev/openab-sentinel/pulls/461/merge"))
        let zhText = "合併 PR #461"
        let zhRanges = GitHubTargetLink.findReferenceRanges(in: zhText, target: prTarget)
        XCTAssertEqual(zhRanges.map { String(zhText[$0]) }, ["PR #461"])

        let attr = GitHubTargetLink.attributedString(for: zhText, target: prTarget, linkColor: .blue)
        XCTAssertEqual(String(attr.characters), zhText)
        let linkedRuns = attr.runs.filter { $0.link != nil }
        XCTAssertEqual(linkedRuns.count, 1)
        XCTAssertEqual(linkedRuns.first?.link, prTarget.url)

        let ownerRepoText = "Review openabdev/openab-sentinel#461 before merge"
        XCTAssertEqual(
            GitHubTargetLink.findReferenceRanges(in: ownerRepoText, target: prTarget).map { String(ownerRepoText[$0]) },
            ["openabdev/openab-sentinel#461"]
        )

        let bareHashText = "Merge #461 (not #4610 or #46)"
        XCTAssertEqual(
            GitHubTargetLink.findReferenceRanges(in: bareHashText, target: prTarget).map { String(bareHashText[$0]) },
            ["#461"]
        )

        let issueTarget = try XCTUnwrap(GitHubTargetLink.fromRawAction("POST /repos/openabdev/openab-sentinel/issues/1875/labels"))
        let reactionText = "刪 issue #1875 reaction #999"
        XCTAssertEqual(
            GitHubTargetLink.findReferenceRanges(in: reactionText, target: issueTarget).map { String(reactionText[$0]) },
            ["issue #1875"]
        )

        // Negative boundary cases: must NOT match
        let prNonMatches = [
            "PRs#461",
            "##461",
            "PR #4610",
            "xopenabdev/openab-sentinel#461",
            "issue#461",
            "PR#461",
            "reaction #999"
        ]
        for text in prNonMatches {
            XCTAssertTrue(
                GitHubTargetLink.findReferenceRanges(in: text, target: prTarget).isEmpty,
                "Must not link '\(text)'"
            )
        }
        XCTAssertTrue(GitHubTargetLink.findReferenceRanges(in: "issues#1875", target: issueTarget).isEmpty)
    }

    // MARK: - GateEvent decoding & SpaGateEvent forwarding

    func testGateEventDecodesRawActionAndForwardsToSpaJson() throws {
        let json = """
        {
          "id": "evt_469",
          "cursor": 10,
          "caller": "agent",
          "target": "openabdev/openab-sentinel",
          "action": "合併 PR #461",
          "title": "PR #461",
          "reason": "Ship feature",
          "risk": "none",
          "expiry": "2099-01-01T00:00:00Z",
          "status": "pending",
          "raw_action": "PUT /repos/openabdev/openab-sentinel/pulls/461/merge"
        }
        """
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let event = try decoder.decode(GateEvent.self, from: Data(json.utf8))
        XCTAssertEqual(event.rawAction, "PUT /repos/openabdev/openab-sentinel/pulls/461/merge")
        XCTAssertEqual(event.githubTargetLink?.url.absoluteString, "https://github.com/openabdev/openab-sentinel/pull/461")

        let js = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [event]))
        XCTAssertTrue(js.contains("\"raw_action\":\"PUT \\/repos\\/openabdev\\/openab-sentinel\\/pulls\\/461\\/merge\"") || js.contains("PUT /repos/openabdev/openab-sentinel/pulls/461/merge"))
    }

    // MARK: - WebView link tap opens system browser WITHOUT triggering swipe/decisions

    func testWebViewLinkTapOpensExternalBrowserWithoutMutatingDecisions() {
        var openedURLs: [URL] = []
        var signDecisionCount = 0
        var openEventCount = 0

        let exp = expectation(description: "External browser callback fired")
        let coordinator = SentinelWebView.Coordinator(
            onSignDecision: { _ in signDecisionCount += 1 },
            onOpenEvent: { _ in openEventCount += 1 },
            onDismissExpired: { _ in },
            onRejectMessage: { _, _ in },
            onOpenExternalURL: { url in
                openedURLs.append(url)
                exp.fulfill()
            }
        )

        let prURL = URL(string: "https://github.com/openabdev/openab-sentinel/pull/461")!
        let policy = coordinator.handleNavigation(url: prURL, navigationType: .linkActivated)
        XCTAssertEqual(policy, .cancel, "Link tap must not navigate WebView away from cards")

        wait(for: [exp], timeout: 2.0)
        XCTAssertEqual(openedURLs, [prURL])
        XCTAssertEqual(signDecisionCount, 0)
        XCTAssertEqual(openEventCount, 0)

        // Malicious or non-GitHub links are strictly blocked.
        let evilPolicy = coordinator.handleNavigation(url: URL(string: "javascript:alert(1)"), navigationType: .linkActivated)
        XCTAssertEqual(evilPolicy, .cancel)
        let httpPolicy = coordinator.handleNavigation(url: URL(string: "http://github.com/openabdev/openab-sentinel/pull/461"), navigationType: .linkActivated)
        XCTAssertEqual(httpPolicy, .cancel)
        let otherPolicy = coordinator.handleNavigation(url: URL(string: "https://evil.com/openabdev/openab-sentinel/pull/461"), navigationType: .linkActivated)
        XCTAssertEqual(otherPolicy, .cancel)

        // Valid GitHub URL without .linkActivated user gesture must fail closed (.block).
        XCTAssertEqual(
            SentinelWebViewNavigationPolicy.decide(url: prURL, navigationType: .other),
            .block
        )

        // Exact bundled placeholder-card.html file URL is allowed to load.
        let bundledURL = Bundle.main.url(forResource: "placeholder-card", withExtension: "html")
        XCTAssertNotNil(bundledURL)
        XCTAssertEqual(
            SentinelWebViewNavigationPolicy.decide(url: bundledURL, navigationType: .other),
            .allowInWebView
        )

        // Arbitrary local file sharing the same basename MUST be blocked (pinned to exact bundle URL).
        let spoofedLocalURL = URL(fileURLWithPath: "/tmp/placeholder-card.html")
        XCTAssertEqual(
            SentinelWebViewNavigationPolicy.decide(url: spoofedLocalURL, navigationType: .other),
            .block
        )

        // Remote paired origins are intentionally blocked on iOS (bundled-only WKWebView policy).
        let remoteOrigin = URL(string: "https://sentinel.example/")!
        XCTAssertEqual(
            SentinelWebViewNavigationPolicy.decide(url: remoteOrigin, navigationType: .other),
            .block
        )
    }

    func testPlaceholderCardHtmlExecutesLinkifyGitHubRefInJavaScriptCore() throws {
        let url = try XCTUnwrap(Bundle.main.url(forResource: "placeholder-card", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)

        let scriptStart = try XCTUnwrap(html.range(of: "<script>", options: .backwards))
        let scriptEnd = try XCTUnwrap(html.range(of: "</script>", options: .backwards))
        let script = String(html[scriptStart.upperBound..<scriptEnd.lowerBound])

        let escStart = try XCTUnwrap(script.range(of: "function escapeHtml("))
        let escEnd = try XCTUnwrap(script.range(of: "function ", range: escStart.upperBound..<script.endIndex))
        let escapeHtmlSrc = String(script[escStart.lowerBound..<escEnd.lowerBound])

        let ghStart = try XCTUnwrap(script.range(of: "const GH_HTTP_METHOD_RE ="))
        let ghEnd = try XCTUnwrap(script.range(of: "function swipeDirectionMap()", range: ghStart.upperBound..<script.endIndex))
        let ghHelpersSrc = String(script[ghStart.lowerBound..<ghEnd.lowerBound])

        let ctx = try XCTUnwrap(JSContext())
        var jsException: String?
        ctx.exceptionHandler = { _, exc in jsException = exc?.toString() }
        ctx.evaluateScript(escapeHtmlSrc + "\n" + ghHelpersSrc)
        XCTAssertNil(jsException, "JS helper evaluation failed: \(jsException ?? "")")

        let parseFn = try XCTUnwrap(ctx.objectForKeyedSubscript("parseGitHubTargetLink"))
        let linkifyFn = try XCTUnwrap(ctx.objectForKeyedSubscript("linkifyGitHubRef"))

        let prTarget = try XCTUnwrap(parseFn.call(withArguments: ["PUT /repos/openabdev/openab-sentinel/pulls/461/merge"]))
        XCTAssertEqual(
            linkifyFn.call(withArguments: ["合併 PR #461", prTarget])?.toString(),
            "合併 <a class=\"sg-gh-link\" href=\"https://github.com/openabdev/openab-sentinel/pull/461\" rel=\"noopener noreferrer\">PR #461</a>"
        )

        let issueTarget = try XCTUnwrap(parseFn.call(withArguments: ["POST /repos/openabdev/openab-sentinel/issues/1875/labels"]))
        XCTAssertEqual(
            linkifyFn.call(withArguments: ["改 issue #1875 label staging", issueTarget])?.toString(),
            "改 <a class=\"sg-gh-link\" href=\"https://github.com/openabdev/openab-sentinel/issues/1875\" rel=\"noopener noreferrer\">issue #1875</a> label staging"
        )
        XCTAssertEqual(
            linkifyFn.call(withArguments: ["刪 issue #1875 reaction #999", issueTarget])?.toString(),
            "刪 <a class=\"sg-gh-link\" href=\"https://github.com/openabdev/openab-sentinel/issues/1875\" rel=\"noopener noreferrer\">issue #1875</a> reaction #999"
        )

        for nonMatch in ["PRs#461", "##461", "PR #4610", "xopenabdev/openab-sentinel#461", "issue#461", "reaction #999"] {
            XCTAssertEqual(
                linkifyFn.call(withArguments: [nonMatch, prTarget])?.toString(),
                nonMatch,
                "JS linkifyGitHubRef must not link '\(nonMatch)'"
            )
        }
        XCTAssertEqual(
            linkifyFn.call(withArguments: ["issues#1875", issueTarget])?.toString(),
            "issues#1875"
        )
        XCTAssertNil(jsException, "Unexpected JS exception: \(jsException ?? "")")
    }

    func testPlaceholderCardHtmlWiresLinkificationAndSwipeIsolation() throws {
        let url = try XCTUnwrap(Bundle.main.url(forResource: "placeholder-card", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)
        XCTAssertTrue(html.contains("function parseGitHubTargetLink(rawAction)"))
        XCTAssertTrue(html.contains("function isAllowedGitHubWebUrl(rawUrl)"))
        XCTAssertTrue(html.contains("function linkifyGitHubRef(rawText, target)"))
        XCTAssertTrue(html.contains("class=\"sg-gh-link\""))
        XCTAssertTrue(html.contains("target.closest('button, a')"))
        XCTAssertFalse(html.contains("target.closest('button')"))
        XCTAssertTrue(html.contains("container.querySelectorAll('a.sg-gh-link')"))
    }
}
