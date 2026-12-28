import Foundation
import SwiftUI

enum GitHubTargetKind: String, Equatable {
    case pull
    case issue

    var apiSegment: String {
        switch self {
        case .pull: return "pulls"
        case .issue: return "issues"
        }
    }

    var webSegment: String {
        switch self {
        case .pull: return "pull"
        case .issue: return "issues"
        }
    }
}

/// Canonical, strictly validated GitHub PR/issue target derived from a GateEvent request path (`#469`).
///
/// Security invariants:
/// - Only `https://github.com/{owner}/{repo}/pull/{n}` or `https://github.com/{owner}/{repo}/issues/{n}`.
/// - Strict allowlists on owner, repo, kind, and positive integer number.
/// - Rejects arbitrary schemes (`javascript:`, `file:`, `http:`, `data:`, `tel:`), userinfo,
///   custom ports, query/fragment, percent-encoding, backslashes, control characters, and `..` traversal.
struct GitHubTargetLink: Equatable {
    let owner: String
    let repo: String
    let kind: GitHubTargetKind
    let number: Int64
    let url: URL

    private static let httpMethodRegex = try! NSRegularExpression(pattern: "^[A-Z]+$")
    private static let ownerRegex = try! NSRegularExpression(pattern: "^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
    private static let repoRegex = try! NSRegularExpression(pattern: "^[A-Za-z0-9._-]{1,100}$")
    private static let numberRegex = try! NSRegularExpression(pattern: "^[1-9][0-9]{0,9}$")

    /// Derives a canonical `GitHubTargetLink` from a request `raw_action` string such as:
    /// - `PUT /repos/openabdev/openab-sentinel/pulls/461/merge`
    /// - `POST /repos/openabdev/openab-sentinel/issues/1875/labels`
    /// - `/github/repos/org/repo/pulls/42`
    /// - `/api/v3/repos/org/repo/issues/7`
    ///
    /// Returns `nil` for requests that do not target a numbered PR/issue or fail validation.
    static func fromRawAction(_ rawAction: String?) -> GitHubTargetLink? {
        guard let rawAction, !rawAction.isEmpty else { return nil }
        guard !containsControlChar(rawAction) else { return nil }
        let trimmed = rawAction.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }

        let tokens = trimmed.split(whereSeparator: { $0.isWhitespace }).map(String.init)
        let rawPath: String
        switch tokens.count {
        case 1:
            rawPath = tokens[0]
        case 2:
            guard fullMatch(httpMethodRegex, tokens[0]) else { return nil }
            rawPath = tokens[1]
        default:
            return nil
        }

        guard rawPath.hasPrefix("/") else { return nil }
        if rawPath.contains("\\") || rawPath.contains("%") || rawPath.contains("..") {
            return nil
        }

        let cleanPath = rawPath
            .components(separatedBy: "?").first?
            .components(separatedBy: "#").first ?? ""
        if cleanPath.contains(";") { return nil }

        let segments = cleanPath.split(separator: "/").map(String.init)
        if segments.contains(where: { $0 == "." || $0 == ".." }) { return nil }

        let offset: Int
        if segments.count >= 2 && segments[0] == "api" && segments[1] == "v3" {
            offset = 2
        } else if segments.count >= 1 && segments[0] == "github" {
            offset = 1
        } else {
            offset = 0
        }

        guard segments.count - offset >= 5 else { return nil }
        guard segments[offset] == "repos" else { return nil }

        let owner = segments[offset + 1]
        let repo = segments[offset + 2]
        let kindSeg = segments[offset + 3]
        let numSeg = segments[offset + 4]

        guard isValidOwner(owner), isValidRepo(repo) else { return nil }
        let kind: GitHubTargetKind
        switch kindSeg {
        case "pulls": kind = .pull
        case "issues": kind = .issue
        default: return nil
        }
        guard fullMatch(numberRegex, numSeg), let number = Int64(numSeg), number > 0 else {
            return nil
        }

        let canonical = "https://github.com/\(owner)/\(repo)/\(kind.webSegment)/\(number)"
        guard let url = validatedWebUrl(canonical) else { return nil }
        return GitHubTargetLink(
            owner: owner,
            repo: repo,
            kind: kind,
            number: number,
            url: url
        )
    }

    /// Strictly validates that `rawUrl` is a canonical GitHub PR or issue web URL:
    /// `https://github.com/{owner}/{repo}/pull/{n}` or `https://github.com/{owner}/{repo}/issues/{n}`.
    static func validatedWebUrl(_ rawUrl: String?) -> URL? {
        guard let rawUrl, !rawUrl.isEmpty else { return nil }
        let trimmed = rawUrl.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        if containsControlChar(trimmed)
            || trimmed.contains(where: { $0.isWhitespace })
            || trimmed.contains("\\")
            || trimmed.contains("%")
            || trimmed.contains("..") {
            return nil
        }

        guard let components = URLComponents(string: trimmed) else { return nil }
        guard components.scheme == "https" else { return nil }
        guard components.user == nil, components.password == nil else { return nil }
        guard components.port == nil else { return nil }
        guard components.query == nil, components.fragment == nil else { return nil }
        guard components.host?.lowercased() == "github.com" else { return nil }

        let path = components.percentEncodedPath
        guard path.hasPrefix("/"), !path.hasSuffix("/") else { return nil }
        let segments = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard segments.count == 4 else { return nil }

        let owner = segments[0]
        let repo = segments[1]
        let kindSeg = segments[2]
        let numSeg = segments[3]

        guard isValidOwner(owner), isValidRepo(repo) else { return nil }
        guard kindSeg == "pull" || kindSeg == "issues" else { return nil }
        guard fullMatch(numberRegex, numSeg), let number = Int64(numSeg), number > 0 else { return nil }

        let canonical = "https://github.com/\(owner)/\(repo)/\(kindSeg)/\(number)"
        guard canonical == trimmed else { return nil }
        return URL(string: canonical)
    }

    static func validatedWebUrl(_ url: URL?) -> URL? {
        guard let url else { return nil }
        return validatedWebUrl(url.absoluteString)
    }

    /// Finds non-overlapping ranges in `text` representing `target`'s PR/issue reference
    /// (e.g. `PR #461`, `issue #1875`, `owner/repo#461`, or `#461`), matching ONLY `target.number`.
    static func findReferenceRanges(in text: String, target: GitHubTargetLink) -> [Range<String.Index>] {
        guard !text.isEmpty else { return [] }
        let num = NSRegularExpression.escapedPattern(for: String(target.number))
        let owner = NSRegularExpression.escapedPattern(for: target.owner)
        let repo = NSRegularExpression.escapedPattern(for: target.repo)
        let pattern = "(?i)(?:(?<![A-Za-z0-9_./-])\(owner)/\(repo)#\(num)(?![0-9])|(?<![A-Za-z0-9_])(?:pull\\s+request|pr|issue)\\s*#\(num)(?![0-9])|(?<![A-Za-z0-9_#])#\(num)(?![0-9]))"
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let fullNSRange = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.matches(in: text, range: fullNSRange).compactMap { Range($0.range, in: text) }
    }

    /// Builds an `AttributedString` with tappable `.link` attributes applied ONLY to matched PR/issue reference spans.
    static func attributedString(
        for text: String,
        target: GitHubTargetLink?,
        linkColor: Color
    ) -> AttributedString {
        var result = AttributedString(text)
        guard let target, let validUrl = validatedWebUrl(target.url) else {
            return result
        }
        let ranges = findReferenceRanges(in: text, target: target)
        for range in ranges {
            guard let attrStart = AttributedString.Index(range.lowerBound, within: result),
                  let attrEnd = AttributedString.Index(range.upperBound, within: result) else {
                continue
            }
            let attrRange = attrStart..<attrEnd
            result[attrRange].link = validUrl
            result[attrRange].foregroundColor = linkColor
            result[attrRange].underlineStyle = .single
        }
        return result
    }

    private static func isValidOwner(_ owner: String) -> Bool {
        fullMatch(ownerRegex, owner)
    }

    private static func isValidRepo(_ repo: String) -> Bool {
        repo != "." && repo != ".." && !repo.contains("..") && fullMatch(repoRegex, repo)
    }

    private static func containsControlChar(_ value: String) -> Bool {
        value.unicodeScalars.contains { $0.value < 0x20 || $0.value == 0x7F }
    }

    private static func fullMatch(_ regex: NSRegularExpression, _ value: String) -> Bool {
        let range = NSRange(value.startIndex..<value.endIndex, in: value)
        guard let match = regex.firstMatch(in: value, range: range) else { return false }
        return match.range == range
    }
}
