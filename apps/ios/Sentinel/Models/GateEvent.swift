import Foundation

/// A single labeled plain-text field in a server-decoded request payload (`#272`).
/// Strictly display-only; never enters policy, risk, or pattern-scan decisions.
struct PayloadField: Codable, Equatable, Hashable {
    let label: String
    let value: String
}

/// Server-decoded plain-text request payload attached to a `GateEvent` (`#272`).
/// Shared source of truth so Android and iOS render the exact same content.
struct DecodedPayload: Codable, Equatable {
    static let untrustedSectionHeading = "請求內容（未信任輸入）"
    static let maxPreviewChars = 120

    let kind: String
    let preview: String?
    let fields: [PayloadField]
    let truncated: Bool

    /// Minimal WebView SPA preview DTO (`#274` R1 B11 F3).
    /// Intentionally omits `fields` so full caller-supplied body never enters the JS context.
    struct SpaPreview: Encodable, Equatable {
        let kind: String
        let preview: String?
        let truncated: Bool

        enum CodingKeys: String, CodingKey {
            case kind
            case preview
            case truncated
        }

        func encode(to encoder: Encoder) throws {
            var container = encoder.container(keyedBy: CodingKeys.self)
            try container.encode(kind, forKey: .kind)
            if let preview, !preview.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                try container.encode(preview, forKey: .preview)
            }
            if truncated {
                try container.encode(true, forKey: .truncated)
            }
        }
    }

    var spaPreview: SpaPreview {
        SpaPreview(kind: kind, preview: preview, truncated: truncated)
    }

    /// Prefixes every line with a quote bar (`│ `) so untrusted caller text cannot visually
    /// spoof system headings, scan rows, truncation notices, or status labels.
    static func quoteLinesForDisplay(_ value: String) -> String {
        value
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .components(separatedBy: "\n")
            .map { "│ \($0)" }
            .joined(separator: "\n")
    }

    init(
        kind: String,
        preview: String? = nil,
        fields: [PayloadField] = [],
        truncated: Bool = false
    ) {
        self.kind = kind
        self.preview = preview
        self.fields = fields
        self.truncated = truncated
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        guard let rawKind = try? container.decodeIfPresent(String.self, forKey: .kind) else {
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: container,
                debugDescription: "DecodedPayload requires a non-empty kind string"
            )
        }
        let kind = rawKind.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !kind.isEmpty else {
            throw DecodingError.dataCorruptedError(
                forKey: .kind,
                in: container,
                debugDescription: "DecodedPayload requires a non-empty kind string"
            )
        }
        self.kind = kind
        if let rawPreview = try? container.decodeIfPresent(String.self, forKey: .preview) {
            let trimmed = rawPreview.trimmingCharacters(in: .whitespacesAndNewlines)
            self.preview = trimmed.isEmpty ? nil : rawPreview
        } else {
            self.preview = nil
        }
        if var fieldsContainer = try? container.nestedUnkeyedContainer(forKey: .fields) {
            var parsed: [PayloadField] = []
            while !fieldsContainer.isAtEnd {
                let beforeIndex = fieldsContainer.currentIndex
                if let entry = try? fieldsContainer.decode(LossyPayloadField.self) {
                    if let field = entry.field {
                        parsed.append(field)
                    }
                } else if fieldsContainer.currentIndex == beforeIndex {
                    // Only advance when decode(LossyPayloadField) threw without advancing the index.
                    _ = try? fieldsContainer.decode(IgnoredJSONValue.self)
                }
            }
            self.fields = parsed
        } else {
            self.fields = []
        }
        self.truncated = (try? container.decodeIfPresent(Bool.self, forKey: .truncated)) ?? false
    }

    private struct LossyPayloadField: Decodable {
        let field: PayloadField?

        enum CodingKeys: String, CodingKey {
            case label
            case value
        }

        init(from decoder: Decoder) throws {
            let container = try decoder.container(keyedBy: CodingKeys.self)
            guard let rawLabel = try? container.decodeIfPresent(String.self, forKey: .label),
                  let value = try? container.decodeIfPresent(String.self, forKey: .value) else {
                self.field = nil
                return
            }
            let label = rawLabel.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !label.isEmpty, !value.isEmpty else {
                self.field = nil
                return
            }
            self.field = PayloadField(label: label, value: value)
        }
    }

    private struct IgnoredJSONValue: Decodable {
        init(from decoder: Decoder) throws {
            if var unkeyed = try? decoder.unkeyedContainer() {
                while !unkeyed.isAtEnd {
                    _ = try? unkeyed.decode(IgnoredJSONValue.self)
                }
            } else if let keyed = try? decoder.container(keyedBy: DynamicCodingKey.self) {
                for key in keyed.allKeys {
                    _ = try? keyed.decode(IgnoredJSONValue.self, forKey: key)
                }
            } else {
                let single = try decoder.singleValueContainer()
                if single.decodeNil() { return }
                if (try? single.decode(Bool.self)) != nil { return }
                if (try? single.decode(Double.self)) != nil { return }
                if (try? single.decode(String.self)) != nil { return }
            }
        }
    }

    private struct DynamicCodingKey: CodingKey {
        var stringValue: String
        var intValue: Int?

        init?(stringValue: String) {
            self.stringValue = stringValue
            self.intValue = nil
        }

        init?(intValue: Int) {
            self.stringValue = "\(intValue)"
            self.intValue = intValue
        }
    }

    /// Single-line preview for the card face when non-empty and distinct from `existingTitle`.
    func cardPreviewLine(existingTitle: String) -> String? {
        guard let raw = preview else { return nil }
        let collapsed = raw
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        guard !collapsed.isEmpty else { return nil }
        guard collapsed != existingTitle.trimmingCharacters(in: .whitespacesAndNewlines) else {
            return nil
        }
        return Self.truncatePlainText(collapsed, maxChars: Self.maxPreviewChars)
    }

    /// Truncate on Unicode grapheme/character boundaries with `…`.
    static func truncatePlainText(_ value: String, maxChars: Int) -> String {
        guard value.count > maxChars else { return value }
        let prefix = String(value.prefix(maxChars))
            .trimmingCharacters(in: .whitespacesAndNewlines)
        return prefix + "…"
    }

    enum CodingKeys: String, CodingKey {
        case kind
        case preview
        case fields
        case truncated
    }
}

/// Structured Gate Event schema matching openabdev/openab-sentinel#126 and frozen #135 contract.
/// Policy engine and pattern scanner operate strictly on this structured model;
/// presentation (SPA via `sentinel-gate-core`) only renders it according to `ThemeID`.
/// Origin of a `GateEvent` (#414, matching Android `EventSource` in #389).
/// Always `.live` when decoded from JSON; never encoded on the wire.
enum EventSource: Equatable {
    case live
    case localSimulated
}

struct GateEvent: Codable, Equatable, Identifiable {
    let id: String
    let cursor: Int64
    let caller: String
    let target: String
    let action: String
    let title: String
    let reason: String
    let bodyRef: String?
    let scan: ScanSummary
    let risk: RiskLevel
    let expiry: Date
    let status: EventStatus
    let visibility: String?
    let rawAction: String?
    let payload: DecodedPayload?
    let autopilotDeadlineAt: Date?
    let tierSource: String?
    let githubLogin: String?
    let source: EventSource

    var isLocalSimulated: Bool {
        source == .localSimulated
    }

    var githubTargetLink: GitHubTargetLink? {
        GitHubTargetLink.fromRawAction(rawAction)
    }

    init(
        id: String,
        cursor: Int64 = 0,
        caller: String,
        target: String,
        action: String,
        title: String,
        reason: String,
        bodyRef: String?,
        scan: ScanSummary,
        risk: RiskLevel,
        expiry: Date,
        status: EventStatus = .pending,
        visibility: String? = nil,
        rawAction: String? = nil,
        payload: DecodedPayload? = nil,
        autopilotDeadlineAt: Date? = nil,
        tierSource: String? = nil,
        githubLogin: String? = nil,
        source: EventSource = .live
    ) {
        self.id = id
        self.cursor = cursor
        self.caller = caller
        self.target = target
        self.action = action
        self.title = title
        self.reason = reason
        self.bodyRef = bodyRef
        self.scan = scan
        self.risk = risk
        self.expiry = expiry
        self.status = status
        self.visibility = visibility
        self.rawAction = rawAction
        self.payload = payload
        self.autopilotDeadlineAt = autopilotDeadlineAt
        self.tierSource = tierSource
        self.githubLogin = githubLogin
        self.source = source
    }

    /// Display label for repo visibility, returning `nil` when unknown (never defaults to public).
    var visibilityDisplayLabel: String? {
        guard let raw = visibility?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty else {
            return nil
        }
        switch raw {
        case "private", "私人 repo":
            return "私人 repo"
        case "public", "公開 repo":
            return "公開 repo"
        default:
            return nil
        }
    }

    static var expiredMessage: String {
        L10n.t("detail_expired_banner", .default)
    }
    static let expiredLabel = "已過期"
    static let expiredRetentionInterval: TimeInterval = 24 * 60 * 60
    static let maxRetainedExpiredCards: Int = 20

    /// Returns a copy of this event marked with `.expired` status for inert grey display (#304).
    func markedExpired() -> GateEvent {
        GateEvent(
            id: id,
            cursor: cursor,
            caller: caller,
            target: target,
            action: action,
            title: title,
            reason: reason,
            bodyRef: bodyRef,
            scan: scan,
            risk: risk,
            expiry: expiry,
            status: .expired,
            visibility: visibility,
            rawAction: rawAction,
            payload: payload,
            autopilotDeadlineAt: autopilotDeadlineAt,
            tierSource: tierSource,
            githubLogin: githubLogin,
            source: source
        )
    }

    /// Returns `true` when this hold card has expired by explicit status or elapsed `expiry` TTL.
    func isExpired(at now: Date = Date()) -> Bool {
        status == .expired || expiry <= now
    }

    /// Remaining Autopilot pending-window seconds anchored strictly to the server-provided
    /// `autopilotDeadlineAt` (never negative), or `nil` when not `pending` or absent/invalid.
    func autopilotRemainingSeconds(at now: Date = Date()) -> Int? {
        guard status == .pending, risk == .none, let deadline = autopilotDeadlineAt else { return nil }
        let diff = deadline.timeIntervalSince(now)
        if diff <= 0 { return 0 }
        return Int(ceil(diff))
    }

    /// `true` when the agent did not provide a reason (empty, blank, or sentinel placeholder).
    var isReasonMissing: Bool {
        let trimmed = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty || trimmed == "未提供理由"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try container.decode(String.self, forKey: .id)
        self.cursor = try container.decodeIfPresent(Int64.self, forKey: .cursor) ?? 0
        self.caller = try container.decode(String.self, forKey: .caller)
        self.target = try container.decode(String.self, forKey: .target)
        self.action = try container.decode(String.self, forKey: .action)
        self.title = try container.decode(String.self, forKey: .title)
        self.reason = try container.decode(String.self, forKey: .reason)
        self.bodyRef = try container.decodeIfPresent(String.self, forKey: .bodyRef)
        self.scan = try container.decodeIfPresent(ScanSummary.self, forKey: .scan) ?? ScanSummary()
        if let rawRisk = try container.decodeIfPresent(String.self, forKey: .risk) {
            let normalized = rawRisk.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if normalized.isEmpty {
                self.risk = .none
            } else {
                // Fail-closed: unknown non-empty risk strings lock the card and require Face ID.
                self.risk = RiskLevel(rawValue: normalized) ?? .red
            }
        } else {
            self.risk = .none
        }
        self.expiry = try container.decode(Date.self, forKey: .expiry)
        if let rawStatus = try container.decodeIfPresent(String.self, forKey: .status) {
            self.status = EventStatus(rawValue: rawStatus.lowercased()) ?? .unknown
        } else {
            self.status = .pending
        }
        self.visibility = try container.decodeIfPresent(String.self, forKey: .visibility)
        if let rawActionStr = try? container.decodeIfPresent(String.self, forKey: .rawAction) {
            let trimmed = rawActionStr.trimmingCharacters(in: .whitespacesAndNewlines)
            self.rawAction = trimmed.isEmpty ? nil : trimmed
        } else {
            self.rawAction = nil
        }
        // Lenient decoding matching Android (#283): a malformed payload degrades to nil
        // instead of failing the entire GateEvent decode.
        self.payload = try? container.decodeIfPresent(DecodedPayload.self, forKey: .payload)
        // Lenient decoding for optional server-provided Autopilot pending-window deadline (#308).
        self.autopilotDeadlineAt = try? container.decodeIfPresent(Date.self, forKey: .autopilotDeadlineAt)
        // Lenient decoding for optional canonical tier source layer (#516).
        if let rawTierSource = try? container.decodeIfPresent(String.self, forKey: .tierSource) {
            let trimmed = rawTierSource.trimmingCharacters(in: .whitespacesAndNewlines)
            self.tierSource = trimmed.isEmpty ? nil : trimmed
        } else {
            self.tierSource = nil
        }
        // Lenient decoding for optional authenticated GitHub login (#537).
        if let rawGithubLogin = try? container.decodeIfPresent(String.self, forKey: .githubLogin) {
            let trimmed = rawGithubLogin.trimmingCharacters(in: .whitespacesAndNewlines)
            self.githubLogin = trimmed.isEmpty ? nil : trimmed
        } else {
            self.githubLogin = nil
        }
        self.source = .live
    }

    /// Pattern scan summary matching frozen #135 contract:
    /// `{ "hits": { "<category>": <count> }, "escalated": <bool> }`.
    /// Strictly `category -> count`, never raw matched values.
    struct ScanSummary: Codable, Equatable {
        let hits: [String: Int]
        let escalated: Bool

        init(hits: [String: Int] = [:], escalated: Bool = false) {
            self.hits = hits
            self.escalated = escalated
        }

        var isEmpty: Bool {
            hits.isEmpty
        }

        var sortedHits: [(category: String, count: Int)] {
            hits.sorted { $0.key < $1.key }.map { (category: $0.key, count: $0.value) }
        }

        /// Returns `true` only when at least one actual infrastructure pattern category matched (`#537`).
        var hasInfraHit: Bool {
            hits.contains { category, count in
                guard count > 0 else { return false }
                let normalized = category.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                return normalized == "infra"
                    || normalized.hasPrefix("infra_")
                    || normalized == "node_name"
                    || normalized == "internal_path"
                    || normalized == "ip"
                    || normalized == "storage_config"
            }
        }
    }

    enum RiskLevel: String, Codable, Equatable, CaseIterable {
        /// Green means "no known pattern hit", never "safe".
        case none = "none"
        /// Orange: infra identifiers (IPs, node names, internal paths, tailnet addresses).
        case orange = "orange"
        /// Red: credential hits or escalated orange density. Card is locked against swipe.
        case red = "red"

        var displayLabel: String {
            switch self {
            case .none: return "Low risk"
            case .orange: return "Medium risk"
            case .red: return "Locked (Red)"
            }
        }
    }

    enum CodingKeys: String, CodingKey {
        case id
        case cursor
        case caller
        case target
        case action
        case title
        case reason
        case bodyRef = "payload_ref"
        case scan
        case risk
        case expiry
        case status
        case visibility
        case rawAction = "raw_action"
        case payload
        case autopilotDeadlineAt = "autopilot_deadline_at"
        case tierSource = "tier_source"
        case githubLogin = "github_login"
    }
}

/// Allowed owner decisions for `signDecision(eventId, decision)` matching frozen #135 wire enum.
enum DecisionKind: String, Codable, Equatable, CaseIterable {
    case approve = "approve"
    case deny = "deny"
}

/// Lifecycle status of a `GateEvent` matching frozen `sentinel_gate_core::types::EventStatus`.
enum EventStatus: String, Codable, Equatable, CaseIterable {
    case pending
    case approved
    case denied
    case expired
    case superseded
    case unknown
}

/// Theme IDs owned by `sentinel-gate-core`; native shell only stores and forwards the ID.
enum ThemeID: String, Codable, Equatable, CaseIterable, Identifiable {
    case styleA = "style-a"
    case styleB = "style-b"
    case styleC = "style-c"
    case styleD = "style-d"

    static let `default`: ThemeID = .styleB

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .styleA: return "Style A — 標題領銜 (Title-first)"
        case .styleB: return "Style B — 動作領銜 (Action-first, Default)"
        case .styleC: return "Style C — Context-first"
        case .styleD: return "Style D — Compact"
        }
    }
}

/// User-configurable Face ID verification policy for decision signing (openabdev/openab-sentinel#130).
/// Risk tier comes from the existing deterministic pattern scan (`GateEvent.RiskLevel`):
/// - `.none` (no hits) = low
/// - `.orange` (infra hits) = medium
/// - `.red` (credential hits or escalated orange density) = high
/// Policy applies to `approve` decisions only; `deny` never requires Face ID.
enum FaceIDPolicy: String, Codable, Equatable, CaseIterable, Identifiable {
    case all
    case none
    case mediumAndHigh
    case highOnly

    static let `default`: FaceIDPolicy = .highOnly

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .all: return "全部決策都需要"
        case .none: return "全部都不需要"
        case .mediumAndHigh: return "只有中高風險才需要"
        case .highOnly: return "只有高風險才需要"
        }
    }

    var detailDescription: String {
        switch self {
        case .all:
            return "每一次核准（放行）都需要通過 Face ID 驗證後才簽署；駁回永遠免驗證。"
        case .none:
            return "核准（放行）時不要求 Face ID（仍保留登入解鎖與紅色卡片詳情頁鎖定規則）；駁回永遠免驗證。"
        case .mediumAndHigh:
            return "核准中風險（橘燈 infra）與高風險（紅燈 credential）需要 Face ID；低風險直接簽署；駁回永遠免驗證。"
        case .highOnly:
            return "預設：僅核准高風險（紅燈）需要 Face ID；中／低風險直接簽署；駁回永遠免驗證。"
        }
    }

    /// Returns whether Face ID owner-presence verification is required before signing an approve decision of the given risk tier.
    func requiresFaceID(for risk: GateEvent.RiskLevel) -> Bool {
        switch (self, risk) {
        case (.all, .none), (.all, .orange), (.all, .red):
            return true
        case (.none, .none), (.none, .orange), (.none, .red):
            return false
        case (.mediumAndHigh, .none):
            return false
        case (.mediumAndHigh, .orange), (.mediumAndHigh, .red):
            return true
        case (.highOnly, .none), (.highOnly, .orange):
            return false
        case (.highOnly, .red):
            return true
        }
    }
}

/// User-selectable connection mode.
/// iOS kills background WebSockets, so both modes rely on APNs wake in the background.
enum ConnectionMode: String, Codable, Equatable, CaseIterable, Identifiable {
    case apns
    case websocket

    static let `default`: ConnectionMode = .apns

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .apns: return "APNs Push (Default)"
        case .websocket: return "WebSocket (Foreground only)"
        }
    }

    var detailDescription: String {
        switch self {
        case .apns:
            return "No standing connection. Once APNs is enabled, it will wake the app with minimal action + target metadata, then the app will fetch full details."
        case .websocket:
            return "Follow-up: real-time cards while foregrounded and duplicate-push suppression while online. Once APNs is enabled, background will fall back to APNs because iOS suspends background WebSockets."
        }
    }
}

/// Response body for `GET /.well-known/sentinel-gate` matching frozen `sentinel_gate_core::types::WellKnownConfig`.
struct WellKnownConfig: Codable, Equatable {
    let protocolVersion: String
    let rpId: String
    let rpName: String
    let serverPublicKeyB64: String?
    let supportedModes: [String]
    let defaultTheme: String
    let authExtensions: [String]

    enum CodingKeys: String, CodingKey {
        case protocolVersion = "protocol_version"
        case rpId = "rp_id"
        case rpName = "rp_name"
        case serverPublicKeyB64 = "server_public_key_b64"
        case supportedModes = "supported_modes"
        case defaultTheme = "default_theme"
        case authExtensions = "auth_extensions"
    }
}

/// Per-endpoint Sentinel profile (self-hosted, no hardcoded endpoint).
struct SentinelProfile: Codable, Equatable, Identifiable {
    let endpoint: String
    var wellKnown: WellKnownConfig?
    var passkeyEnrolled: Bool
    var deviceKeyEnrolled: Bool
    var apnsTokenRegistered: Bool

    var id: String { endpoint }
}

/// Two-layer identity status displayed in SettingsView.
struct IdentityLayerStatus: Equatable {
    var deviceLayerTailnetConnected: Bool
    var deviceLayerEnrolledKey: Bool
    var ownerPresencePasskeyEnrolled: Bool
    var ownerPresenceFaceIDReady: Bool
}
