import Foundation

/// Response body for `POST /api/v1/decisions` (matches `sentinel_gate_core::types::DecisionOutcome`).
struct DecisionOutcomeResponse: Codable, Equatable {
    let decisionId: String
    let eventId: String
    let decision: DecisionKind
    let status: EventStatus
    let idempotentReplay: Bool
    let ownerPresenceVerified: Bool
    let resolvedAt: String

    enum CodingKeys: String, CodingKey {
        case decisionId = "decision_id"
        case eventId = "event_id"
        case decision
        case status
        case idempotentReplay = "idempotent_replay"
        case ownerPresenceVerified = "owner_presence_verified"
        case resolvedAt = "resolved_at"
    }
}

/// Snapshot payload returned by `GET /api/v1/events?status=pending` along with optional
/// server-authoritative cursor and sync metadata headers (`#198`, `#422`).
struct EventsSnapshot: Equatable {
    let events: [GateEvent]
    let latestCursor: Int64?
    let instanceId: String?
    let syncEpoch: String?
    let syncSeq: UInt64?
    let oldestRetainedSeq: UInt64?

    init(
        events: [GateEvent],
        latestCursor: Int64? = nil,
        instanceId: String? = nil,
        syncEpoch: String? = nil,
        syncSeq: UInt64? = nil,
        oldestRetainedSeq: UInt64? = nil
    ) {
        self.events = events
        self.latestCursor = latestCursor
        self.instanceId = instanceId
        self.syncEpoch = syncEpoch
        self.syncSeq = syncSeq
        self.oldestRetainedSeq = oldestRetainedSeq
    }
}

protocol GateDiscoveryAndDecisionClientProtocol {
    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig
    /// Fetches pending gate events from `GET /api/v1/events?status=pending`.
    /// Used by both foreground catch-up and silent APNs wake-up so the decision chain
    /// stays 100% identical across both entry points.
    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent]
    /// Fetches pending gate events together with optional `x-sentinel-latest-cursor` and
    /// `x-sentinel-instance-id` response headers (`#198`).
    func fetchPendingEventsSnapshot(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> EventsSnapshot
    /// Submits a signed decision to `POST /api/v1/decisions`.
    /// Note: The frozen server authenticates this endpoint via trusted-peer identity and the
    /// ECDSA-P256-SHA256 signature on `SignedDecisionRequest`. It does not read an
    /// `Authorization: Bearer` header (bearer session auth is currently for feed/WS only).
    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse
    func getAutopilotStatus(
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> AutopilotStatusResponse
    func setAutopilotMode(
        _ request: SignedAutopilotToggleRequest,
        endpointRaw: String
    ) async throws -> AutopilotStatusResponse
}

extension GateDiscoveryAndDecisionClientProtocol {
    func fetchPendingEventsSnapshot(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> EventsSnapshot {
        let events = try await fetchPendingEvents(
            endpointRaw: endpointRaw,
            bearerToken: bearerToken,
            locale: locale
        )
        return EventsSnapshot(events: events, latestCursor: nil, instanceId: nil)
    }

    func getAutopilotStatus(
        endpointRaw: String,
        bearerToken: String? = nil
    ) async throws -> AutopilotStatusResponse {
        throw PairingError.invalidResponse("autopilot not implemented")
    }

    func setAutopilotMode(
        _ request: SignedAutopilotToggleRequest,
        endpointRaw: String
    ) async throws -> AutopilotStatusResponse {
        throw PairingError.invalidResponse("autopilot not implemented")
    }
}

/// Global Autopilot mode exposed to paired Settings clients (`#296`).
enum AutopilotMode: String, Codable, Equatable {
    case off
    case green
    case orange

    var displayLabel: String {
        switch self {
        case .off: return "Off"
        case .green: return "Green"
        case .orange: return "Orange (Locked)"
        }
    }
}

/// Non-secret summary of a grant with `autopilot_tiers` enabled (`#296`).
struct AutopilotGrantScope: Codable, Equatable, Identifiable {
    let grantId: String
    let identity: String
    let route: String
    let methods: [String]
    let paths: [String]
    let tiers: [String]

    var id: String { grantId }

    enum CodingKeys: String, CodingKey {
        case grantId = "grant_id"
        case identity
        case route
        case methods
        case paths
        case tiers
    }
}

/// Response for `GET /api/v1/autopilot` and `POST /api/v1/autopilot` (`#296`).
struct AutopilotStatusResponse: Codable, Equatable {
    let mode: AutopilotMode
    let diskMode: AutopilotMode
    let overridden: Bool
    let pendingWindowSecs: UInt64
    let policyGeneration: UInt64
    let orangeLocked: Bool
    let activeScope: [AutopilotGrantScope]

    enum CodingKeys: String, CodingKey {
        case mode
        case diskMode = "disk_mode"
        case overridden
        case pendingWindowSecs = "pending_window_secs"
        case policyGeneration = "policy_generation"
        case orangeLocked = "orange_locked"
        case activeScope = "active_scope"
    }
}

/// Signed request body for `POST /api/v1/autopilot` (`#296`).
struct SignedAutopilotToggleRequest: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let keyId: String
    let changeId: String
    let mode: AutopilotMode
    let signedAt: String
    let signatureDerB64: String
    let ownerPresenceVerified: Bool

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case keyId = "key_id"
        case changeId = "change_id"
        case mode
        case signedAt = "signed_at"
        case signatureDerB64 = "signature_der_b64"
        case ownerPresenceVerified = "owner_presence_verified"
    }
}

/// Canonical preimage builder matching `crates/sentinel-gate-core/src/crypto.rs` (`sentinel-gate-autopilot-v1`).
enum AutopilotCanonicalPayload {
    static let domain = "sentinel-gate-autopilot-v1"

    static func buildPreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        changeId: String,
        mode: AutopilotMode,
        signedAt: String
    ) throws -> Data {
        let fields = [
            ("rp_id", rpId),
            ("device_id", deviceId),
            ("key_id", keyId),
            ("change_id", changeId),
            ("signed_at", signedAt),
        ]
        for (name, value) in fields {
            guard !value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
                  !value.contains("\n"),
                  !value.contains("\r") else {
                throw SigningError.invalidPreimageField(name)
            }
        }
        let text = "\(domain)\n\(rpId)\n\(deviceId)\n\(keyId)\n\(changeId)\n\(mode.rawValue)\n\(signedAt)\n"
        return Data(text.utf8)
    }
}

/// Live HTTPS client for `#143` discovery (`GET /.well-known/sentinel-gate`),
/// pending-card catch-up (`GET /api/v1/events?status=pending`),
/// and signed decision submission (`POST /api/v1/decisions`).
/// Shares `SentinelTransport` with `PairingClient` to enforce HTTPS, reject all 3xx redirects
/// (including with injected `URLSession` instances via a per-task delegate), strip query/fragment/
/// trailing slashes, and avoid leaking raw non-envelope error bodies.
final class GateDiscoveryAndDecisionClient: GateDiscoveryAndDecisionClientProtocol {
    static let latestCursorHeader = "x-sentinel-latest-cursor"
    static let instanceIdHeader = "x-sentinel-instance-id"
    static let syncEpochHeader = "x-sentinel-sync-epoch"
    static let syncSeqHeader = "x-sentinel-sync-seq"
    static let oldestRetainedSeqHeader = "x-sentinel-oldest-retained-seq"

    static func parseLatestCursorHeader(_ raw: String?) -> Int64? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = Int64(trimmed),
              value >= 0 else {
            return nil
        }
        return value
    }

    static func parseSyncSeqHeader(_ raw: String?) -> UInt64? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty,
              trimmed.allSatisfy({ $0.isASCII && $0.isNumber }),
              let value = UInt64(trimmed) else {
            return nil
        }
        return value
    }

    static func parseSyncEpochHeader(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }

    static func parseOldestRetainedSeqHeader(_ raw: String?) -> UInt64? {
        parseSyncSeqHeader(raw)
    }

    static func parseInstanceIdHeader(_ raw: String?) -> String? {
        guard let trimmed = raw?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return nil
        }
        return trimmed
    }
    private let session: URLSession
    private let redirectDelegate = RejectRedirectsDelegate()
    private let decoder: JSONDecoder
    private let encoder = JSONEncoder()

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            self.session = SentinelTransport.makeEphemeralSession(delegate: redirectDelegate)
        }
        self.decoder = Self.makeDecoder()
    }

    static func makeDecoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .custom { decoder in
            let container = try decoder.singleValueContainer()
            let raw = try container.decode(String.self)
            let fractional = ISO8601DateFormatter()
            fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
            if let date = fractional.date(from: raw) {
                return date
            }
            let standard = ISO8601DateFormatter()
            standard.formatOptions = [.withInternetDateTime]
            if let date = standard.date(from: raw) {
                return date
            }
            throw DecodingError.dataCorruptedError(
                in: container,
                debugDescription: "Invalid ISO-8601 date: \(raw)"
            )
        }
        return decoder
    }

    static func validateBaseURL(_ raw: String) throws -> URL {
        try SentinelTransport.validateBaseURL(raw)
    }

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent(".well-known/sentinel-gate")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        return try await perform(req, expectedStatusCodes: 200...200)
    }

    func fetchPendingEventsSnapshot(
        endpointRaw: String,
        bearerToken: String? = nil,
        locale: String? = nil
    ) async throws -> EventsSnapshot {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        var components = URLComponents(
            url: baseURL.appendingPathComponent("api/v1/events"),
            resolvingAgainstBaseURL: false
        )
        var queryItems = [URLQueryItem(name: "status", value: EventStatus.pending.rawValue)]
        if let loc = locale?.trimmingCharacters(in: .whitespacesAndNewlines), !loc.isEmpty {
            queryItems.append(URLQueryItem(name: "locale", value: loc))
        }
        components?.queryItems = queryItems
        guard let url = components?.url else {
            throw PairingError.invalidEndpoint(endpointRaw)
        }
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        let (events, http): ([GateEvent], HTTPURLResponse) = try await performWithResponse(
            req,
            expectedStatusCodes: 200...200
        )
        let latestCursor = Self.parseLatestCursorHeader(
            http.value(forHTTPHeaderField: Self.latestCursorHeader)
        )
        let instanceId = Self.parseInstanceIdHeader(
            http.value(forHTTPHeaderField: Self.instanceIdHeader)
        )
        let syncEpoch = Self.parseSyncEpochHeader(
            http.value(forHTTPHeaderField: Self.syncEpochHeader)
        )
        let syncSeq = Self.parseSyncSeqHeader(
            http.value(forHTTPHeaderField: Self.syncSeqHeader)
        )
        let oldestRetainedSeq = Self.parseOldestRetainedSeqHeader(
            http.value(forHTTPHeaderField: Self.oldestRetainedSeqHeader)
        )
        return EventsSnapshot(
            events: events,
            latestCursor: latestCursor,
            instanceId: instanceId,
            syncEpoch: syncEpoch,
            syncSeq: syncSeq,
            oldestRetainedSeq: oldestRetainedSeq
        )
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String? = nil,
        locale: String? = nil
    ) async throws -> [GateEvent] {
        try await fetchPendingEventsSnapshot(
            endpointRaw: endpointRaw,
            bearerToken: bearerToken,
            locale: locale
        ).events
    }

    /// Submits a signed decision to `POST /api/v1/decisions`.
    /// No `Authorization: Bearer` header is sent because the server authenticates this route
    /// via trusted-peer identity and the ASN.1 DER ECDSA-P256-SHA256 signature on the payload;
    /// bearer session tokens are currently only used for feed/WebSocket endpoints.
    func submitDecision(
        _ payload: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/decisions")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = try encoder.encode(payload)
        return try await perform(req, expectedStatusCodes: 200...201)
    }

    func getAutopilotStatus(
        endpointRaw: String,
        bearerToken: String? = nil
    ) async throws -> AutopilotStatusResponse {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/autopilot")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        return try await perform(req, expectedStatusCodes: 200...200)
    }

    func setAutopilotMode(
        _ payload: SignedAutopilotToggleRequest,
        endpointRaw: String
    ) async throws -> AutopilotStatusResponse {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/autopilot")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = try encoder.encode(payload)
        return try await perform(req, expectedStatusCodes: 200...200)
    }

    private func performWithResponse<T: Decodable>(
        _ request: URLRequest,
        expectedStatusCodes: ClosedRange<Int>
    ) async throws -> (T, HTTPURLResponse) {
        let (data, http) = try await SentinelTransport.performRequestWithResponse(
            request,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: expectedStatusCodes,
            decoder: decoder
        )
        do {
            return (try decoder.decode(T.self, from: data), http)
        } catch {
            throw PairingError.invalidResponse(error.localizedDescription)
        }
    }

    private func perform<T: Decodable>(
        _ request: URLRequest,
        expectedStatusCodes: ClosedRange<Int>
    ) async throws -> T {
        let (value, _): (T, HTTPURLResponse) = try await performWithResponse(
            request,
            expectedStatusCodes: expectedStatusCodes
        )
        return value
    }
}
