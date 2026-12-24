import Foundation

/// Response body for `POST /api/v1/decisions` (matches `libnearpush::types::DecisionOutcome`).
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

protocol GateDiscoveryAndDecisionClientProtocol {
    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig
    /// Submits a signed decision to `POST /api/v1/decisions`.
    /// Note: The frozen server authenticates this endpoint via trusted-peer identity and the
    /// ECDSA-P256-SHA256 signature on `SignedDecisionRequest`. It does not read an
    /// `Authorization: Bearer` header (bearer session auth is currently for feed/WS only).
    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse
}

/// Live HTTPS client for `#143` discovery (`GET /.well-known/sentinel-gate`)
/// and signed decision submission (`POST /api/v1/decisions`).
/// Shares `SentinelTransport` with `PairingClient` to enforce HTTPS, reject all 3xx redirects
/// (including with injected `URLSession` instances via a per-task delegate), strip query/fragment/
/// trailing slashes, and avoid leaking raw non-envelope error bodies.
final class GateDiscoveryAndDecisionClient: GateDiscoveryAndDecisionClientProtocol {
    private let session: URLSession
    private let redirectDelegate = RejectRedirectsDelegate()
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            self.session = SentinelTransport.makeEphemeralSession(delegate: redirectDelegate)
        }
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

    private func perform<T: Decodable>(
        _ request: URLRequest,
        expectedStatusCodes: ClosedRange<Int>
    ) async throws -> T {
        let data = try await SentinelTransport.performRequest(
            request,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: expectedStatusCodes,
            decoder: decoder
        )
        do {
            return try decoder.decode(T.self, from: data)
        } catch {
            throw PairingError.invalidResponse(error.localizedDescription)
        }
    }
}
