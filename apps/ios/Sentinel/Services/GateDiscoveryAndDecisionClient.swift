import Foundation

/// Response body for `GET /.well-known/sentinel-gate` (matches `libnearpush::types::WellKnownConfig`).
struct WellKnownGateConfig: Codable, Equatable {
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

/// Response body for `POST /api/v1/decisions` (matches `libnearpush::types::DecisionOutcome`).
struct DecisionOutcomeResponse: Codable, Equatable {
    let decisionId: String
    let eventId: String
    let decision: DecisionKind
    let status: String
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
    func discoverGate(endpointRaw: String) async throws -> WellKnownGateConfig
    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String,
        sessionToken: String?
    ) async throws -> DecisionOutcomeResponse
}

private final class NoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

/// Live HTTPS client for `#143` discovery (`GET /.well-known/sentinel-gate`)
/// and signed decision submission (`POST /api/v1/decisions`).
/// Refuses non-HTTPS schemes and all 3xx redirects.
final class GateDiscoveryAndDecisionClient: GateDiscoveryAndDecisionClientProtocol {
    private let session: URLSession
    private let decoder = JSONDecoder()
    private let encoder = JSONEncoder()

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            let config = URLSessionConfiguration.ephemeral
            config.httpShouldSetCookies = false
            config.httpCookieAcceptPolicy = .never
            config.requestCachePolicy = .reloadIgnoringLocalCacheData
            config.timeoutIntervalForRequest = 15
            config.timeoutIntervalForResource = 20
            self.session = URLSession(configuration: config, delegate: NoRedirectDelegate(), delegateQueue: nil)
        }
    }

    static func validateBaseURL(_ raw: String) throws -> URL {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let host = components.host, !host.isEmpty else {
            throw PairingError.invalidEndpoint(raw)
        }
        let scheme = (components.scheme ?? "").lowercased()
        guard scheme == "https" else {
            throw PairingError.insecureScheme(scheme.isEmpty ? "none" : scheme)
        }
        guard let url = components.url else {
            throw PairingError.invalidEndpoint(raw)
        }
        return url
    }

    func discoverGate(endpointRaw: String) async throws -> WellKnownGateConfig {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent(".well-known/sentinel-gate")
        var req = URLRequest(url: url)
        req.httpMethod = "GET"
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        return try await perform(req, expectedStatuses: [200])
    }

    func submitDecision(
        _ payload: SignedDecisionRequest,
        endpointRaw: String,
        sessionToken: String? = nil
    ) async throws -> DecisionOutcomeResponse {
        let baseURL = try Self.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/decisions")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let token = sessionToken?.trimmingCharacters(in: .whitespacesAndNewlines), !token.isEmpty {
            req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try encoder.encode(payload)
        return try await perform(req, expectedStatuses: [200, 201])
    }

    private func perform<T: Decodable>(_ request: URLRequest, expectedStatuses: Set<Int>) async throws -> T {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request)
        } catch {
            throw PairingError.transportError(error.localizedDescription)
        }
        guard let http = response as? HTTPURLResponse else {
            throw PairingError.invalidResponse("Non-HTTP response")
        }
        if (300..<400).contains(http.statusCode) {
            throw PairingError.redirectRejected(
                statusCode: http.statusCode,
                location: http.value(forHTTPHeaderField: "Location")
            )
        }
        guard expectedStatuses.contains(http.statusCode) else {
            if let env = try? decoder.decode(GateErrorEnvelope.self, from: data) {
                throw PairingError.httpError(
                    statusCode: http.statusCode,
                    code: env.error.code,
                    message: env.error.message
                )
            }
            let rawMsg = String(data: data, encoding: .utf8) ?? "Unexpected status"
            throw PairingError.httpError(statusCode: http.statusCode, code: nil, message: rawMsg)
        }
        do {
            return try decoder.decode(T.self, from: data)
        } catch {
            throw PairingError.invalidResponse(error.localizedDescription)
        }
    }
}
