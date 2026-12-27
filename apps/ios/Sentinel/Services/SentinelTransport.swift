import Foundation

/// Refuses all HTTP 3xx redirects so signed payloads and pairing proofs are never forwarded
/// to a downgraded scheme or alternate origin.
final class RejectRedirectsDelegate: NSObject, URLSessionTaskDelegate {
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

/// Shared fail-closed HTTPS transport helpers used by `PairingClient` and
/// `GateDiscoveryAndDecisionClient` so both clients enforce the exact same security boundary.
enum SentinelTransport {
    /// Client WebSocket ping interval (seconds). Must stay shorter than the server
    /// `WS_PING_INTERVAL` (30s) and `WS_IDLE_TIMEOUT` (90s) so idle links stay fresh
    /// and dead peers are detected promptly.
    static let webSocketPingInterval: TimeInterval = 15

    /// Idle request timeout for the dedicated WebSocket session. Must exceed server
    /// `WS_PING_INTERVAL` (30s) and `WS_IDLE_TIMEOUT` (90s) so idle streams never drop
    /// on the short 15s/20s REST timeouts.
    static let webSocketRequestTimeout: TimeInterval = 300

    /// Overall resource timeout for the dedicated WebSocket session (24 hours).
    static let webSocketResourceTimeout: TimeInterval = 86_400

    static func makeEphemeralSession(
        delegate: URLSessionTaskDelegate = RejectRedirectsDelegate()
    ) -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 20
        return URLSession(configuration: config, delegate: delegate, delegateQueue: nil)
    }

    /// Ephemeral configuration dedicated to WebSocket event streaming, decoupled from
    /// the short 15s/20s REST timeouts.
    static func makeWebSocketConfiguration() -> URLSessionConfiguration {
        let config = URLSessionConfiguration.ephemeral
        config.httpShouldSetCookies = false
        config.httpCookieAcceptPolicy = .never
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.timeoutIntervalForRequest = webSocketRequestTimeout
        config.timeoutIntervalForResource = webSocketResourceTimeout
        return config
    }

    /// Dedicated `URLSession` for `/api/v1/events/stream`. Never shares the REST session.
    static func makeWebSocketSession(
        delegate: URLSessionDelegate = RejectRedirectsDelegate()
    ) -> URLSession {
        URLSession(
            configuration: makeWebSocketConfiguration(),
            delegate: delegate,
            delegateQueue: nil
        )
    }

    static func validateBaseURL(_ rawEndpoint: String) throws -> URL {
        let trimmed = rawEndpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty,
              let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              let host = components.host,
              !host.isEmpty else {
            throw PairingError.invalidEndpoint(trimmed)
        }

        if scheme != "https" {
            #if DEBUG
            let normalizedHost = host.lowercased()
            let isLoopback = normalizedHost == "localhost"
                || normalizedHost == "127.0.0.1"
                || normalizedHost == "::1"
                || normalizedHost == "[::1]"
            guard scheme == "http" && isLoopback else {
                throw PairingError.insecureScheme(scheme)
            }
            #else
            throw PairingError.insecureScheme(scheme)
            #endif
        }

        var normalized = components
        normalized.query = nil
        normalized.fragment = nil
        while normalized.path.hasSuffix("/") {
            normalized.path.removeLast()
        }
        guard let url = normalized.url else {
            throw PairingError.invalidEndpoint(trimmed)
        }
        return url
    }

    static func makeHTTPError(
        statusCode: Int,
        data: Data,
        decoder: JSONDecoder = JSONDecoder()
    ) -> PairingError {
        if let envelope = try? decoder.decode(GateErrorEnvelope.self, from: data) {
            return .httpError(
                statusCode: statusCode,
                code: envelope.error.code,
                message: envelope.error.message
            )
        }
        let fallback = HTTPURLResponse.localizedString(forStatusCode: statusCode)
        return .httpError(statusCode: statusCode, code: nil, message: fallback)
    }

    static func performRequestWithResponse(
        _ request: URLRequest,
        session: URLSession,
        delegate: URLSessionTaskDelegate,
        expectedStatusCodes: ClosedRange<Int>,
        decoder: JSONDecoder = JSONDecoder()
    ) async throws -> (Data, HTTPURLResponse) {
        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, delegate: delegate)
        } catch {
            throw PairingError.transportError(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw PairingError.invalidResponse("non-HTTP response")
        }

        if (300...399).contains(http.statusCode) {
            throw PairingError.redirectRejected(
                statusCode: http.statusCode,
                location: http.value(forHTTPHeaderField: "Location")
            )
        }

        guard expectedStatusCodes.contains(http.statusCode) else {
            throw makeHTTPError(statusCode: http.statusCode, data: data, decoder: decoder)
        }

        return (data, http)
    }

    static func performRequest(
        _ request: URLRequest,
        session: URLSession,
        delegate: URLSessionTaskDelegate,
        expectedStatusCodes: ClosedRange<Int>,
        decoder: JSONDecoder = JSONDecoder()
    ) async throws -> Data {
        let (data, _) = try await performRequestWithResponse(
            request,
            session: session,
            delegate: delegate,
            expectedStatusCodes: expectedStatusCodes,
            decoder: decoder
        )
        return data
    }
}
