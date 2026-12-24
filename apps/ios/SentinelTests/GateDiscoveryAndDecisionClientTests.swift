import XCTest
@testable import Sentinel

private final class StubURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static var handlers: [String: Handler] = [:]
    static let stubIDHeader = "X-Sentinel-Test-Stub-ID"

    static func register(_ handler: @escaping Handler) -> String {
        let id = UUID().uuidString
        lock.lock()
        handlers[id] = handler
        lock.unlock()
        return id
    }

    static func unregister(_ id: String) {
        lock.lock()
        handlers.removeValue(forKey: id)
        lock.unlock()
    }

    private static func handler(for request: URLRequest) -> Handler? {
        guard let id = request.value(forHTTPHeaderField: stubIDHeader) else {
            return nil
        }
        lock.lock()
        defer { lock.unlock() }
        return handlers[id]
    }

    override class func canInit(with request: URLRequest) -> Bool {
        request.value(forHTTPHeaderField: stubIDHeader) != nil
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler(for: request) else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (resp, data) = try handler(request)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class GateDiscoveryAndDecisionClientTests: XCTestCase {
    private func makeClient(
        handler: @escaping StubURLProtocol.Handler = { _ in
            throw URLError(.badServerResponse)
        }
    ) -> GateDiscoveryAndDecisionClient {
        let stubID = StubURLProtocol.register(handler)
        addTeardownBlock {
            StubURLProtocol.unregister(stubID)
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        cfg.httpAdditionalHeaders = [StubURLProtocol.stubIDHeader: stubID]
        return GateDiscoveryAndDecisionClient(session: URLSession(configuration: cfg))
    }

    private func makeSampleDecisionPayload() -> SignedDecisionRequest {
        SignedDecisionRequest(
            rpId: "sentinel.tailnet.ts.net",
            deviceId: "dev_1",
            keyId: "key_1",
            decisionId: "dec_1",
            eventId: "evt_1",
            decision: .approve,
            signedAt: "2026-12-24T06:25:00Z",
            signatureDerB64: "MEQCID==",
            ownerPresenceVerified: true,
            simulated: false
        )
    }

    func testDiscoverGateDecodesWellKnownConfigWithNullPublicKey() async throws {
        let client = makeClient { req in
            XCTAssertEqual(req.httpMethod, "GET")
            XCTAssertEqual(req.url?.path, "/.well-known/sentinel-gate")
            let body = """
            {
              "protocol_version": "1",
              "rp_id": "sentinel.tailnet.ts.net",
              "rp_name": "Sentinel Gate",
              "server_public_key_b64": null,
              "supported_modes": ["apns", "websocket"],
              "default_theme": "style-b",
              "auth_extensions": ["session-bearer-v2"]
            }
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let config = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
        XCTAssertEqual(config.protocolVersion, "1")
        XCTAssertEqual(config.rpId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(config.rpName, "Sentinel Gate")
        XCTAssertNil(config.serverPublicKeyB64)
        XCTAssertEqual(config.supportedModes, ["apns", "websocket"])
        XCTAssertEqual(config.defaultTheme, "style-b")
        XCTAssertEqual(config.authExtensions, ["session-bearer-v2"])
    }

    func testDiscoverGateDecodesWellKnownConfigWithNonNullPublicKey() async throws {
        let client = makeClient { req in
            XCTAssertEqual(req.httpMethod, "GET")
            XCTAssertEqual(req.url?.path, "/.well-known/sentinel-gate")
            let body = """
            {
              "protocol_version": "1",
              "rp_id": "sentinel.tailnet.ts.net",
              "rp_name": "Sentinel Gate",
              "server_public_key_b64": "BHxzYW1wbGUtcHVibGljLWtleQ==",
              "supported_modes": ["apns", "websocket"],
              "default_theme": "style-b",
              "auth_extensions": ["session-bearer-v2"]
            }
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let config = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
        XCTAssertEqual(config.serverPublicKeyB64, "BHxzYW1wbGUtcHVibGljLWtleQ==")
        XCTAssertEqual(config.defaultTheme, "style-b")
        XCTAssertEqual(config.supportedModes, ["apns", "websocket"])
        XCTAssertEqual(config.authExtensions, ["session-bearer-v2"])
    }

    func testSubmitDecisionPostsCanonicalPayloadWithoutAuthorizationHeader() async throws {
        let client = makeClient { req in
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.url?.path, "/api/v1/decisions")
            XCTAssertNil(req.value(forHTTPHeaderField: "Authorization"))
            XCTAssertEqual(req.value(forHTTPHeaderField: "Content-Type"), "application/json")
            XCTAssertEqual(req.value(forHTTPHeaderField: "Accept"), "application/json")

            let bodyData = try XCTUnwrap(Self.readBody(from: req))
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: bodyData) as? [String: Any])
            XCTAssertEqual(json["rp_id"] as? String, "sentinel.tailnet.ts.net")
            XCTAssertEqual(json["device_id"] as? String, "dev_1")
            XCTAssertEqual(json["key_id"] as? String, "key_1")
            XCTAssertEqual(json["decision_id"] as? String, "dec_1")
            XCTAssertEqual(json["event_id"] as? String, "evt_1")
            XCTAssertEqual(json["decision"] as? String, "approve")
            XCTAssertEqual(json["signed_at"] as? String, "2026-12-24T06:25:00Z")
            XCTAssertEqual(json["signature_der_b64"] as? String, "MEQCID==")
            XCTAssertEqual(json["owner_presence_verified"] as? Bool, true)
            XCTAssertEqual(json["simulated"] as? Bool, false)

            let body = """
            {
              "decision_id": "dec_1",
              "event_id": "evt_1",
              "decision": "approve",
              "status": "approved",
              "idempotent_replay": false,
              "owner_presence_verified": true,
              "resolved_at": "2026-12-24T06:25:00Z"
            }
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let outcome = try await client.submitDecision(
            makeSampleDecisionPayload(),
            endpointRaw: "https://sentinel.tailnet.ts.net"
        )
        XCTAssertEqual(outcome.decisionId, "dec_1")
        XCTAssertEqual(outcome.eventId, "evt_1")
        XCTAssertEqual(outcome.decision, .approve)
        XCTAssertEqual(outcome.status, .approved)
        XCTAssertFalse(outcome.idempotentReplay)
        XCTAssertTrue(outcome.ownerPresenceVerified)
        XCTAssertEqual(outcome.resolvedAt, "2026-12-24T06:25:00Z")
    }

    func testSubmitDecisionRejectsUnknownEventStatus() async {
        let client = makeClient { req in
            let body = """
            {
              "decision_id": "dec_1",
              "event_id": "evt_1",
              "decision": "approve",
              "status": "unknown_status",
              "idempotent_replay": false,
              "owner_presence_verified": true,
              "resolved_at": "2026-12-24T06:25:00Z"
            }
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        do {
            _ = try await client.submitDecision(
                makeSampleDecisionPayload(),
                endpointRaw: "https://sentinel.tailnet.ts.net"
            )
            XCTFail("Expected invalidResponse for unknown EventStatus")
        } catch let error as PairingError {
            if case .invalidResponse = error {
                // expected
            } else {
                XCTFail("Expected invalidResponse, got \(error)")
            }
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testRejectsInsecureHTTPScheme() async {
        do {
            _ = try await makeClient().discoverGate(endpointRaw: "http://sentinel.tailnet.ts.net")
            XCTFail("Expected insecureScheme")
        } catch let error as PairingError {
            XCTAssertEqual(error, .insecureScheme("http"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testValidateBaseURLStripsQueryFragmentAndTrailingSlash() throws {
        let url = try GateDiscoveryAndDecisionClient.validateBaseURL(
            "https://sentinel.tailnet.ts.net/sub///?foo=bar#frag"
        )
        XCTAssertEqual(url.absoluteString, "https://sentinel.tailnet.ts.net/sub")
    }

    func testRejectsRedirect() async {
        let client = makeClient { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 302,
                httpVersion: nil,
                headerFields: ["Location": "https://evil.example"]
            )!
            return (resp, Data())
        }
        do {
            _ = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected redirectRejected")
        } catch let error as PairingError {
            XCTAssertEqual(error, .redirectRejected(statusCode: 302, location: "https://evil.example"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testSurfacesNon2xxJSONErrorEnvelope() async {
        let client = makeClient { req in
            let body = """
            {"error":{"code":"signature_invalid","message":"Invalid decision signature"}}
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        do {
            _ = try await client.submitDecision(
                makeSampleDecisionPayload(),
                endpointRaw: "https://sentinel.tailnet.ts.net"
            )
            XCTFail("Expected httpError")
        } catch let error as PairingError {
            XCTAssertEqual(
                error,
                .httpError(
                    statusCode: 403,
                    code: "signature_invalid",
                    message: "Invalid decision signature"
                )
            )
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testNonEnvelopeErrorBodyDoesNotLeakRawBody() async {
        let client = makeClient { req in
            let body = Data("internal stack trace secret-token-value".utf8)
            let resp = HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        do {
            _ = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected httpError")
        } catch let error as PairingError {
            guard case let .httpError(statusCode, code, message) = error else {
                XCTFail("Expected httpError, got \(error)")
                return
            }
            XCTAssertEqual(statusCode, 500)
            XCTAssertNil(code)
            XCTAssertFalse(message.contains("secret-token-value"))
            XCTAssertFalse(message.contains("stack trace"))
            XCTAssertEqual(message, HTTPURLResponse.localizedString(forStatusCode: 500))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testMalformedJSONResponseThrowsInvalidResponse() async {
        let client = makeClient { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("{not valid json".utf8))
        }
        do {
            _ = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected invalidResponse")
        } catch let error as PairingError {
            if case .invalidResponse = error {
                // expected
            } else {
                XCTFail("Expected invalidResponse, got \(error)")
            }
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testTransportErrorThrowsTransportError() async {
        let client = makeClient { _ in
            throw URLError(.notConnectedToInternet)
        }
        do {
            _ = try await client.discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected transportError")
        } catch let error as PairingError {
            if case .transportError = error {
                // expected
            } else {
                XCTFail("Expected transportError, got \(error)")
            }
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    private static func readBody(from request: URLRequest) -> Data? {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else {
            return nil
        }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 1024
        var buffer = [UInt8](repeating: 0, count: bufferSize)
        while stream.hasBytesAvailable {
            let count = stream.read(&buffer, maxLength: bufferSize)
            if count > 0 {
                data.append(buffer, count: count)
            } else {
                break
            }
        }
        return data
    }
}
