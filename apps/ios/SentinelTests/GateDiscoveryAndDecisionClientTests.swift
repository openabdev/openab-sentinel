import XCTest
@testable import Sentinel

private final class StubURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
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
    private func makeClient() -> GateDiscoveryAndDecisionClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [StubURLProtocol.self]
        return GateDiscoveryAndDecisionClient(session: URLSession(configuration: cfg))
    }

    override func tearDown() {
        StubURLProtocol.handler = nil
        super.tearDown()
    }

    func testDiscoverGateDecodesWellKnownConfig() async throws {
        StubURLProtocol.handler = { req in
            XCTAssertEqual(req.httpMethod, "GET")
            XCTAssertEqual(req.url?.path, "/.well-known/sentinel-gate")
            let body = """
            {
              "protocol_version": "1",
              "rp_id": "sentinel.tailnet.ts.net",
              "rp_name": "Sentinel Gate",
              "server_public_key_b64": null,
              "supported_modes": ["websocket"],
              "default_theme": "dark",
              "auth_extensions": ["passkey-v1"]
            }
            """.data(using: .utf8)!
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let config = try await makeClient().discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
        XCTAssertEqual(config.protocolVersion, "1")
        XCTAssertEqual(config.rpId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(config.rpName, "Sentinel Gate")
        XCTAssertEqual(config.supportedModes, ["websocket"])
        XCTAssertEqual(config.authExtensions, ["passkey-v1"])
    }

    func testSubmitDecisionPostsCanonicalPayloadAndBearerToken() async throws {
        StubURLProtocol.handler = { req in
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.url?.path, "/api/v1/decisions")
            XCTAssertEqual(req.value(forHTTPHeaderField: "Authorization"), "Bearer sess_abc123")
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
        let payload = SignedDecisionRequest(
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
        let outcome = try await makeClient().submitDecision(
            payload,
            endpointRaw: "https://sentinel.tailnet.ts.net",
            sessionToken: "sess_abc123"
        )
        XCTAssertEqual(outcome.decisionId, "dec_1")
        XCTAssertEqual(outcome.eventId, "evt_1")
        XCTAssertEqual(outcome.status, "approved")
        XCTAssertTrue(outcome.ownerPresenceVerified)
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

    func testRejectsRedirectAndSurfacesErrorEnvelope() async {
        StubURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 302,
                httpVersion: nil,
                headerFields: ["Location": "https://evil.example"]
            )!
            return (resp, Data())
        }
        do {
            _ = try await makeClient().discoverGate(endpointRaw: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected redirectRejected")
        } catch let error as PairingError {
            XCTAssertEqual(error, .redirectRejected(statusCode: 302, location: "https://evil.example"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }
}
