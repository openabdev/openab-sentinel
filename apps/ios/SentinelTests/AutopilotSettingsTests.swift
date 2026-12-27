import XCTest
@testable import Sentinel

private final class AutopilotMockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    static var lastRequest: URLRequest?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lastRequest = request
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

final class AutopilotSettingsTests: XCTestCase {
    private let sampleJSON = """
    {
      "mode": "green",
      "disk_mode": "off",
      "overridden": true,
      "pending_window_secs": 15,
      "policy_generation": 4,
      "orange_locked": true,
      "active_scope": [
        {
          "grant_id": "grant:0123456789abcdef",
          "identity": "muse",
          "route": "discord",
          "methods": ["POST"],
          "paths": ["/api/v10/channels/*/messages"],
          "tiers": ["green"]
        }
      ]
    }
    """

    override func tearDown() {
        AutopilotMockURLProtocol.handler = nil
        AutopilotMockURLProtocol.lastRequest = nil
        super.tearDown()
    }

    func testDecodeAutopilotStatusResponse() throws {
        let data = Data(sampleJSON.utf8)
        let status = try JSONDecoder().decode(AutopilotStatusResponse.self, from: data)
        XCTAssertEqual(status.mode, .green)
        XCTAssertEqual(status.diskMode, .off)
        XCTAssertTrue(status.overridden)
        XCTAssertEqual(status.pendingWindowSecs, 15)
        XCTAssertEqual(status.policyGeneration, 4)
        XCTAssertTrue(status.orangeLocked)
        XCTAssertEqual(status.activeScope.count, 1)
        XCTAssertEqual(status.activeScope[0].route, "discord")
        XCTAssertEqual(status.activeScope[0].methods, ["POST"])
    }

    func testGetAutopilotStatusSendsBearerToken() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [AutopilotMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        AutopilotMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(self.sampleJSON.utf8))
        }

        let status = try await client.getAutopilotStatus(
            endpointRaw: "https://sentinel.example.ts.net",
            bearerToken: "sess_tok_test_123"
        )
        XCTAssertEqual(status.mode, .green)
        XCTAssertEqual(status.diskMode, .off)
        XCTAssertTrue(status.overridden)
        XCTAssertEqual(
            AutopilotMockURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"),
            "Bearer sess_tok_test_123"
        )
        XCTAssertEqual(
            AutopilotMockURLProtocol.lastRequest?.url?.path,
            "/api/v1/autopilot"
        )
    }

    func testCanonicalAutopilotPreimageMatchesContract() throws {
        let preimage = try AutopilotCanonicalPayload.buildPreimage(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev-1",
            keyId: "key-1",
            changeId: "chg-1",
            mode: .green,
            signedAt: "2026-12-27T00:00:00Z"
        )
        let expected = "sentinel-gate-autopilot-v1\nsentinel.example.ts.net\ndev-1\nkey-1\nchg-1\ngreen\n2026-12-27T00:00:00Z\n"
        XCTAssertEqual(String(decoding: preimage, as: UTF8.self), expected)
    }

    func testRejectsNewlineInPreimageField() {
        XCTAssertThrowsError(
            try AutopilotCanonicalPayload.buildPreimage(
                rpId: "sentinel.example.ts.net",
                deviceId: "dev\n1",
                keyId: "key-1",
                changeId: "chg-1",
                mode: .green,
                signedAt: "2026-12-27T00:00:00Z"
            )
        )
    }

    func testToggleRequestEncodesSnakeCaseKeys() throws {
        let req = SignedAutopilotToggleRequest(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev-1",
            keyId: "key-1",
            changeId: "chg-1",
            mode: .off,
            signedAt: "2026-12-27T00:00:00Z",
            signatureDerB64: "AAAA",
            ownerPresenceVerified: true
        )
        let data = try JSONEncoder().encode(req)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertEqual(obj["rp_id"] as? String, "sentinel.example.ts.net")
        XCTAssertEqual(obj["device_id"] as? String, "dev-1")
        XCTAssertEqual(obj["key_id"] as? String, "key-1")
        XCTAssertEqual(obj["change_id"] as? String, "chg-1")
        XCTAssertEqual(obj["mode"] as? String, "off")
        XCTAssertEqual(obj["signed_at"] as? String, "2026-12-27T00:00:00Z")
        XCTAssertEqual(obj["signature_der_b64"] as? String, "AAAA")
        XCTAssertEqual(obj["owner_presence_verified"] as? Bool, true)
    }
}
