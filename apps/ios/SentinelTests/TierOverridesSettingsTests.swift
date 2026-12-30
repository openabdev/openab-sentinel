import CryptoKit
import XCTest
@testable import Sentinel

private final class TierOverridesMockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    static var lastRequest: URLRequest?
    static var lastRequestBody: Data?
    static var requestCount: Int = 0
    static var recordedPaths: [String] = []

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.requestCount += 1
        Self.lastRequest = request
        if let path = request.url?.path {
            Self.recordedPaths.append(path)
        }
        if let body = request.httpBody {
            Self.lastRequestBody = body
        } else if let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buf, maxLength: buf.count)
                if n > 0 { data.append(buf, count: n) } else { break }
            }
            stream.close()
            Self.lastRequestBody = data
        }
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

final class TierOverridesSettingsTests: XCTestCase {
    private let sampleJSON = """
    {
      "schema_version": "tier_overrides_v1",
      "policy_generation": 5,
      "categories": [
        {"category": "merge", "effective_tier": "orange", "seeded_default": "orange", "overridden": false},
        {"category": "delete", "effective_tier": "red", "seeded_default": "red", "overridden": false},
        {"category": "comment", "effective_tier": "green", "seeded_default": "green", "overridden": false}
      ],
      "effective": {"merge": "orange", "delete": "red", "comment": "green"},
      "seeded_defaults": {"merge": "orange", "delete": "red", "comment": "green"},
      "broadcast": {
        "attempted_devices": 2,
        "sent_devices": 2,
        "skipped": 0,
        "failed": 0,
        "unconfigured": false
      }
    }
    """

    override func tearDown() {
        TierOverridesMockURLProtocol.handler = nil
        TierOverridesMockURLProtocol.lastRequest = nil
        TierOverridesMockURLProtocol.lastRequestBody = nil
        TierOverridesMockURLProtocol.requestCount = 0
        TierOverridesMockURLProtocol.recordedPaths = []
        super.tearDown()
    }

    func testDowngradeDetectionCoversAllPairs() {
        XCTAssertTrue(TierOverrideLevel.red.isDowngrade(to: .orange))
        XCTAssertTrue(TierOverrideLevel.red.isDowngrade(to: .green))
        XCTAssertTrue(TierOverrideLevel.orange.isDowngrade(to: .green))

        XCTAssertFalse(TierOverrideLevel.green.isDowngrade(to: .orange))
        XCTAssertFalse(TierOverrideLevel.green.isDowngrade(to: .red))
        XCTAssertFalse(TierOverrideLevel.orange.isDowngrade(to: .red))
        XCTAssertFalse(TierOverrideLevel.orange.isDowngrade(to: .orange))
    }

    func testRejectsUnsupportedSchemaVersionFailClosed() async {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TierOverridesMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        let badJSON = """
        {
          "schema_version": "tier_overrides_v999",
          "policy_generation": 1,
          "categories": [],
          "effective": {},
          "seeded_defaults": {}
        }
        """
        TierOverridesMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(badJSON.utf8))
        }
        do {
            _ = try await client.getTierOverrides(endpointRaw: "https://gate.example.test", bearerToken: nil)
            XCTFail("Expected invalidResponse for unsupported schema_version")
        } catch {
            // expected fail-closed
        }
    }

    @MainActor
    func testAppStateDirectDowngradeSignsWithDeviceKeyWithoutCallingStepUpEndpoints() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TierOverridesMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        let privateKey = P256.Signing.PrivateKey()
        let keyStore = SoftwareDeviceKeyStore(privateKey: privateKey)
        let keyInfo = try keyStore.loadExistingKeyInfo()

        let suiteName = "TierOverridesTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let state = AppState(
            keyStore: keyStore,
            gateClient: client,
            userDefaults: defaults
        )
        state.endpoint = "https://gate.example.test"
        state.setPairingStateForTesting(
            .paired(
                PairingRecord(
                    deviceId: "dev-ios-1",
                    rpId: "gate.example.test",
                    keyId: keyInfo.keyID,
                    pairedAt: Date()
                )
            )
        )
        let initial = try JSONDecoder().decode(TierOverridesResponse.self, from: Data(sampleJSON.utf8))
        state.tierOverridesResponse = initial

        let downgradedJSON = """
        {
          "schema_version": "tier_overrides_v1",
          "policy_generation": 6,
          "categories": [
            {"category": "merge", "effective_tier": "green", "seeded_default": "orange", "overridden": true},
            {"category": "delete", "effective_tier": "red", "seeded_default": "red", "overridden": false},
            {"category": "comment", "effective_tier": "green", "seeded_default": "green", "overridden": false}
          ],
          "effective": {"merge": "green", "delete": "red", "comment": "green"},
          "seeded_defaults": {"merge": "orange", "delete": "red", "comment": "green"},
          "broadcast": {
            "attempted_devices": 2,
            "sent_devices": 2,
            "skipped": 0,
            "failed": 0,
            "unconfigured": false
          }
        }
        """
        TierOverridesMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(downgradedJSON.utf8))
        }

        await state.updateTierOverride(category: "merge", targetTier: .green, resetToDefault: false)

        // Exactly one direct PUT request — zero calls to any deprecated step-up endpoint.
        XCTAssertEqual(TierOverridesMockURLProtocol.requestCount, 1)
        XCTAssertEqual(TierOverridesMockURLProtocol.recordedPaths, ["/api/v1/tier-overrides"])
        XCTAssertFalse(TierOverridesMockURLProtocol.recordedPaths.contains(where: { $0.contains("step-up") }))
        XCTAssertEqual(TierOverridesMockURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(state.tierOverridesResponse?.policyGeneration, 6)
        XCTAssertEqual(state.tierOverridesResponse?.effective["merge"], TierOverrideLevel.green)
        XCTAssertEqual(state.tierOverridesResponse?.broadcast.sentDevices, 2)
        XCTAssertNil(state.tierOverridesErrorMessage)

        let bodyData = try XCTUnwrap(TierOverridesMockURLProtocol.lastRequestBody)
        let rawObj = try XCTUnwrap(JSONSerialization.jsonObject(with: bodyData) as? [String: Any])
        XCTAssertNil(rawObj["passkey_assertion"])
        XCTAssertNil(rawObj["device_key_step_up"])

        let decodedReq = try JSONDecoder().decode(UpdateTierOverrideRequest.self, from: bodyData)
        XCTAssertEqual(decodedReq.keyId, keyInfo.keyID)
        XCTAssertEqual(decodedReq.category, "merge")
        XCTAssertEqual(decodedReq.tier, .green)
        XCTAssertFalse(decodedReq.resetToDefault)
        XCTAssertNil(decodedReq.passkeyAssertion)

        // Verify the enrolled device key signature over the canonical preimage.
        let preimage = try TierOverrideCanonicalPayload.buildPreimage(
            rpId: decodedReq.rpId,
            deviceId: decodedReq.deviceId,
            keyId: decodedReq.keyId,
            changeId: decodedReq.changeId,
            category: decodedReq.category,
            target: "green",
            signedAt: decodedReq.signedAt
        )
        let sigDER = try XCTUnwrap(Data(base64Encoded: decodedReq.signatureDerB64))
        let sig = try P256.Signing.ECDSASignature(derRepresentation: sigDER)
        XCTAssertTrue(privateKey.publicKey.isValidSignature(sig, for: preimage))
    }
}
