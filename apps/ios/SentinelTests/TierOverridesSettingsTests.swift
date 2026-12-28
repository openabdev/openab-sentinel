import XCTest
@testable import Sentinel

private final class TierOverridesMockURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?
    static var lastRequest: URLRequest?
    static var requestCount: Int = 0

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.requestCount += 1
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
      "broadcast_push_count": 2
    }
    """

    override func tearDown() {
        TierOverridesMockURLProtocol.handler = nil
        TierOverridesMockURLProtocol.lastRequest = nil
        TierOverridesMockURLProtocol.requestCount = 0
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

    func testCanonicalPreimageMatchesServerContract() throws {
        let data = try TierOverrideCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            keyId: "pk_ios1",
            changeId: "chg-1",
            category: "merge",
            target: "green",
            signedAt: "2026-12-28T18:00:00Z"
        )
        let str = String(decoding: data, as: UTF8.self)
        XCTAssertEqual(
            str,
            "sentinel-gate-tier-override-v1\ngate.example.test\ndev-ios-1\npk_ios1\nchg-1\nmerge\ngreen\n2026-12-28T18:00:00Z\n"
        )
    }

    func testGetAndUpdateTierOverridesClientSerialization() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TierOverridesMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        TierOverridesMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(self.sampleJSON.utf8))
        }

        let fetched = try await client.getTierOverrides(
            endpointRaw: "https://gate.example.test",
            bearerToken: "sess-tok-1"
        )
        XCTAssertEqual(fetched.schemaVersion, "tier_overrides_v1")
        XCTAssertEqual(fetched.policyGeneration, 5)
        XCTAssertEqual(fetched.categories.count, 3)
        XCTAssertEqual(TierOverridesMockURLProtocol.lastRequest?.httpMethod, "GET")
        XCTAssertEqual(TierOverridesMockURLProtocol.lastRequest?.value(forHTTPHeaderField: "Authorization"), "Bearer sess-tok-1")

        let req = UpdateTierOverrideRequest(
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            keyId: "pk_ios1",
            changeId: "chg-2",
            category: "comment",
            tier: .orange,
            resetToDefault: false,
            signedAt: "2026-12-28T18:00:00Z",
            signatureDerB64: "AAAA",
            passkeyAssertion: nil
        )
        let updated = try await client.updateTierOverride(
            req,
            endpointRaw: "https://gate.example.test",
            bearerToken: "sess-tok-1"
        )
        XCTAssertEqual(updated.broadcastPushCount, 2)
        XCTAssertEqual(TierOverridesMockURLProtocol.lastRequest?.httpMethod, "PUT")
        XCTAssertEqual(TierOverridesMockURLProtocol.lastRequest?.url?.path, "/api/v1/tier-overrides")
    }

    @MainActor
    func testAppStateDowngradeBlockedWhenBiometricsUnavailableLeavesStateUnchanged() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [TierOverridesMockURLProtocol.self]
        let session = URLSession(configuration: config)
        let client = GateDiscoveryAndDecisionClient(session: session)

        let keyStore = SoftwareDeviceKeyStore()
        let keyInfo = try keyStore.enrollNewKey()
        let signer = LocalAuthSigningService(
            allowUnavailableFallback: false,
            keyStore: keyStore,
            biometricsAvailabilityOverride: { (false, "Biometrics unavailable in test") }
        )

        let suiteName = "TierOverridesTests-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let state = AppState(
            signingService: signer,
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

        // Attempt downgrade merge: orange -> green when biometrics unavailable -> MUST fail closed with 0 HTTP requests
        await state.updateTierOverride(category: "merge", targetTier: .green, resetToDefault: false)
        XCTAssertEqual(TierOverridesMockURLProtocol.requestCount, 0)
        XCTAssertEqual(state.tierOverridesResponse, initial)
        XCTAssertNotNil(state.tierOverridesErrorMessage)

        // Attempt upgrade comment: green -> orange -> succeeds WITHOUT biometrics
        let upgradedJSON = """
        {
          "schema_version": "tier_overrides_v1",
          "policy_generation": 6,
          "categories": [
            {"category": "merge", "effective_tier": "orange", "seeded_default": "orange", "overridden": false},
            {"category": "delete", "effective_tier": "red", "seeded_default": "red", "overridden": false},
            {"category": "comment", "effective_tier": "orange", "seeded_default": "green", "overridden": true}
          ],
          "effective": {"merge": "orange", "delete": "red", "comment": "orange"},
          "seeded_defaults": {"merge": "orange", "delete": "red", "comment": "green"}
        }
        """
        TierOverridesMockURLProtocol.handler = { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(upgradedJSON.utf8))
        }
        await state.updateTierOverride(category: "comment", targetTier: .orange, resetToDefault: false)
        XCTAssertEqual(TierOverridesMockURLProtocol.requestCount, 1)
        XCTAssertEqual(state.tierOverridesResponse?.effective["comment"], TierOverrideLevel.orange)
        XCTAssertNil(state.tierOverridesErrorMessage)
    }
}
