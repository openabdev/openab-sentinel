import CryptoKit
import XCTest
@testable import Sentinel

private final class MockStepUpClient: DeviceKeyStepUpClientProtocol {
    var registerHandler: ((RegisterStepUpKeyRequest, String, String?) throws -> RegisterStepUpKeyResponse)?
    var challengeHandler: ((TierOverrideStepUpChallengeRequest, String, String?) throws -> TierOverrideStepUpChallengeResponse)?

    private(set) var registerRequests: [RegisterStepUpKeyRequest] = []
    private(set) var challengeRequests: [TierOverrideStepUpChallengeRequest] = []

    func registerStepUpKey(
        _ request: RegisterStepUpKeyRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse {
        registerRequests.append(request)
        guard let registerHandler else {
            return RegisterStepUpKeyResponse(
                rpId: request.rpId,
                deviceId: request.deviceId,
                stepUpKeyId: request.stepUpKeyId,
                registeredAt: "2026-12-30T09:00:00Z",
                rotated: registerRequests.count > 1
            )
        }
        return try registerHandler(request, endpointRaw, bearerToken)
    }

    func requestChallenge(
        _ request: TierOverrideStepUpChallengeRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> TierOverrideStepUpChallengeResponse {
        challengeRequests.append(request)
        guard let challengeHandler else {
            throw StepUpKeyError.invalidResponse("No challengeHandler configured")
        }
        return try challengeHandler(request, endpointRaw, bearerToken)
    }
}

private final class MockStepUpURLProtocol: URLProtocol {
    static var handler: ((URLRequest, Data?) throws -> (HTTPURLResponse, Data))?
    static var lastBody: Data?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        var bodyData = request.httpBody
        if bodyData == nil, let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buf = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let n = stream.read(&buf, maxLength: buf.count)
                if n > 0 { data.append(buf, count: n) } else { break }
            }
            stream.close()
            bodyData = data
        }
        Self.lastBody = bodyData
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (resp, data) = try handler(request, bodyData)
            client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class DeviceKeyStepUpServiceTests: XCTestCase {
    private let fixedDate = ISO8601DateFormatter().date(from: "2026-12-30T09:00:00Z")!

    override func tearDown() {
        MockStepUpURLProtocol.handler = nil
        MockStepUpURLProtocol.lastBody = nil
        super.tearDown()
    }

    func testRegisterCanonicalPreimageExactBytesAndValidation() throws {
        let data = try StepUpKeyRegisterCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            keyId: "pk_legacy",
            stepUpKeyId: "pk_stepup",
            stepUpPublicKeyX963B64: "BAAA",
            signedAt: "2026-12-30T09:00:00Z"
        )
        let expected = [
            "sentinel-gate-step-up-key-register-v1",
            "gate.example.test",
            "dev-1",
            "pk_legacy",
            "pk_stepup",
            "BAAA",
            "2026-12-30T09:00:00Z"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)

        XCTAssertThrowsError(
            try StepUpKeyRegisterCanonicalPayload.buildPreimage(
                rpId: "gate.example.test\nevil",
                deviceId: "dev-1",
                keyId: "pk_legacy",
                stepUpKeyId: "pk_stepup",
                stepUpPublicKeyX963B64: "BAAA",
                signedAt: "2026-12-30T09:00:00Z"
            )
        )
        XCTAssertThrowsError(
            try StepUpKeyRegisterCanonicalPayload.buildPreimage(
                rpId: "gate.example.test",
                deviceId: "   ",
                keyId: "pk_legacy",
                stepUpKeyId: "pk_stepup",
                stepUpPublicKeyX963B64: "BAAA",
                signedAt: "2026-12-30T09:00:00Z"
            )
        )
    }

    func testPopCanonicalPreimageExactBytesAndValidation() throws {
        let data = try StepUpKeyPopCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            stepUpKeyId: "pk_stepup",
            stepUpPublicKeyX963B64: "BAAA",
            signedAt: "2026-12-30T09:00:00Z"
        )
        let expected = [
            "sentinel-gate-step-up-key-pop-v1",
            "gate.example.test",
            "dev-1",
            "pk_stepup",
            "BAAA",
            "2026-12-30T09:00:00Z"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)

        XCTAssertThrowsError(
            try StepUpKeyPopCanonicalPayload.buildPreimage(
                rpId: "gate.example.test",
                deviceId: "dev-1",
                stepUpKeyId: "pk_stepup\r",
                stepUpPublicKeyX963B64: "BAAA",
                signedAt: "2026-12-30T09:00:00Z"
            )
        )
    }

    func testStepUpCanonicalPreimageExactBytesAndValidation() throws {
        let data = try TierOverrideStepUpCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            stepUpKeyId: "pk_stepup",
            changeId: "chg-1",
            category: "merge",
            target: "green",
            challenge: "chal-123"
        )
        let expected = [
            "sentinel-gate-tier-override-step-up-v1",
            "gate.example.test",
            "dev-1",
            "pk_stepup",
            "chg-1",
            "merge",
            "green",
            "chal-123"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)

        XCTAssertThrowsError(
            try TierOverrideStepUpCanonicalPayload.buildPreimage(
                rpId: "gate.example.test",
                deviceId: "dev-1",
                stepUpKeyId: "pk_stepup",
                changeId: "chg-1",
                category: "merge",
                target: "",
                challenge: "chal-123"
            )
        )
    }

    func testWireSerializationExactKeysAndMutualExclusion() throws {
        let regReq = RegisterStepUpKeyRequest(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            keyId: "pk_legacy",
            stepUpKeyId: "pk_stepup",
            stepUpPublicKeyX963B64: "BAAA",
            signedAt: "2026-12-30T09:00:00Z",
            deviceSignatureDerB64: "ZGV2",
            stepUpPopSignatureDerB64: "cG9w"
        )
        let regObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(regReq)) as? [String: Any]
        )
        XCTAssertEqual(
            Set(regObj.keys),
            [
                "rp_id",
                "device_id",
                "key_id",
                "step_up_key_id",
                "step_up_public_key_x963_b64",
                "signed_at",
                "device_signature_der_b64",
                "step_up_pop_signature_der_b64"
            ]
        )

        let chalReq = TierOverrideStepUpChallengeRequest(
            deviceId: "dev-1",
            actionBinding: TierOverrideActionBinding(changeId: "chg-1", category: "merge", target: "green")
        )
        let chalObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(chalReq)) as? [String: Any]
        )
        XCTAssertEqual(Set(chalObj.keys), ["device_id", "action_binding"])

        let updateReq = UpdateTierOverrideRequest(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            keyId: "pk_legacy",
            changeId: "chg-1",
            category: "merge",
            tier: .green,
            resetToDefault: false,
            signedAt: "2026-12-30T09:00:00Z",
            signatureDerB64: "c2ln",
            passkeyAssertion: nil,
            deviceKeyStepUp: TierOverrideDeviceKeyStepUp(challenge: "chal-1", signatureDerB64: "c3RlcA==")
        )
        let updateObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(updateReq)) as? [String: Any]
        )
        XCTAssertNil(updateObj["passkey_assertion"])
        let stepUpDict = try XCTUnwrap(updateObj["device_key_step_up"] as? [String: String])
        XCTAssertEqual(stepUpDict["challenge"], "chal-1")
        XCTAssertEqual(stepUpDict["signature_der_b64"], "c3RlcA==")
    }

    func testFirstTimeRegistrationAndChallengeSigningVerifyCryptographically() async throws {
        let legacyKey = P256.Signing.PrivateKey()
        let legacyStore = SoftwareDeviceKeyStore(privateKey: legacyKey)
        let legacyInfo = try legacyStore.loadExistingKeyInfo()
        let stepUpStore = SoftwareStepUpKeyStore()
        let client = MockStepUpClient()

        client.challengeHandler = { req, _, _ in
            let stepUpInfo = try XCTUnwrap(stepUpStore.peekExistingKeyInfo())
            return TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: stepUpInfo.keyID,
                challenge: "chal-first-1",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        let proof = try await provider.obtainStepUpProof(
            endpointRaw: "https://gate.example.test",
            deviceId: "dev-ios-1",
            changeId: "chg-1",
            category: "merge",
            target: "green"
        )

        XCTAssertEqual(stepUpStore.enrollCallCount, 1)
        XCTAssertEqual(client.registerRequests.count, 1)
        XCTAssertEqual(client.challengeRequests.count, 1)
        // Two step-up signatures: PoP during registration + challenge proof for downgrade
        XCTAssertEqual(stepUpStore.signCallCount, 2)

        let reg = try XCTUnwrap(client.registerRequests.first)
        XCTAssertEqual(reg.keyId, legacyInfo.keyID)
        XCTAssertNotEqual(reg.stepUpKeyId, legacyInfo.keyID)
        let stepUpX963 = try XCTUnwrap(Data(base64Encoded: reg.stepUpPublicKeyX963B64))
        let stepUpPub = try P256.Signing.PublicKey(x963Representation: stepUpX963)

        // Verify legacy device key signature over preimage 1
        let regPreimage = try StepUpKeyRegisterCanonicalPayload.buildPreimage(
            rpId: reg.rpId,
            deviceId: reg.deviceId,
            keyId: reg.keyId,
            stepUpKeyId: reg.stepUpKeyId,
            stepUpPublicKeyX963B64: reg.stepUpPublicKeyX963B64,
            signedAt: reg.signedAt
        )
        let devSigDER = try XCTUnwrap(Data(base64Encoded: reg.deviceSignatureDerB64))
        let devSig = try P256.Signing.ECDSASignature(derRepresentation: devSigDER)
        XCTAssertTrue(legacyKey.publicKey.isValidSignature(devSig, for: regPreimage))

        // Verify step-up PoP signature over preimage 2
        let popPreimage = try StepUpKeyPopCanonicalPayload.buildPreimage(
            rpId: reg.rpId,
            deviceId: reg.deviceId,
            stepUpKeyId: reg.stepUpKeyId,
            stepUpPublicKeyX963B64: reg.stepUpPublicKeyX963B64,
            signedAt: reg.signedAt
        )
        let popSigDER = try XCTUnwrap(Data(base64Encoded: reg.stepUpPopSignatureDerB64))
        let popSig = try P256.Signing.ECDSASignature(derRepresentation: popSigDER)
        XCTAssertTrue(stepUpPub.isValidSignature(popSig, for: popPreimage))

        // Verify returned step-up proof signature over preimage 3
        guard case .deviceKeyStepUp(let stepUpProof) = proof else {
            return XCTFail("Expected deviceKeyStepUp proof")
        }
        XCTAssertEqual(stepUpProof.challenge, "chal-first-1")
        let stepUpPreimage = try TierOverrideStepUpCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            stepUpKeyId: reg.stepUpKeyId,
            changeId: "chg-1",
            category: "merge",
            target: "green",
            challenge: "chal-first-1"
        )
        let sigDER = try XCTUnwrap(Data(base64Encoded: stepUpProof.signatureDerB64))
        let sig = try P256.Signing.ECDSASignature(derRepresentation: sigDER)
        XCTAssertTrue(stepUpPub.isValidSignature(sig, for: stepUpPreimage))
    }

    func testRecoversOnceOnStepUpKeyNotRegistered() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let existingStepUpKey = P256.Signing.PrivateKey()
        let stepUpStore = SoftwareStepUpKeyStore(privateKey: existingStepUpKey)
        let expectedStepUpInfo = SoftwareStepUpKeyStore.keyInfo(for: existingStepUpKey)
        let client = MockStepUpClient()

        var attempts = 0
        client.challengeHandler = { req, _, _ in
            attempts += 1
            if attempts == 1 {
                throw PairingError.httpError(
                    statusCode: 403,
                    code: "step_up_key_not_registered",
                    message: "Register a dedicated step-up key first"
                )
            }
            return TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: expectedStepUpInfo.keyID,
                challenge: "chal-retry-1",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )
        let proof = try await provider.obtainStepUpProof(
            endpointRaw: "https://gate.example.test",
            deviceId: "dev-ios-1",
            changeId: "chg-2",
            category: "merge",
            target: "green"
        )

        XCTAssertEqual(stepUpStore.enrollCallCount, 0, "Should register existing local key before generating a new one")
        XCTAssertEqual(client.registerRequests.count, 1)
        XCTAssertEqual(client.challengeRequests.count, 2)
        if case .deviceKeyStepUp(let stepUpProof) = proof {
            XCTAssertEqual(stepUpProof.challenge, "chal-retry-1")
        } else {
            XCTFail("Expected deviceKeyStepUp proof")
        }
    }

    func testRotatesOnceWhenBiometryInvalidatesKey() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let oldStepUpKey = P256.Signing.PrivateKey()
        let stepUpStore = SoftwareStepUpKeyStore(privateKey: oldStepUpKey)
        let initialKeyId = SoftwareStepUpKeyStore.keyInfo(for: oldStepUpKey).keyID

        let client = MockStepUpClient()
        var challengeCount = 0
        client.challengeHandler = { req, _, _ in
            challengeCount += 1
            if challengeCount == 1 {
                stepUpStore.signError = StepUpKeyError.keyInvalidated("biometry changed")
            } else {
                stepUpStore.signError = nil
            }
            let activeKey = try XCTUnwrap(stepUpStore.peekExistingKeyInfo())
            return TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: activeKey.keyID,
                challenge: "chal-rot-\(challengeCount)",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        let proof = try await provider.obtainStepUpProof(
            endpointRaw: "https://gate.example.test",
            deviceId: "dev-ios-1",
            changeId: "chg-rot",
            category: "merge",
            target: "green"
        )
        XCTAssertEqual(stepUpStore.enrollCallCount, 1)
        XCTAssertEqual(client.registerRequests.count, 1)
        XCTAssertNotEqual(client.registerRequests.first?.stepUpKeyId, initialKeyId)
        XCTAssertEqual(client.challengeRequests.count, 2)
        if case .deviceKeyStepUp(let stepUpProof) = proof {
            XCTAssertEqual(stepUpProof.challenge, "chal-rot-2")
        } else {
            XCTFail("Expected deviceKeyStepUp proof")
        }
    }

    func testUserCancellationFailsClosedWithZeroRetryOrRotation() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let stepUpKey = P256.Signing.PrivateKey()
        let stepUpStore = SoftwareStepUpKeyStore(privateKey: stepUpKey)
        stepUpStore.signError = SigningError.ownerPresenceDenied("User cancelled")

        let client = MockStepUpClient()
        let info = SoftwareStepUpKeyStore.keyInfo(for: stepUpKey)
        client.challengeHandler = { req, _, _ in
            TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: info.keyID,
                challenge: "chal-cancel",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        do {
            _ = try await provider.obtainStepUpProof(
                endpointRaw: "https://gate.example.test",
                deviceId: "dev-ios-1",
                changeId: "chg-cancel",
                category: "merge",
                target: "green"
            )
            XCTFail("Expected ownerPresenceDenied")
        } catch let error as SigningError {
            XCTAssertEqual(error, .ownerPresenceDenied("User cancelled"))
        }

        XCTAssertEqual(stepUpStore.enrollCallCount, 0)
        XCTAssertEqual(stepUpStore.deleteCallCount, 0)
        XCTAssertEqual(client.registerRequests.count, 0)
        XCTAssertEqual(client.challengeRequests.count, 1)
    }

    func testRejectsRPIDMismatchAndStepUpKeyIDMismatchFailClosed() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let stepUpKey = P256.Signing.PrivateKey()
        let stepUpStore = SoftwareStepUpKeyStore(privateKey: stepUpKey)
        let info = SoftwareStepUpKeyStore.keyInfo(for: stepUpKey)
        let client = MockStepUpClient()
        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        client.challengeHandler = { req, _, _ in
            TierOverrideStepUpChallengeResponse(
                rpId: "evil.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: info.keyID,
                challenge: "chal-bad-rp",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }
        do {
            _ = try await provider.obtainStepUpProof(
                endpointRaw: "https://gate.example.test",
                deviceId: "dev-ios-1",
                changeId: "chg-rp",
                category: "merge",
                target: "green"
            )
            XCTFail("Expected rpIdMismatch")
        } catch let error as StepUpKeyError {
            XCTAssertEqual(error, .rpIdMismatch(expected: "gate.example.test", actual: "evil.example.test"))
        }

        client.challengeHandler = { req, _, _ in
            TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: "pk_different",
                challenge: "chal-bad-key",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }
        do {
            _ = try await provider.obtainStepUpProof(
                endpointRaw: "https://gate.example.test",
                deviceId: "dev-ios-1",
                changeId: "chg-key",
                category: "merge",
                target: "green"
            )
            XCTFail("Expected stepUpKeyIdMismatch")
        } catch let error as StepUpKeyError {
            XCTAssertEqual(error, .stepUpKeyIdMismatch(expected: "pk_different", actual: info.keyID))
        }
        XCTAssertEqual(stepUpStore.signCallCount, 0)
    }

    @MainActor
    func testAppStateDefaultWiringUsesDeviceKeyStepUpProof() async throws {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockStepUpURLProtocol.self]
        let session = URLSession(configuration: config)
        let gateClient = GateDiscoveryAndDecisionClient(session: session)

        let legacyStore = SoftwareDeviceKeyStore()
        let legacyInfo = try legacyStore.enrollNewKey()
        let stepUpStore = SoftwareStepUpKeyStore()
        let stepUpClient = MockStepUpClient()
        stepUpClient.challengeHandler = { req, _, _ in
            let info = try XCTUnwrap(stepUpStore.peekExistingKeyInfo())
            return TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: info.keyID,
                challenge: "chal-appstate-1",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }
        let provider = DeviceKeyStepUpProvider(
            client: stepUpClient,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        let suiteName = "DeviceKeyStepUpAppState-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let state = AppState(
            tierOverrideStepUpProvider: provider,
            stepUpKeyStore: stepUpStore,
            keyStore: legacyStore,
            gateClient: gateClient,
            userDefaults: defaults
        )
        state.endpoint = "https://gate.example.test"
        state.setPairingStateForTesting(
            .paired(
                PairingRecord(
                    deviceId: "dev-ios-1",
                    rpId: "gate.example.test",
                    keyId: legacyInfo.keyID,
                    pairedAt: fixedDate
                )
            )
        )
        let initialJSON = """
        {
          "schema_version": "tier_overrides_v1",
          "policy_generation": 1,
          "categories": [
            {"category": "merge", "effective_tier": "orange", "seeded_default": "orange", "overridden": false}
          ],
          "effective": {"merge": "orange"},
          "seeded_defaults": {"merge": "orange"}
        }
        """
        state.tierOverridesResponse = try JSONDecoder().decode(TierOverridesResponse.self, from: Data(initialJSON.utf8))

        MockStepUpURLProtocol.handler = { req, _ in
            let respJSON = """
            {
              "schema_version": "tier_overrides_v1",
              "policy_generation": 2,
              "categories": [
                {"category": "merge", "effective_tier": "green", "seeded_default": "orange", "overridden": true}
              ],
              "effective": {"merge": "green"},
              "seeded_defaults": {"merge": "orange"}
            }
            """
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(respJSON.utf8))
        }

        await state.updateTierOverride(category: "merge", targetTier: .green, resetToDefault: false)
        XCTAssertNil(state.tierOverridesErrorMessage)
        XCTAssertEqual(state.tierOverridesResponse?.policyGeneration, 2)
        let body = try XCTUnwrap(MockStepUpURLProtocol.lastBody)
        let decoded = try JSONDecoder().decode(UpdateTierOverrideRequest.self, from: body)
        XCTAssertNil(decoded.passkeyAssertion)
        XCTAssertEqual(decoded.deviceKeyStepUp?.challenge, "chal-appstate-1")
        XCTAssertNotNil(decoded.deviceKeyStepUp?.signatureDerB64)
    }
}
