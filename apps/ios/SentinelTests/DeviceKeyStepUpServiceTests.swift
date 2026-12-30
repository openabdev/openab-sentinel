import CryptoKit
import LocalAuthentication
import Security
import XCTest
@testable import Sentinel

private final class MockStepUpClient: DeviceKeyStepUpClientProtocol {
    var keyChallengeHandler: ((StepUpKeyChallengeRequest, String, String?) throws -> StepUpKeyChallengeResponse)?
    var registerHandler: ((RegisterStepUpKeyRequest, String, String?) throws -> RegisterStepUpKeyResponse)?
    var challengeHandler: ((TierOverrideStepUpChallengeRequest, String, String?) throws -> TierOverrideStepUpChallengeResponse)?

    private(set) var keyChallengeRequests: [StepUpKeyChallengeRequest] = []
    private(set) var registerRequests: [RegisterStepUpKeyRequest] = []
    private(set) var challengeRequests: [TierOverrideStepUpChallengeRequest] = []

    func requestKeyChallenge(
        _ request: StepUpKeyChallengeRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> StepUpKeyChallengeResponse {
        keyChallengeRequests.append(request)
        if let keyChallengeHandler {
            return try keyChallengeHandler(request, endpointRaw, bearerToken)
        }
        let host = URLComponents(string: endpointRaw)?.host ?? "gate.example.test"
        return StepUpKeyChallengeResponse(
            rpId: host,
            deviceId: request.deviceId,
            challenge: "key-chal-\(keyChallengeRequests.count)",
            expiresAt: "2026-12-30T09:02:00Z"
        )
    }

    func registerStepUpKey(
        _ request: RegisterStepUpKeyRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse {
        registerRequests.append(request)
        guard let registerHandler else {
            let reason = request.rotationReason ?? .initial
            return RegisterStepUpKeyResponse(
                rpId: request.rpId,
                deviceId: request.deviceId,
                stepUpKeyId: request.stepUpKeyId,
                registeredAt: "2026-12-30T09:00:00Z",
                rotated: reason != .initial,
                rotationReason: reason,
                broadcast: BroadcastResult()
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
            challenge: "key-chal-1",
            rotationReason: .initial,
            signedAt: "2026-12-30T09:00:00Z"
        )
        let expected = [
            "sentinel-gate-step-up-key-register-v1",
            "gate.example.test",
            "dev-1",
            "pk_legacy",
            "pk_stepup",
            "BAAA",
            "key-chal-1",
            "initial",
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
                challenge: "key-chal-1",
                rotationReason: .initial,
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
                challenge: "key-chal-1",
                rotationReason: .invalidationRecovery,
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
            challenge: "key-chal-1",
            signedAt: "2026-12-30T09:00:00Z"
        )
        let expected = [
            "sentinel-gate-step-up-key-pop-v1",
            "gate.example.test",
            "dev-1",
            "pk_stepup",
            "BAAA",
            "key-chal-1",
            "2026-12-30T09:00:00Z"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)

        XCTAssertThrowsError(
            try StepUpKeyPopCanonicalPayload.buildPreimage(
                rpId: "gate.example.test",
                deviceId: "dev-1",
                stepUpKeyId: "pk_stepup\r",
                stepUpPublicKeyX963B64: "BAAA",
                challenge: "key-chal-1",
                signedAt: "2026-12-30T09:00:00Z"
            )
        )
    }

    func testRotatePrevCanonicalPreimageExactBytesAndValidation() throws {
        let data = try StepUpKeyRotatePrevCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            prevStepUpKeyId: "pk_old",
            stepUpKeyId: "pk_new",
            stepUpPublicKeyX963B64: "BAAA",
            challenge: "key-chal-9",
            signedAt: "2026-12-30T09:00:00Z"
        )
        let expected = [
            "sentinel-gate-step-up-key-rotate-prev-v1",
            "gate.example.test",
            "dev-1",
            "pk_old",
            "pk_new",
            "BAAA",
            "key-chal-9",
            "2026-12-30T09:00:00Z"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(data: data, encoding: .utf8), expected)

        XCTAssertThrowsError(
            try StepUpKeyRotatePrevCanonicalPayload.buildPreimage(
                rpId: "gate.example.test",
                deviceId: "dev-1",
                prevStepUpKeyId: "",
                stepUpKeyId: "pk_new",
                stepUpPublicKeyX963B64: "BAAA",
                challenge: "key-chal-9",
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
        let keyChalReq = StepUpKeyChallengeRequest(deviceId: "dev-1")
        let keyChalObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(keyChalReq)) as? [String: Any]
        )
        XCTAssertEqual(Set(keyChalObj.keys), ["device_id"])

        let regReq = RegisterStepUpKeyRequest(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            keyId: "pk_legacy",
            stepUpKeyId: "pk_stepup",
            stepUpPublicKeyX963B64: "BAAA",
            challenge: "key-chal-1",
            rotationReason: .initial,
            signedAt: "2026-12-30T09:00:00Z",
            deviceSignatureDerB64: "ZGV2",
            stepUpPopSignatureDerB64: "cG9w",
            previousStepUpSignatureDerB64: nil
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
                "challenge",
                "rotation_reason",
                "signed_at",
                "device_signature_der_b64",
                "step_up_pop_signature_der_b64"
            ]
        )
        XCTAssertEqual(regObj["rotation_reason"] as? String, "initial")
        XCTAssertNil(regObj["previous_step_up_signature_der_b64"])

        let volReq = RegisterStepUpKeyRequest(
            rpId: "gate.example.test",
            deviceId: "dev-1",
            keyId: "pk_legacy",
            stepUpKeyId: "pk_stepup_2",
            stepUpPublicKeyX963B64: "BAAA",
            challenge: "key-chal-2",
            rotationReason: .voluntary,
            signedAt: "2026-12-30T09:00:00Z",
            deviceSignatureDerB64: "ZGV2",
            stepUpPopSignatureDerB64: "cG9w",
            previousStepUpSignatureDerB64: "cHJldg=="
        )
        let volObj = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(volReq)) as? [String: Any]
        )
        XCTAssertEqual(volObj["rotation_reason"] as? String, "voluntary")
        XCTAssertEqual(volObj["previous_step_up_signature_der_b64"] as? String, "cHJldg==")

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
            let stepUpInfo = try XCTUnwrap(try stepUpStore.peekExistingKeyInfo())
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
        XCTAssertEqual(client.keyChallengeRequests.count, 1)
        XCTAssertEqual(client.registerRequests.count, 1)
        XCTAssertEqual(client.challengeRequests.count, 1)
        // Two step-up signatures: PoP during registration + challenge proof for downgrade
        XCTAssertEqual(stepUpStore.signCallCount, 2)

        let reg = try XCTUnwrap(client.registerRequests.first)
        XCTAssertEqual(reg.keyId, legacyInfo.keyID)
        XCTAssertNotEqual(reg.stepUpKeyId, legacyInfo.keyID)
        XCTAssertEqual(reg.challenge, "key-chal-1")
        XCTAssertEqual(reg.rotationReason, .initial)
        XCTAssertNil(reg.previousStepUpSignatureDerB64)
        let stepUpX963 = try XCTUnwrap(Data(base64Encoded: reg.stepUpPublicKeyX963B64))
        let stepUpPub = try P256.Signing.PublicKey(x963Representation: stepUpX963)

        // Verify legacy device key signature over preimage 1
        let regPreimage = try StepUpKeyRegisterCanonicalPayload.buildPreimage(
            rpId: reg.rpId,
            deviceId: reg.deviceId,
            keyId: reg.keyId,
            stepUpKeyId: reg.stepUpKeyId,
            stepUpPublicKeyX963B64: reg.stepUpPublicKeyX963B64,
            challenge: reg.challenge,
            rotationReason: try XCTUnwrap(reg.rotationReason),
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
            challenge: reg.challenge,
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
            let activeKey = try XCTUnwrap(try stepUpStore.peekExistingKeyInfo())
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
        XCTAssertEqual(client.keyChallengeRequests.count, 1)
        XCTAssertEqual(client.registerRequests.count, 1)
        XCTAssertEqual(client.registerRequests.first?.rotationReason, .invalidationRecovery)
        XCTAssertEqual(client.registerRequests.first?.challenge, "key-chal-1")
        XCTAssertNil(client.registerRequests.first?.previousStepUpSignatureDerB64)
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
            let info = try XCTUnwrap(try stepUpStore.peekExistingKeyInfo())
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

    func testDeterministicErrorMappingNeverUsesSubstringOrRotatesOnUnknownCodes() {
        let laDomain = LAError.errorDomain
        let osDomain = NSOSStatusErrorDomain

        // User cancel / auth failure -> ownerPresenceDenied (never rotate)
        for code in [
            LAError.Code.userCancel.rawValue,
            LAError.Code.systemCancel.rawValue,
            LAError.Code.appCancel.rawValue,
            LAError.Code.userFallback.rawValue,
            LAError.Code.authenticationFailed.rawValue
        ] {
            let mapped = SecureEnclaveStepUpKeyStore.mapSigningError(
                domain: laDomain,
                code: code,
                description: "ACL biometry invalidated"
            )
            XCTAssertTrue(mapped is SigningError, "Expected SigningError for LAError code \(code)")
            XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(mapped), "LAError \(code) must never rotate")
        }

        // biometryLockout -> biometricsUnavailable (never rotate)
        let lockout = SecureEnclaveStepUpKeyStore.mapSigningError(
            domain: laDomain,
            code: LAError.Code.biometryLockout.rawValue,
            description: "Biometry locked out"
        )
        if case SigningError.biometricsUnavailable = lockout {
            XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(lockout))
        } else {
            XCTFail("Expected biometricsUnavailable for biometryLockout, got \(lockout)")
        }

        // biometryNotEnrolled / notAvailable / passcodeNotSet / notInteractive -> biometricsUnavailable (never rotate)
        for code in [
            LAError.Code.biometryNotEnrolled.rawValue,
            LAError.Code.biometryNotAvailable.rawValue,
            LAError.Code.passcodeNotSet.rawValue,
            LAError.Code.notInteractive.rawValue
        ] {
            let mapped = SecureEnclaveStepUpKeyStore.mapSigningError(domain: laDomain, code: code, description: "unavailable")
            if case SigningError.biometricsUnavailable = mapped {
                XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(mapped))
            } else {
                XCTFail("Expected biometricsUnavailable for LAError \(code), got \(mapped)")
            }
        }

        // invalidContext -> signingFailed (never rotate)
        let invalidCtx = SecureEnclaveStepUpKeyStore.mapSigningError(
            domain: laDomain,
            code: LAError.Code.invalidContext.rawValue,
            description: "context invalidated"
        )
        if case SigningError.signingFailed = invalidCtx {
            XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(invalidCtx))
        } else {
            XCTFail("Expected signingFailed for invalidContext, got \(invalidCtx)")
        }

        // errSecAuthFailed & errSecUserCanceled -> ownerPresenceDenied (never rotate)
        for code in [errSecUserCanceled, errSecAuthFailed] {
            let mapped = SecureEnclaveStepUpKeyStore.mapSigningError(
                domain: osDomain,
                code: Int(code),
                description: "biometry ACL invalidated"
            )
            if case SigningError.ownerPresenceDenied = mapped {
                XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(mapped))
            } else {
                XCTFail("Expected ownerPresenceDenied for OSStatus \(code), got \(mapped)")
            }
        }

        // errSecInteractionNotAllowed (-25308) -> biometricsUnavailable (never rotate)
        let notAllowed = SecureEnclaveStepUpKeyStore.mapSigningError(
            domain: osDomain,
            code: Int(errSecInteractionNotAllowed),
            description: "interaction not allowed"
        )
        if case SigningError.biometricsUnavailable = notAllowed {
            XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(notAllowed))
        } else {
            XCTFail("Expected biometricsUnavailable for -25308, got \(notAllowed)")
        }

        // errSecItemNotFound (-25300) -> keyInvalidated (only code allowed to rotate)
        let notFound = SecureEnclaveStepUpKeyStore.mapSigningError(
            domain: osDomain,
            code: Int(errSecItemNotFound),
            description: "item not found"
        )
        XCTAssertTrue(DeviceKeyStepUpProvider.isKeyInvalidated(notFound))

        // Unknown OSStatus with misleading substring -> signingFailed (never rotate)
        let unknownOS = SecureEnclaveStepUpKeyStore.mapSigningError(
            domain: osDomain,
            code: -99999,
            description: "ACL biometry invalidated"
        )
        if case SigningError.signingFailed = unknownOS {
            XCTAssertFalse(DeviceKeyStepUpProvider.isKeyInvalidated(unknownOS))
        } else {
            XCTFail("Expected signingFailed for unknown OSStatus, got \(unknownOS)")
        }
    }

    func testRejectsActionBindingMismatchBeforeBiometricPrompt() async throws {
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
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: info.keyID,
                challenge: "chal-swapped",
                actionBinding: TierOverrideActionBinding(
                    changeId: req.actionBinding.changeId,
                    category: "delete",
                    target: "green"
                ),
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }
        do {
            _ = try await provider.obtainStepUpProof(
                endpointRaw: "https://gate.example.test",
                rpId: "gate.example.test",
                deviceId: "dev-ios-1",
                changeId: "chg-swap",
                category: "merge",
                target: "green"
            )
            XCTFail("Expected actionBindingMismatch")
        } catch let error as StepUpKeyError {
            XCTAssertEqual(
                error,
                .actionBindingMismatch(
                    expected: TierOverrideActionBinding(changeId: "chg-swap", category: "merge", target: "green"),
                    actual: TierOverrideActionBinding(changeId: "chg-swap", category: "delete", target: "green")
                )
            )
        }
        XCTAssertEqual(stepUpStore.signCallCount, 0, "Must fail closed before prompting for biometrics")
    }

    func testUsesRecordRPIdConsistentlyForRegistrationAndChallenge() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let stepUpStore = SoftwareStepUpKeyStore()
        let client = MockStepUpClient()
        client.keyChallengeHandler = { req, _, _ in
            StepUpKeyChallengeResponse(
                rpId: "sentinel.custom-rp.example",
                deviceId: req.deviceId,
                challenge: "key-chal-custom-rp",
                expiresAt: "2026-12-30T09:02:00Z"
            )
        }

        client.challengeHandler = { req, _, _ in
            let info = try XCTUnwrap(try stepUpStore.peekExistingKeyInfo())
            return TierOverrideStepUpChallengeResponse(
                rpId: "sentinel.custom-rp.example",
                deviceId: req.deviceId,
                stepUpKeyId: info.keyID,
                challenge: "chal-rp-consistent",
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
            endpointRaw: "https://proxy-host.example.test",
            rpId: "sentinel.custom-rp.example",
            deviceId: "dev-ios-1",
            changeId: "chg-rp-1",
            category: "merge",
            target: "green"
        )
        XCTAssertEqual(client.registerRequests.first?.rpId, "sentinel.custom-rp.example")
        if case .deviceKeyStepUp(let stepUpProof) = proof {
            XCTAssertEqual(stepUpProof.challenge, "chal-rp-consistent")
        } else {
            XCTFail("Expected deviceKeyStepUp proof")
        }
    }

    @MainActor
    func testUnpairWithoutPairedDeviceIdCleansUpStepUpKeyAndSurfacesFailure() async {
        final class SpyLegacyKeyStore: DeviceKeyStoring {
            var deleteCallCount = 0
            func peekExistingKeyInfo() -> DeviceKeyInfo? {
                DeviceKeyInfo(keyID: "pk_legacy_orphan", publicKeyX963Base64: "BAAA", keySource: .secureEnclave)
            }
            func loadExistingKeyInfo() throws -> DeviceKeyInfo {
                DeviceKeyInfo(keyID: "pk_legacy_orphan", publicKeyX963Base64: "BAAA", keySource: .secureEnclave)
            }
            func enrollNewKey() throws -> DeviceKeyInfo { throw SigningError.keyGenerationFailed("unused") }
            func sign(preimage: Data) throws -> Data { throw SigningError.signingFailed("unused") }
            func deleteKey() throws { deleteCallCount += 1 }
        }
        final class FailingDeleteStepUpKeyStore: StepUpKeyStoring {
            var deleteCallCount = 0
            func peekExistingKeyInfo() throws -> DeviceKeyInfo? {
                DeviceKeyInfo(keyID: "pk_stepup_orphan", publicKeyX963Base64: "BAAA", keySource: .secureEnclave)
            }
            func loadExistingKeyInfo() throws -> DeviceKeyInfo {
                DeviceKeyInfo(keyID: "pk_stepup_orphan", publicKeyX963Base64: "BAAA", keySource: .secureEnclave)
            }
            func enrollNewKey() throws -> DeviceKeyInfo { throw SigningError.keyGenerationFailed("unused") }
            func sign(preimage: Data, localizedReason: String) async throws -> Data { throw SigningError.signingFailed("unused") }
            func promote(from stagedStore: StepUpKeyStoring) throws {}
            func deleteKey() throws {
                deleteCallCount += 1
                throw SigningError.signingFailed("Keychain delete failed")
            }
        }

        let legacySpy = SpyLegacyKeyStore()
        let failingStore = FailingDeleteStepUpKeyStore()
        let suiteName = "StepUpCleanup-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let state = AppState(
            stepUpKeyStore: failingStore,
            keyStore: legacySpy,
            userDefaults: defaults
        )
        await state.unpairDevice()
        XCTAssertEqual(legacySpy.deleteCallCount, 1, "Legacy device key must also be deleted when unpaired")
        XCTAssertEqual(failingStore.deleteCallCount, 1, "Step-up key must be deleted when unpaired")
        if case .pendingLocalCleanup(let keyId, _) = state.pairingState {
            XCTAssertEqual(keyId, "pk_legacy_orphan")
        } else {
            XCTFail("Expected pendingLocalCleanup when step-up key delete fails, got \(state.pairingState)")
        }
    }

    func testPeekExistingKeyInfoReturnsNilOnlyOnKeyNotEnrolledAndPropagatesOtherErrors() async throws {
        let missing = try SecureEnclaveStepUpKeyStore.peekKeyInfo {
            throw SigningError.keyNotEnrolled
        }
        XCTAssertNil(missing)

        XCTAssertThrowsError(
            try SecureEnclaveStepUpKeyStore.peekKeyInfo {
                throw SigningError.signingFailed("Keychain access error")
            }
        )

        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let stepUpStore = SoftwareStepUpKeyStore()
        stepUpStore.peekError = SigningError.biometricsUnavailable("OSStatus -25308")
        let client = MockStepUpClient()
        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            nowProvider: { self.fixedDate }
        )

        do {
            _ = try await provider.obtainStepUpProof(
                endpointRaw: "https://gate.example.test",
                rpId: "gate.example.test",
                deviceId: "dev-ios-1",
                changeId: "chg-peek-err",
                category: "merge",
                target: "green"
            )
            XCTFail("Expected non-keyNotEnrolled peek error to propagate")
        } catch let error as SigningError {
            XCTAssertEqual(error, .biometricsUnavailable("OSStatus -25308"))
        }
        XCTAssertEqual(stepUpStore.enrollCallCount, 0, "Must never enroll when peek fails with non-keyNotEnrolled error")
    }

    @MainActor
    func testAppStateProductionInvalidationRecoveryAndVoluntaryRotation() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        let legacyInfo = try legacyStore.enrollNewKey()
        let oldKey = P256.Signing.PrivateKey()
        let stepUpStore = SoftwareStepUpKeyStore(privateKey: oldKey)
        let oldInfo = SoftwareStepUpKeyStore.keyInfo(for: oldKey)
        let client = MockStepUpClient()
        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: stepUpStore,
            stagingKeyStoreFactory: { SoftwareStepUpKeyStore() },
            nowProvider: { self.fixedDate }
        )

        let suiteName = "StepUpProdActions-\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let state = AppState(
            tierOverrideStepUpProvider: provider,
            stepUpKeyStore: stepUpStore,
            keyStore: legacyStore,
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

        // 1. Production voluntary rotation action (co-signed by active old key)
        await state.rotateStepUpKeyVoluntarily()
        XCTAssertNil(state.tierOverridesErrorMessage)
        XCTAssertNotNil(state.tierOverridesStepUpStatusMessage)
        let volReg = try XCTUnwrap(client.registerRequests.first)
        XCTAssertEqual(volReg.rotationReason, .voluntary)
        XCTAssertNotNil(volReg.previousStepUpSignatureDerB64)
        let prevSigDER = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(volReg.previousStepUpSignatureDerB64)))
        let prevSig = try P256.Signing.ECDSASignature(derRepresentation: prevSigDER)
        let prevPreimage = try StepUpKeyRotatePrevCanonicalPayload.buildPreimage(
            rpId: volReg.rpId,
            deviceId: volReg.deviceId,
            prevStepUpKeyId: oldInfo.keyID,
            stepUpKeyId: volReg.stepUpKeyId,
            stepUpPublicKeyX963B64: volReg.stepUpPublicKeyX963B64,
            challenge: volReg.challenge,
            signedAt: volReg.signedAt
        )
        XCTAssertTrue(oldKey.publicKey.isValidSignature(prevSig, for: prevPreimage))

        // 2. Production user-initiated invalidation recovery action (legacy device key + new PoP, no old co-sign)
        await state.recoverStepUpKey()
        XCTAssertNil(state.tierOverridesErrorMessage)
        XCTAssertNotNil(state.tierOverridesStepUpStatusMessage)
        XCTAssertEqual(client.registerRequests.count, 2)
        let recReg = client.registerRequests[1]
        XCTAssertEqual(recReg.rotationReason, .invalidationRecovery)
        XCTAssertNil(recReg.previousStepUpSignatureDerB64)
        XCTAssertNotEqual(recReg.stepUpKeyId, oldInfo.keyID)
    }

    func testVoluntaryRotationIncludesPreviousStepUpKeyCoSignature() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let oldKey = P256.Signing.PrivateKey()
        let oldStore = SoftwareStepUpKeyStore(privateKey: oldKey)
        let oldInfo = SoftwareStepUpKeyStore.keyInfo(for: oldKey)
        let newStore = SoftwareStepUpKeyStore()
        let client = MockStepUpClient()
        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: oldStore,
            nowProvider: { self.fixedDate }
        )

        let resp = try await provider.rotateStepUpKeyVoluntarily(
            endpointRaw: "https://gate.example.test",
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            newKeyStore: newStore
        )
        XCTAssertTrue(resp.rotated)
        XCTAssertEqual(resp.rotationReason, .voluntary)
        XCTAssertEqual(client.keyChallengeRequests.count, 1)
        let reg = try XCTUnwrap(client.registerRequests.first)
        XCTAssertEqual(reg.rotationReason, .voluntary)
        XCTAssertEqual(reg.challenge, "key-chal-1")
        let prevSigB64 = try XCTUnwrap(reg.previousStepUpSignatureDerB64)
        let prevSigDER = try XCTUnwrap(Data(base64Encoded: prevSigB64))
        let prevSig = try P256.Signing.ECDSASignature(derRepresentation: prevSigDER)
        let prevPreimage = try StepUpKeyRotatePrevCanonicalPayload.buildPreimage(
            rpId: reg.rpId,
            deviceId: reg.deviceId,
            prevStepUpKeyId: oldInfo.keyID,
            stepUpKeyId: reg.stepUpKeyId,
            stepUpPublicKeyX963B64: reg.stepUpPublicKeyX963B64,
            challenge: reg.challenge,
            signedAt: reg.signedAt
        )
        XCTAssertTrue(oldKey.publicKey.isValidSignature(prevSig, for: prevPreimage))
    }

    func testVoluntaryRotationPromotesNewKeyAndScopesMetadataCache() async throws {
        // 1. Metadata cache accounts are strictly scoped by keyTag (zero cross-tag pollution).
        let accV1 = SecureEnclaveStepUpKeyStore.metadataAccount(for: SecureEnclaveStepUpKeyStore.defaultKeyTag)
        let accV2 = SecureEnclaveStepUpKeyStore.metadataAccount(for: SecureEnclaveStepUpKeyStore.alternateKeyTag)
        XCTAssertNotEqual(accV1, accV2)

        // 2. End-to-end promotion: after voluntary rotation succeeds, subsequent obtainStepUpProof
        //    must use the NEW key and fail verification against the OLD public key.
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let oldKey = P256.Signing.PrivateKey()
        let activeStore = SoftwareStepUpKeyStore(privateKey: oldKey)
        let oldInfo = SoftwareStepUpKeyStore.keyInfo(for: oldKey)
        let stagingStore = SoftwareStepUpKeyStore()
        let client = MockStepUpClient()

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: activeStore,
            stagingKeyStoreFactory: { stagingStore },
            nowProvider: { self.fixedDate }
        )

        let rotResp = try await provider.rotateStepUpKeyVoluntarily(
            endpointRaw: "https://gate.example.test",
            rpId: "gate.example.test",
            deviceId: "dev-ios-1"
        )
        let newKeyId = rotResp.stepUpKeyId
        XCTAssertNotEqual(newKeyId, oldInfo.keyID)
        XCTAssertEqual(try activeStore.peekExistingKeyInfo()?.keyID, newKeyId)
        XCTAssertNil(try stagingStore.peekExistingKeyInfo(), "Staging store should be emptied on promotion")

        let newPubX963 = try XCTUnwrap(Data(base64Encoded: try XCTUnwrap(client.registerRequests.first?.stepUpPublicKeyX963B64)))
        let newPubKey = try P256.Signing.PublicKey(x963Representation: newPubX963)

        client.challengeHandler = { req, _, _ in
            let currentKeyId = try XCTUnwrap(try activeStore.peekExistingKeyInfo()?.keyID)
            XCTAssertEqual(currentKeyId, newKeyId)
            return TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: currentKeyId,
                challenge: "chal-after-promote",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }

        let proof = try await provider.obtainStepUpProof(
            endpointRaw: "https://gate.example.test",
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            changeId: "chg-post-rot",
            category: "merge",
            target: "green"
        )
        guard case .deviceKeyStepUp(let stepUpProof) = proof else {
            return XCTFail("Expected deviceKeyStepUp proof")
        }
        let preimage = try TierOverrideStepUpCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            stepUpKeyId: newKeyId,
            changeId: "chg-post-rot",
            category: "merge",
            target: "green",
            challenge: "chal-after-promote"
        )
        let sigDER = try XCTUnwrap(Data(base64Encoded: stepUpProof.signatureDerB64))
        let sig = try P256.Signing.ECDSASignature(derRepresentation: sigDER)
        XCTAssertTrue(newPubKey.isValidSignature(sig, for: preimage), "Post-rotation proof must verify against NEW key")
        XCTAssertFalse(oldKey.publicKey.isValidSignature(sig, for: preimage), "Post-rotation proof must NOT verify against OLD key")
    }

    func testFailedVoluntaryRotationKeepsOldActiveKeyAndDiscardsStaging() async throws {
        let legacyStore = SoftwareDeviceKeyStore()
        _ = try legacyStore.enrollNewKey()
        let oldKey = P256.Signing.PrivateKey()
        let activeStore = SoftwareStepUpKeyStore(privateKey: oldKey)
        let oldInfo = SoftwareStepUpKeyStore.keyInfo(for: oldKey)
        let stagingStore = SoftwareStepUpKeyStore()
        let client = MockStepUpClient()
        client.registerHandler = { _, _, _ in
            throw PairingError.httpError(statusCode: 500, code: "server_error", message: "Simulated rejection")
        }

        let provider = DeviceKeyStepUpProvider(
            client: client,
            legacyKeyStore: legacyStore,
            stepUpKeyStore: activeStore,
            stagingKeyStoreFactory: { stagingStore },
            nowProvider: { self.fixedDate }
        )

        do {
            _ = try await provider.rotateStepUpKeyVoluntarily(
                endpointRaw: "https://gate.example.test",
                rpId: "gate.example.test",
                deviceId: "dev-ios-1"
            )
            XCTFail("Expected voluntary rotation failure")
        } catch {
            // expected
        }

        XCTAssertEqual(stagingStore.deleteCallCount, 1, "Staging key must be discarded on failure")
        XCTAssertEqual(try activeStore.peekExistingKeyInfo()?.keyID, oldInfo.keyID, "Active key metadata must remain OLD key")

        client.challengeHandler = { req, _, _ in
            TierOverrideStepUpChallengeResponse(
                rpId: "gate.example.test",
                deviceId: req.deviceId,
                stepUpKeyId: oldInfo.keyID,
                challenge: "chal-old-intact",
                actionBinding: req.actionBinding,
                expiresAt: "2026-12-30T09:05:00Z"
            )
        }
        let proof = try await provider.obtainStepUpProof(
            endpointRaw: "https://gate.example.test",
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            changeId: "chg-after-fail",
            category: "merge",
            target: "green"
        )
        guard case .deviceKeyStepUp(let stepUpProof) = proof else {
            return XCTFail("Expected deviceKeyStepUp proof")
        }
        let preimage = try TierOverrideStepUpCanonicalPayload.buildPreimage(
            rpId: "gate.example.test",
            deviceId: "dev-ios-1",
            stepUpKeyId: oldInfo.keyID,
            changeId: "chg-after-fail",
            category: "merge",
            target: "green",
            challenge: "chal-old-intact"
        )
        let sigDER = try XCTUnwrap(Data(base64Encoded: stepUpProof.signatureDerB64))
        let sig = try P256.Signing.ECDSASignature(derRepresentation: sigDER)
        XCTAssertTrue(oldKey.publicKey.isValidSignature(sig, for: preimage), "Old key must remain active and usable after failed rotation")
    }
}
