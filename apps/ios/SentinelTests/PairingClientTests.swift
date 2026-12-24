import CryptoKit
import XCTest
@testable import Sentinel

private final class MockPairingURLProtocol: URLProtocol {
    static var handler: ((URLRequest) throws -> (HTTPURLResponse, Data))?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        guard let handler = Self.handler else {
            client?.urlProtocol(self, didFailWithError: URLError(.badServerResponse))
            return
        }
        do {
            let (response, data) = try handler(request)
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: data)
            client?.urlProtocolDidFinishLoading(self)
        } catch {
            client?.urlProtocol(self, didFailWithError: error)
        }
    }

    override func stopLoading() {}
}

final class PairingClientTests: XCTestCase {
    private func makeMockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockPairingURLProtocol.self]
        return URLSession(configuration: config)
    }

    override func tearDown() {
        MockPairingURLProtocol.handler = nil
        super.tearDown()
    }

    private func readBodyData(from request: URLRequest) -> Data {
        if let body = request.httpBody {
            return body
        }
        guard let stream = request.httpBodyStream else { return Data() }
        stream.open()
        defer { stream.close() }
        var data = Data()
        let bufferSize = 4096
        let buffer = UnsafeMutablePointer<UInt8>.allocate(capacity: bufferSize)
        defer { buffer.deallocate() }
        while stream.hasBytesAvailable {
            let count = stream.read(buffer, maxLength: bufferSize)
            if count <= 0 { break }
            data.append(buffer, count: count)
        }
        return data
    }

    private func makeIsolatedDefaults() -> (UserDefaults, String) {
        let suiteName = "sentinel.pairing.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        return (defaults, suiteName)
    }

    private func optionsResponse(for request: URLRequest, tailnetIdentity: String = "pahud@example.com") throws -> (HTTPURLResponse, Data) {
        let respObj: [String: Any] = [
            "rp_id": "sentinel.tailnet.ts.net",
            "rp_name": "Sentinel Gate",
            "challenge": "test-challenge-base64url",
            "tailnet_identity": tailnetIdentity,
            "expires_at": "2026-12-23T19:00:00Z"
        ]
        let data = try JSONSerialization.data(withJSONObject: respObj)
        let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
        return (http, data)
    }

    func testCanonicalPairingPreimageMatchesFrozen138Format() throws {
        let preimage = try PairingCanonicalPayload.buildPreimage(
            rpId: "sentinel.tailnet.ts.net",
            tailnetIdentity: "alice@example.com",
            deviceId: "ios_abc123",
            keyId: "pk_0123456789abcdef",
            challenge: "Y2hhbGxlbmdl"
        )
        let expected = [
            "sentinel-gate-pairing-v1",
            "sentinel.tailnet.ts.net",
            "alice@example.com",
            "ios_abc123",
            "pk_0123456789abcdef",
            "Y2hhbGxlbmdl"
        ].joined(separator: "\n") + "\n"
        XCTAssertEqual(String(decoding: preimage, as: UTF8.self), expected)
    }

    func testCanonicalPairingPreimageRejectsEmptyAndNewlines() {
        XCTAssertThrowsError(
            try PairingCanonicalPayload.buildPreimage(
                rpId: "",
                tailnetIdentity: "alice@example.com",
                deviceId: "ios_1",
                keyId: "pk_1",
                challenge: "chal"
            )
        )
        XCTAssertThrowsError(
            try PairingCanonicalPayload.buildPreimage(
                rpId: "sentinel.tailnet.ts.net",
                tailnetIdentity: "alice\n@example.com",
                deviceId: "ios_1",
                keyId: "pk_1",
                challenge: "chal"
            )
        )
        XCTAssertThrowsError(
            try PairingCanonicalPayload.buildPreimage(
                rpId: "sentinel.tailnet.ts.net",
                tailnetIdentity: "alice@example.com",
                deviceId: "ios_1",
                keyId: "pk_1",
                challenge: "chal\r"
            )
        )
    }

    func testFullPairingRoundTripVerifiesPoPSignatureAndPersistsDeviceId() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        var capturedPaths: [String] = []
        var verifiedPoP = false
        var enrolledDeviceId: String?

        MockPairingURLProtocol.handler = { request in
            let path = request.url?.path ?? ""
            capturedPaths.append(path)
            let bodyData = self.readBodyData(from: request)

            if path == "/api/v1/pairing/options" {
                XCTAssertEqual(request.httpMethod, "POST")
                let json = try JSONSerialization.jsonObject(with: bodyData) as? [String: Any]
                XCTAssertEqual(json?["device_name"] as? String, "Pahud iPhone")
                XCTAssertNil(json?["device_label"])
                return try self.optionsResponse(for: request)
            }

            if path == "/api/v1/pairing/complete" {
                XCTAssertEqual(request.httpMethod, "POST")
                let json = try XCTUnwrap(JSONSerialization.jsonObject(with: bodyData) as? [String: Any])
                let deviceId = try XCTUnwrap(json["device_id"] as? String)
                let keyId = try XCTUnwrap(json["key_id"] as? String)
                let pubB64 = try XCTUnwrap(json["public_key_x963_b64"] as? String)
                let challenge = try XCTUnwrap(json["challenge"] as? String)
                let sigB64 = try XCTUnwrap(json["challenge_signature_der_b64"] as? String)
                let simulated = try XCTUnwrap(json["simulated"] as? Bool)

                XCTAssertEqual(deviceId, "ios_test_device_01")
                XCTAssertEqual(challenge, "test-challenge-base64url")
                XCTAssertTrue(simulated, "SoftwareDeviceKeyStore must mark simulated = true")

                let preimage = try PairingCanonicalPayload.buildPreimage(
                    rpId: "sentinel.tailnet.ts.net",
                    tailnetIdentity: "pahud@example.com",
                    deviceId: deviceId,
                    keyId: keyId,
                    challenge: challenge
                )
                let pubBytes = try XCTUnwrap(Data(base64Encoded: pubB64))
                let pubKey = try P256.Signing.PublicKey(x963Representation: pubBytes)
                let sigBytes = try XCTUnwrap(Data(base64Encoded: sigB64))
                let sig = try P256.Signing.ECDSASignature(derRepresentation: sigBytes)
                verifiedPoP = pubKey.isValidSignature(sig, for: preimage)
                enrolledDeviceId = deviceId

                let profileObj: [String: Any] = [
                    "device_id": deviceId,
                    "tailnet_identity": "Pahud@Example.com",
                    "key_id": keyId,
                    "public_key_x963_b64": pubB64,
                    "passkey_credential_id": NSNull(),
                    "apns_token": NSNull(),
                    "apns_environment": NSNull(),
                    "enrolled_at": "2026-12-23T18:55:00Z",
                    "revoked": false
                ]
                let data = try JSONSerialization.data(withJSONObject: profileObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }

            XCTFail("Unexpected request path: \(path)")
            throw URLError(.unsupportedURL)
        }

        let client = PairingClient(
            session: session,
            keyStore: keyStore,
            deviceIdGenerator: { "ios_test_device_01" }
        )

        let initialSigning = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: keyStore,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let appState = await MainActor.run {
            AppState(
                signingService: initialSigning,
                pairingClient: client,
                keyStore: keyStore,
                apnsService: MockAPNsService(),
                userDefaults: defaults
            )
        }
        await MainActor.run {
            appState.endpoint = "https://sentinel.tailnet.ts.net/"
        }

        await appState.pairDevice(deviceName: "Pahud iPhone")

        XCTAssertEqual(capturedPaths, ["/api/v1/pairing/options", "/api/v1/pairing/complete"])
        XCTAssertTrue(verifiedPoP, "Pairing PoP signature must verify under submitted P-256 public key")
        XCTAssertEqual(enrolledDeviceId, "ios_test_device_01")

        let pairedRecord = await MainActor.run { appState.pairedRecord }
        XCTAssertEqual(pairedRecord?.deviceId, "ios_test_device_01")
        XCTAssertEqual(pairedRecord?.rpId, "sentinel.tailnet.ts.net")

        let signed = try await appState.signingService.signDecision(eventId: "evt_paired_1", decision: .deny)
        XCTAssertEqual(signed.deviceId, "ios_test_device_01")
        XCTAssertEqual(signed.rpId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_device_id"), "ios_test_device_01")
    }

    // F1: Already-paired device refuses re-pair without touching active key; 409 from server surfaces cleanly.
    func testRepairWhilePairedRefusesWithoutDestroyingActiveKeyAndHandles409() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let enrolledKey = try keyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_active_1", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(enrolledKey.keyID, forKey: "sentinel.paired_key_id")

        var networkCalled = false
        MockPairingURLProtocol.handler = { request in
            networkCalled = true
            let errObj: [String: Any] = [
                "error": ["code": "device_already_enrolled", "message": "already enrolled"]
            ]
            let data = try JSONSerialization.data(withJSONObject: errObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }

        let client = PairingClient(session: session, keyStore: keyStore)
        let signing = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: keyStore,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let appState = await MainActor.run {
            AppState(signingService: signing, pairingClient: client, keyStore: keyStore, userDefaults: defaults)
        }
        await MainActor.run {
            appState.endpoint = "https://sentinel.tailnet.ts.net"
        }

        await appState.pairDevice(deviceName: "Should Refuse")
        XCTAssertFalse(networkCalled, "Re-pair while already paired must refuse locally before calling server")
        let stillPaired = await MainActor.run { appState.pairedRecord }
        let canUnpair = await MainActor.run { appState.canUnpair }
        let bannerIsError = await MainActor.run { appState.statusBannerIsError }
        XCTAssertEqual(stillPaired?.deviceId, "ios_active_1")
        XCTAssertTrue(canUnpair)
        XCTAssertTrue(bannerIsError)

        // Active key must still be intact and sign cleanly.
        let signed = try await appState.signingService.signDecision(eventId: "evt_after_refuse", decision: .deny)
        XCTAssertEqual(signed.keyID, enrolledKey.keyID)

        // Also verify PairingClient surfaces HTTP 409 device_already_enrolled cleanly.
        MockPairingURLProtocol.handler = { request in
            if request.url?.path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            let errObj: [String: Any] = [
                "error": ["code": "device_already_enrolled", "message": "tailnet identity already enrolled"]
            ]
            let data = try JSONSerialization.data(withJSONObject: errObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        let unpairedClient = PairingClient(session: session, keyStore: SoftwareDeviceKeyStore())
        do {
            _ = try await unpairedClient.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected HTTP 409 error")
        } catch let error as PairingError {
            XCTAssertEqual(
                error,
                .httpError(statusCode: 409, code: "device_already_enrolled", message: "tailnet identity already enrolled")
            )
        }
    }

    // F2: Composition root shares ONE DeviceKeyStoring instance across AppState, PairingClient, and LocalAuthSigningService.
    func testAppStateDefaultCompositionSharesSingleKeyStoreInstance() async {
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let appState = await MainActor.run { AppState(userDefaults: defaults) }
        let appStore = await MainActor.run { appState.keyStore as AnyObject }
        let pairingClient = await MainActor.run { appState.pairingClient as? PairingClient }
        let localSigning = await MainActor.run { appState.signingService as? LocalAuthSigningService }

        XCTAssertNotNil(pairingClient)
        XCTAssertNotNil(localSigning)
        XCTAssertTrue(appStore === (pairingClient!.keyStore as AnyObject))
        XCTAssertTrue(appStore === (localSigning!.keyStore as AnyObject))
    }

    // F3: Persisted key_id is enforced at signing time and validated on launch restore.
    func testPersistedKeyIdEnforcedAtSignTimeAndLaunchRestore() async throws {
        let keyStore = SoftwareDeviceKeyStore()
        let firstKey = try keyStore.enrollNewKey()

        let mismatchedSigning = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: keyStore,
            rpId: "sentinel.tailnet.ts.net",
            deviceId: "ios_dev_1",
            expectedKeyId: "pk_wrong_expected_id",
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        do {
            _ = try await mismatchedSigning.signDecision(eventId: "evt_mismatch", decision: .deny)
            XCTFail("Expected keyIdMismatch when active key differs from expectedKeyId")
        } catch let error as SigningError {
            XCTAssertEqual(error, .keyIdMismatch(expected: "pk_wrong_expected_id", actual: firstKey.keyID))
        }

        // Launch restore with mismatched persisted key_id must keep signing fail-closed
        // while retaining metadata as a pendingRevoke tombstone (R2-F1).
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set("ios_dev_1", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set("pk_stale_key_id", forKey: "sentinel.paired_key_id")

        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                keyStore: keyStore,
                userDefaults: defaults
            )
        }
        let pendingRecord = await MainActor.run { appState.pendingRevokeRecord }
        let canUnpair = await MainActor.run { appState.canUnpair }
        let bannerIsError = await MainActor.run { appState.statusBannerIsError }
        XCTAssertEqual(pendingRecord?.deviceId, "ios_dev_1")
        XCTAssertEqual(pendingRecord?.keyId, "pk_stale_key_id")
        XCTAssertTrue(canUnpair)
        XCTAssertTrue(bannerIsError)
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_device_id"), "ios_dev_1")
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_key_id"), "pk_stale_key_id")
        XCTAssertTrue(defaults.bool(forKey: "sentinel.pending_revoke"))
        do {
            _ = try await appState.signingService.signDecision(eventId: "evt_blocked", decision: .deny)
            XCTFail("Expected deviceNotPaired while in pendingRevoke tombstone")
        } catch let error as SigningError {
            XCTAssertEqual(error, .deviceNotPaired)
        }
    }

    // F4: Redirects (302/307) fail closed and never forward PoP payloads.
    func testRedirectsFailClosedAndAreNotFollowed() async throws {
        let session = makeMockSession()
        for redirectCode in [302, 307] {
            var requestCount = 0
            MockPairingURLProtocol.handler = { request in
                requestCount += 1
                let http = HTTPURLResponse(
                    url: request.url!,
                    statusCode: redirectCode,
                    httpVersion: nil,
                    headerFields: ["Location": "http://evil.example.com/steal"]
                )!
                return (http, Data())
            }
            let client = PairingClient(session: session, keyStore: SoftwareDeviceKeyStore())
            do {
                _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
                XCTFail("Expected redirectRejected for HTTP \(redirectCode)")
            } catch let error as PairingError {
                XCTAssertEqual(error, .redirectRejected(statusCode: redirectCode, location: "http://evil.example.com/steal"))
            }
            XCTAssertEqual(requestCount, 1, "Must not follow HTTP \(redirectCode) redirect")
        }
    }

    // F5: Strict HTTP 201 on complete, tailnet_identity & public_key echo checks, revoke body validation.
    func testCompleteRequiresStrict201AndValidatesEchoedFields() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()

        // HTTP 200 on complete must be rejected (strict 201 required).
        MockPairingURLProtocol.handler = { request in
            if request.url?.path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
            let profileObj: [String: Any] = [
                "device_id": json["device_id"]!,
                "tailnet_identity": "pahud@example.com",
                "key_id": json["key_id"]!,
                "public_key_x963_b64": json["public_key_x963_b64"]!,
                "enrolled_at": "2026-12-23T18:55:00Z",
                "revoked": false
            ]
            let data = try JSONSerialization.data(withJSONObject: profileObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        let client = PairingClient(session: session, keyStore: keyStore)
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected HTTP 200 on complete to be rejected")
        } catch let error as PairingError {
            guard case .httpError(let code, _, _) = error else {
                return XCTFail("Expected httpError for 200 on complete, got \(error)")
            }
            XCTAssertEqual(code, 200)
        }

        // Mismatched tailnet_identity echo must be rejected.
        MockPairingURLProtocol.handler = { request in
            if request.url?.path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request, tailnetIdentity: "pahud@example.com")
            }
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
            let profileObj: [String: Any] = [
                "device_id": json["device_id"]!,
                "tailnet_identity": "attacker@example.com",
                "key_id": json["key_id"]!,
                "public_key_x963_b64": json["public_key_x963_b64"]!,
                "enrolled_at": "2026-12-23T18:55:00Z",
                "revoked": false
            ]
            let data = try JSONSerialization.data(withJSONObject: profileObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected enrollmentMismatch for wrong tailnet_identity")
        } catch let error as PairingError {
            XCTAssertEqual(error, .enrollmentMismatch("tailnet_identity mismatch"))
        }

        // Mismatched public_key_x963_b64 echo must be rejected.
        MockPairingURLProtocol.handler = { request in
            if request.url?.path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
            let profileObj: [String: Any] = [
                "device_id": json["device_id"]!,
                "tailnet_identity": "pahud@example.com",
                "key_id": json["key_id"]!,
                "public_key_x963_b64": "AAAA_MISMATCHED_KEY",
                "enrolled_at": "2026-12-23T18:55:00Z",
                "revoked": false
            ]
            let data = try JSONSerialization.data(withJSONObject: profileObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected enrollmentMismatch for wrong public_key_x963_b64")
        } catch let error as PairingError {
            XCTAssertEqual(error, .enrollmentMismatch("public_key_x963_b64 mismatch"))
        }
    }

    func testPairingFailsClosedOnHTTPErrors() async throws {
        let session = makeMockSession()
        for status in [400, 401, 403, 500] {
            MockPairingURLProtocol.handler = { request in
                let errObj: [String: Any] = [
                    "error": ["code": "rejected_\(status)", "message": "HTTP \(status) error"]
                ]
                let data = try JSONSerialization.data(withJSONObject: errObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }

            let client = PairingClient(session: session, keyStore: SoftwareDeviceKeyStore())
            do {
                _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
                XCTFail("Expected failure for HTTP \(status)")
            } catch let error as PairingError {
                guard case .httpError(let code, let errCode, _) = error else {
                    return XCTFail("Unexpected PairingError for HTTP \(status): \(error)")
                }
                XCTAssertEqual(code, status)
                XCTAssertEqual(errCode, "rejected_\(status)")
            }
        }
    }

    func testPairingFailsClosedOnMalformedJSONAndMissingFields() async throws {
        let session = makeMockSession()
        let client = PairingClient(session: session, keyStore: SoftwareDeviceKeyStore())

        MockPairingURLProtocol.handler = { request in
            let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (http, Data("{not json".utf8))
        }
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected invalidResponse for malformed JSON")
        } catch let error as PairingError {
            guard case .invalidResponse = error else {
                return XCTFail("Expected invalidResponse, got \(error)")
            }
        }

        MockPairingURLProtocol.handler = { request in
            let respObj: [String: Any] = [
                "rp_id": "sentinel.tailnet.ts.net",
                "rp_name": "Sentinel Gate",
                "challenge": "",
                "tailnet_identity": "pahud@example.com",
                "expires_at": "2026-12-23T19:00:00Z"
            ]
            let data = try JSONSerialization.data(withJSONObject: respObj)
            let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected missingRequiredField for empty challenge")
        } catch let error as PairingError {
            XCTAssertEqual(error, .missingRequiredField("challenge"))
        }
    }

    func testEndpointValidationRejectsInsecureAndMalformedURLs() {
        XCTAssertThrowsError(try PairingClient.validateBaseURL("http://sentinel.example.ts.net"))
        XCTAssertThrowsError(try PairingClient.validateBaseURL("ftp://sentinel.example.ts.net"))
        XCTAssertThrowsError(try PairingClient.validateBaseURL("not-a-url"))
        XCTAssertThrowsError(try PairingClient.validateBaseURL(""))
        XCTAssertNoThrow(try PairingClient.validateBaseURL("https://sentinel.example.ts.net/"))
        #if DEBUG
        XCTAssertNoThrow(try PairingClient.validateBaseURL("http://127.0.0.1:8080"))
        XCTAssertNoThrow(try PairingClient.validateBaseURL("http://localhost:8080"))
        #endif
    }

    func testUnpairDeletesKeyValidatesRevokeBodyAndDistinguishesRemoteFailure() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let enrolledKey = try keyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        var revokeCalled = false
        MockPairingURLProtocol.handler = { request in
            if request.httpMethod == "DELETE", request.url?.path == "/api/v1/devices/ios_paired_1" {
                revokeCalled = true
                let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_paired_1", "revoked": true])
                let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        defaults.set("ios_paired_1", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(enrolledKey.keyID, forKey: "sentinel.paired_key_id")

        let client = PairingClient(session: session, keyStore: keyStore)
        let signing = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: keyStore,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let appState = await MainActor.run {
            AppState(signingService: signing, pairingClient: client, keyStore: keyStore, userDefaults: defaults)
        }
        await MainActor.run {
            appState.endpoint = "https://sentinel.tailnet.ts.net"
        }

        await appState.unpairDevice()

        XCTAssertTrue(revokeCalled)
        XCTAssertThrowsError(try keyStore.loadExistingKeyInfo(), "Unpair must delete local key material")
        let afterState = await MainActor.run { appState.pairingState }
        let bannerIsError = await MainActor.run { appState.statusBannerIsError }
        XCTAssertEqual(afterState, .unpaired)
        XCTAssertFalse(bannerIsError)
        XCTAssertNil(defaults.string(forKey: "sentinel.paired_device_id"))

        do {
            _ = try await appState.signingService.signDecision(eventId: "evt_after_unpair", decision: .deny)
            XCTFail("Expected deviceNotPaired after unpairing")
        } catch let error as SigningError {
            XCTAssertEqual(error, .deviceNotPaired)
        }

        // Now verify remote revoke failure (revoked=false) still clears local key & flags error banner.
        let key2 = try keyStore.enrollNewKey()
        defaults.set("ios_paired_2", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(key2.keyID, forKey: "sentinel.paired_key_id")
        MockPairingURLProtocol.handler = { request in
            let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_paired_2", "revoked": false])
            let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (http, data)
        }
        let appState2 = await MainActor.run {
            AppState(signingService: signing, pairingClient: client, keyStore: keyStore, userDefaults: defaults)
        }
        await MainActor.run {
            appState2.endpoint = "https://sentinel.tailnet.ts.net"
        }
        await appState2.unpairDevice()

        XCTAssertThrowsError(try keyStore.loadExistingKeyInfo(), "Unpair must still delete local key on remote revoke failure")
        let banner2 = await MainActor.run { appState2.statusBanner ?? "" }
        let banner2IsError = await MainActor.run { appState2.statusBannerIsError }
        let pending2 = await MainActor.run { appState2.pendingRevokeRecord }
        XCTAssertEqual(pending2?.deviceId, "ios_paired_2", "Remote revoke failure must keep tombstone for retry")
        XCTAssertTrue(banner2IsError, "Remote revoke failure must be surfaced as an error banner")
        XCTAssertTrue(banner2.contains("遠端撤銷失敗"))
    }

    // R2-F1 regression (1): missing key on launch restore keeps signing fail-closed, retains metadata, and allows revoking old enrollment.
    func testLaunchRestoreMismatchRetainsTombstoneAndAllowsRevokingOldEnrollment() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore() // intentionally empty (missing key)
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_stale_99", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set("pk_missing_99", forKey: "sentinel.paired_key_id")

        var revokedPath: String?
        MockPairingURLProtocol.handler = { request in
            if request.httpMethod == "DELETE" {
                revokedPath = request.url?.path
                let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_stale_99", "revoked": true])
                let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(session: session, keyStore: keyStore)
        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                pairingClient: client,
                keyStore: keyStore,
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        let canUnpair = await MainActor.run { appState.canUnpair }
        let pending = await MainActor.run { appState.pendingRevokeRecord }
        XCTAssertTrue(canUnpair)
        XCTAssertEqual(pending?.deviceId, "ios_stale_99")

        await appState.unpairDevice()

        XCTAssertEqual(revokedPath, "/api/v1/devices/ios_stale_99")
        let finalState = await MainActor.run { appState.pairingState }
        XCTAssertEqual(finalState, .unpaired)
        XCTAssertNil(defaults.string(forKey: "sentinel.paired_device_id"))
        XCTAssertFalse(defaults.bool(forKey: "sentinel.pending_revoke"))
    }

    // R2-F1 regression (2): remote revoke failure keeps pending tombstone and retry completes cleanup.
    func testRemoteRevokeFailureKeepsPendingTombstoneAndRetryCompletes() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let key = try keyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_retry_1", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(key.keyID, forKey: "sentinel.paired_key_id")

        var shouldSucceed = false
        MockPairingURLProtocol.handler = { request in
            if request.httpMethod == "DELETE", request.url?.path == "/api/v1/devices/ios_retry_1" {
                if shouldSucceed {
                    let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_retry_1", "revoked": true])
                    let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                    return (http, data)
                }
                let http = HTTPURLResponse(url: request.url!, statusCode: 503, httpVersion: nil, headerFields: nil)!
                return (http, Data())
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(session: session, keyStore: keyStore)
        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                pairingClient: client,
                keyStore: keyStore,
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        // First attempt fails -> tombstone retained and survives relaunch.
        await appState.unpairDevice()
        let pendingAfterFail = await MainActor.run { appState.pendingRevokeRecord }
        XCTAssertEqual(pendingAfterFail?.deviceId, "ios_retry_1")
        XCTAssertTrue(defaults.bool(forKey: "sentinel.pending_revoke"))
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_device_id"), "ios_retry_1")

        // Simulated relaunch preserves tombstone and retry completes.
        let relaunched = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                pairingClient: client,
                keyStore: keyStore,
                userDefaults: defaults
            )
        }
        await MainActor.run { relaunched.endpoint = "https://sentinel.tailnet.ts.net" }
        let restoredPending = await MainActor.run { relaunched.pendingRevokeRecord }
        XCTAssertEqual(restoredPending?.deviceId, "ios_retry_1")

        shouldSucceed = true
        await relaunched.unpairDevice()

        let finalState = await MainActor.run { relaunched.pairingState }
        XCTAssertEqual(finalState, .unpaired)
        XCTAssertNil(defaults.string(forKey: "sentinel.paired_device_id"))
        XCTAssertFalse(defaults.bool(forKey: "sentinel.pending_revoke"))
    }

    // R2-F1 regression (3): after tombstone revocation completes, fresh pairing succeeds without 409.
    func testRepairAfterCompletedRevokeSucceedsWithout409() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_old_42", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set("pk_old_42", forKey: "sentinel.paired_key_id")

        var serverHasActiveEnrollment = true
        MockPairingURLProtocol.handler = { request in
            let path = request.url?.path ?? ""
            if request.httpMethod == "DELETE", path == "/api/v1/devices/ios_old_42" {
                serverHasActiveEnrollment = false
                let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_old_42", "revoked": true])
                let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            if path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            if path == "/api/v1/pairing/complete" {
                if serverHasActiveEnrollment {
                    let errObj: [String: Any] = [
                        "error": ["code": "device_already_enrolled", "message": "already enrolled"]
                    ]
                    let data = try JSONSerialization.data(withJSONObject: errObj)
                    let http = HTTPURLResponse(url: request.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
                    return (http, data)
                }
                let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
                let profileObj: [String: Any] = [
                    "device_id": json["device_id"]!,
                    "tailnet_identity": "pahud@example.com",
                    "key_id": json["key_id"]!,
                    "public_key_x963_b64": json["public_key_x963_b64"]!,
                    "enrolled_at": "2026-12-23T19:50:00Z",
                    "revoked": false
                ]
                let data = try JSONSerialization.data(withJSONObject: profileObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(
            session: session,
            keyStore: keyStore,
            deviceIdGenerator: { "ios_new_43" }
        )
        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                pairingClient: client,
                keyStore: keyStore,
                apnsService: MockAPNsService(),
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        await appState.unpairDevice()
        XCTAssertFalse(serverHasActiveEnrollment)

        await appState.pairDevice(deviceName: "Fresh iPhone")
        let record = await MainActor.run { appState.pairedRecord }
        XCTAssertEqual(record?.deviceId, "ios_new_43")
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_device_id"), "ios_new_43")
    }

    // R2-F2: Empty endpoint must never claim remote revocation succeeded.
    func testUnpairWithEmptyEndpointRetainsTombstoneAndReportsNotRevoked() async throws {
        let keyStore = SoftwareDeviceKeyStore()
        let key = try keyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_no_ep", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(key.keyID, forKey: "sentinel.paired_key_id")

        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                keyStore: keyStore,
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "" }

        await appState.unpairDevice()

        let banner = await MainActor.run { appState.statusBanner ?? "" }
        let bannerIsError = await MainActor.run { appState.statusBannerIsError }
        let pending = await MainActor.run { appState.pendingRevokeRecord }
        XCTAssertTrue(bannerIsError)
        XCTAssertTrue(banner.contains("未執行遠端撤銷"))
        XCTAssertFalse(banner.contains("遠端已撤銷"))
        XCTAssertEqual(pending?.deviceId, "ios_no_ep")
        XCTAssertThrowsError(try keyStore.loadExistingKeyInfo())
    }

    // R2-F3: Direct PairingClient.pair() call refuses to overwrite an already-enrolled active key.
    func testPairingClientPairRefusesOverwriteWhenKeyAlreadyEnrolled() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let existingKey = try keyStore.enrollNewKey()

        var networkCalled = false
        MockPairingURLProtocol.handler = { request in
            networkCalled = true
            return try self.optionsResponse(for: request)
        }

        let client = PairingClient(session: session, keyStore: keyStore)
        do {
            _ = try await client.pair(endpoint: "https://sentinel.tailnet.ts.net")
            XCTFail("Expected keyAlreadyEnrolled when key already exists in store")
        } catch let error as PairingError {
            XCTAssertEqual(error, .keyAlreadyEnrolled(existingKey.keyID))
        }
        XCTAssertFalse(networkCalled)
        XCTAssertEqual(try keyStore.loadExistingKeyInfo().keyID, existingKey.keyID)
    }

    // R3-F1: Real-composition first pairing with autoEnrollOnFirstAccess=true must succeed.
    func testFirstPairingSucceedsWithAutoEnrollKeyStoreComposition() async throws {
        let session = makeMockSession()
        let autoEnrollStore = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        XCTAssertNil(autoEnrollStore.peekExistingKeyInfo(), "Non-mutating peek must return nil before enrollment")

        MockPairingURLProtocol.handler = { request in
            let path = request.url?.path ?? ""
            if path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            if path == "/api/v1/pairing/complete" {
                let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
                let profileObj: [String: Any] = [
                    "device_id": json["device_id"]!,
                    "tailnet_identity": "pahud@example.com",
                    "key_id": json["key_id"]!,
                    "public_key_x963_b64": json["public_key_x963_b64"]!,
                    "enrolled_at": "2026-12-23T20:05:00Z",
                    "revoked": false
                ]
                let data = try JSONSerialization.data(withJSONObject: profileObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(
            session: session,
            keyStore: autoEnrollStore,
            deviceIdGenerator: { "ios_autoenroll_1" }
        )
        let signing = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: autoEnrollStore,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let appState = await MainActor.run {
            AppState(signingService: signing, pairingClient: client, keyStore: autoEnrollStore, apnsService: MockAPNsService(), userDefaults: defaults)
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        await appState.pairDevice(deviceName: "AutoEnroll iPhone")

        let record = await MainActor.run { appState.pairedRecord }
        XCTAssertEqual(record?.deviceId, "ios_autoenroll_1")
        XCTAssertNotNil(autoEnrollStore.peekExistingKeyInfo())
        let signed = try await appState.signingService.signDecision(eventId: "evt_ae_1", decision: .deny)
        XCTAssertEqual(signed.deviceId, "ios_autoenroll_1")
    }

    // R3-F2 (1): Orphan key detected at launch enters recoverable pendingLocalCleanup state and allows fresh pairing after cleanup.
    func testOrphanKeyAtLaunchEntersPendingLocalCleanupAndRecovers() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        let orphanKey = try keyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        MockPairingURLProtocol.handler = { request in
            let path = request.url?.path ?? ""
            if path == "/api/v1/pairing/options" {
                return try self.optionsResponse(for: request)
            }
            if path == "/api/v1/pairing/complete" {
                let json = try XCTUnwrap(JSONSerialization.jsonObject(with: self.readBodyData(from: request)) as? [String: Any])
                let profileObj: [String: Any] = [
                    "device_id": json["device_id"]!,
                    "tailnet_identity": "pahud@example.com",
                    "key_id": json["key_id"]!,
                    "public_key_x963_b64": json["public_key_x963_b64"]!,
                    "enrolled_at": "2026-12-23T20:06:00Z",
                    "revoked": false
                ]
                let data = try JSONSerialization.data(withJSONObject: profileObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(
            session: session,
            keyStore: keyStore,
            deviceIdGenerator: { "ios_after_orphan_cleanup" }
        )
        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: keyStore),
                pairingClient: client,
                keyStore: keyStore,
                apnsService: MockAPNsService(),
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        let cleanupKeyId = await MainActor.run { appState.pendingCleanupKeyId }
        let needsCleanup = await MainActor.run { appState.needsLocalCleanup }
        XCTAssertTrue(needsCleanup)
        XCTAssertEqual(cleanupKeyId, orphanKey.keyID)

        // Pairing is blocked until orphan key is cleared.
        await appState.pairDevice()
        let stillNeedsCleanup = await MainActor.run { appState.needsLocalCleanup }
        XCTAssertTrue(stillNeedsCleanup)

        // Clear orphan key -> transitions to unpaired and fresh pairing succeeds.
        await appState.clearOrphanLocalKey()
        let afterClearState = await MainActor.run { appState.pairingState }
        XCTAssertEqual(afterClearState, .unpaired)
        XCTAssertNil(keyStore.peekExistingKeyInfo())

        await appState.pairDevice(deviceName: "Recovered iPhone")
        let paired = await MainActor.run { appState.pairedRecord }
        XCTAssertEqual(paired?.deviceId, "ios_after_orphan_cleanup")
    }

    // R3-F2 (2): Remote revoke succeeds + local deleteKey() fails -> retains pendingLocalCleanup and retry succeeds.
    func testRevokeSuccessWithLocalDeleteFailureRetainsCleanupStateAndRetries() async throws {
        final class FailOnceDeleteKeyStore: DeviceKeyStoring {
            private let inner = SoftwareDeviceKeyStore()
            var shouldFailDelete = true

            func peekExistingKeyInfo() -> DeviceKeyInfo? { inner.peekExistingKeyInfo() }
            func loadExistingKeyInfo() throws -> DeviceKeyInfo { try inner.loadExistingKeyInfo() }
            func enrollNewKey() throws -> DeviceKeyInfo { try inner.enrollNewKey() }
            func sign(preimage: Data) throws -> Data { try inner.sign(preimage: preimage) }
            func deleteKey() throws {
                if shouldFailDelete {
                    throw SigningError.signingFailed("simulated Keychain delete failure")
                }
                try inner.deleteKey()
            }
        }

        let session = makeMockSession()
        let flakyStore = FailOnceDeleteKeyStore()
        let key = try flakyStore.enrollNewKey()
        let (defaults, suiteName) = makeIsolatedDefaults()
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("ios_del_fail", forKey: "sentinel.paired_device_id")
        defaults.set("sentinel.tailnet.ts.net", forKey: "sentinel.paired_rp_id")
        defaults.set(key.keyID, forKey: "sentinel.paired_key_id")

        MockPairingURLProtocol.handler = { request in
            if request.httpMethod == "DELETE", request.url?.path == "/api/v1/devices/ios_del_fail" {
                let data = try JSONSerialization.data(withJSONObject: ["device_id": "ios_del_fail", "revoked": true])
                let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (http, data)
            }
            let http = HTTPURLResponse(url: request.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (http, Data())
        }

        let client = PairingClient(session: session, keyStore: flakyStore)
        let appState = await MainActor.run {
            AppState(
                signingService: LocalAuthSigningService(keyStore: flakyStore),
                pairingClient: client,
                keyStore: flakyStore,
                userDefaults: defaults
            )
        }
        await MainActor.run { appState.endpoint = "https://sentinel.tailnet.ts.net" }

        await appState.unpairDevice()

        let cleanupKeyId = await MainActor.run { appState.pendingCleanupKeyId }
        let bannerIsError = await MainActor.run { appState.statusBannerIsError }
        let banner = await MainActor.run { appState.statusBanner ?? "" }
        XCTAssertEqual(cleanupKeyId, key.keyID, "Remote revoke success + local delete failure must retain cleanup state")
        XCTAssertTrue(bannerIsError)
        XCTAssertTrue(banner.contains("遠端已撤銷"))
        XCTAssertTrue(banner.contains("本機金鑰清除失敗"))
        XCTAssertNotNil(flakyStore.peekExistingKeyInfo())

        // Retry after delete succeeds -> clean unpaired state.
        flakyStore.shouldFailDelete = false
        await appState.clearOrphanLocalKey()

        let finalState = await MainActor.run { appState.pairingState }
        XCTAssertEqual(finalState, .unpaired)
        XCTAssertNil(flakyStore.peekExistingKeyInfo())
    }
}
