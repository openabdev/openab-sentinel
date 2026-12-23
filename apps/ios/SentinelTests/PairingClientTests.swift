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

                let respObj: [String: Any] = [
                    "rp_id": "sentinel.tailnet.ts.net",
                    "rp_name": "Sentinel Gate",
                    "challenge": "test-challenge-base64url",
                    "tailnet_identity": "pahud@example.com",
                    "expires_at": "2026-12-23T19:00:00Z"
                ]
                let data = try JSONSerialization.data(withJSONObject: respObj)
                let http = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
                return (http, data)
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
                    "tailnet_identity": "pahud@example.com",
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

        // Signing service should now be paired and able to sign a decision.
        let signed = try await appState.signingService.signDecision(eventId: "evt_paired_1", decision: .deny)
        XCTAssertEqual(signed.deviceId, "ios_test_device_01")
        XCTAssertEqual(signed.rpId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(defaults.string(forKey: "sentinel.paired_device_id"), "ios_test_device_01")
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

        // Malformed JSON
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

        // Empty challenge in options response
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

    func testUnpairResetsToUnpairedAndFailsClosedOnSignDecision() async throws {
        let session = makeMockSession()
        let keyStore = SoftwareDeviceKeyStore()
        _ = try keyStore.enrollNewKey()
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

        let client = PairingClient(session: session, keyStore: keyStore)
        let signing = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: keyStore,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let appState = await MainActor.run {
            AppState(signingService: signing, pairingClient: client, userDefaults: defaults)
        }
        await MainActor.run {
            appState.endpoint = "https://sentinel.tailnet.ts.net"
        }

        let initialRecord = await MainActor.run { appState.pairedRecord }
        XCTAssertEqual(initialRecord?.deviceId, "ios_paired_1")

        await appState.unpairDevice()

        XCTAssertTrue(revokeCalled, "Unpair should issue best-effort DELETE /api/v1/devices/{device_id}")
        let afterState = await MainActor.run { appState.pairingState }
        XCTAssertEqual(afterState, .unpaired)
        XCTAssertNil(defaults.string(forKey: "sentinel.paired_device_id"))

        do {
            _ = try await appState.signingService.signDecision(eventId: "evt_after_unpair", decision: .deny)
            XCTFail("Expected deviceNotPaired after unpairing")
        } catch let error as SigningError {
            XCTAssertEqual(error, .deviceNotPaired)
        }
    }
}
