import CryptoKit
import Foundation
import XCTest
@testable import Sentinel

@MainActor
private final class MockPasskeyAuthorizer: PasskeyAuthorizing {
    var registrationResult: Result<PasskeyRegistrationResult, Error> = .success(
        PasskeyRegistrationResult(
            clientDataJSON: Data("{\"type\":\"webauthn.create\"}".utf8),
            attestationObject: Data([0xA1, 0x01, 0x02])
        )
    )
    var assertionResult: Result<PasskeyAssertionResult, Error> = .success(
        PasskeyAssertionResult(
            credentialId: Data("cred-test-01".utf8),
            clientDataJSON: Data("{\"type\":\"webauthn.get\"}".utf8),
            authenticatorData: Data(repeating: 0x05, count: 37),
            signature: Data([0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01])
        )
    )
    private(set) var lastRegisterRPId: String?
    private(set) var lastAssertRPId: String?

    func registerPasskey(
        rpId: String,
        userId: Data,
        userName: String,
        challenge: Data
    ) async throws -> PasskeyRegistrationResult {
        lastRegisterRPId = rpId
        return try registrationResult.get()
    }

    func assertPasskey(
        rpId: String,
        challenge: Data,
        allowedCredentialIds: [Data]
    ) async throws -> PasskeyAssertionResult {
        lastAssertRPId = rpId
        return try assertionResult.get()
    }
}

private final class PasskeyMockURLProtocol: URLProtocol {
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

@MainActor
final class PasskeyServiceTests: XCTestCase {
    private func makeMockSession() -> URLSession {
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [PasskeyMockURLProtocol.self]
        return URLSession(configuration: config)
    }

    func testBase64URLRoundTrip() {
        let sample = Data([0xFB, 0xEF, 0xFF, 0x00, 0x01, 0x7F])
        let encoded = Base64URL.encode(sample)
        XCTAssertFalse(encoded.contains("+"))
        XCTAssertFalse(encoded.contains("/"))
        XCTAssertFalse(encoded.contains("="))
        XCTAssertEqual(Base64URL.decode(encoded), sample)
    }

    func testRegisterAndAuthLifecycleStoresSessionAndAttachesBearer() async throws {
        let store = InMemoryPasskeySessionStore()
        let authorizer = MockPasskeyAuthorizer()
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let expiry = ISO8601DateFormatter().string(from: now.addingTimeInterval(900))
        let keyStore = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        let keyInfo = try keyStore.loadExistingKeyInfo()
        let client = PasskeyClient(
            urlSession: makeMockSession(),
            authorizer: authorizer,
            sessionStore: store,
            keyStore: keyStore,
            now: { now }
        )

        PasskeyMockURLProtocol.handler = { req in
            let path = req.url?.path ?? ""
            let url = req.url!
            switch path {
            case "/api/v1/passkey/register/options":
                let json = """
                {"rp_id":"sentinel.tailnet.ts.net","rp_name":"Sentinel Gate","device_id":"dev_1","user_id":"dXNlcl8x","user_name":"alice@example.com","challenge":"Y2hhbF9yZWc","expires_at":"\(expiry)"}
                """
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
            case "/api/v1/passkey/register/complete":
                if let body = req.httpBody,
                   let decoded = try? JSONDecoder().decode(PasskeyRegisterCompleteRequest.self, from: body) {
                    XCTAssertEqual(decoded.keyId, keyInfo.keyID)
                    XCTAssertFalse(decoded.deviceSignatureDerB64.isEmpty)
                }
                let json = """
                {"credential_id":"Y3JlZC10ZXN0LTAx","device_id":"dev_1","tailnet_identity":"alice@example.com","public_key_x963_b64":"BA==","sign_count":1,"registered_at":"2026-12-24T00:00:00Z"}
                """
                return (HTTPURLResponse(url: url, statusCode: 201, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
            case "/api/v1/passkey/auth/options":
                let json = """
                {"rp_id":"sentinel.tailnet.ts.net","device_id":"dev_1","challenge":"Y2hhbF9hdXRo","allow_credentials":["Y3JlZC10ZXN0LTAx"],"expires_at":"\(expiry)"}
                """
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
            case "/api/v1/passkey/auth/complete":
                let json = """
                {"session_token":"tok_short_lived","expires_at":"\(expiry)","ttl_secs":900,"device_id":"dev_1","rp_id":"sentinel.tailnet.ts.net"}
                """
                return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
            default:
                return (HTTPURLResponse(url: url, statusCode: 404, httpVersion: nil, headerFields: nil)!, Data())
            }
        }

        let record = try await client.registerPasskey(
            endpoint: "https://sentinel.tailnet.ts.net",
            deviceId: "dev_1"
        )
        XCTAssertEqual(authorizer.lastRegisterRPId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(record.credentialId, "Y3JlZC10ZXN0LTAx")
        XCTAssertEqual(store.loadCredentialId(), "Y3JlZC10ZXN0LTAx")

        let session = try await client.authenticatePasskey(
            endpoint: "https://sentinel.tailnet.ts.net",
            deviceId: "dev_1"
        )
        XCTAssertEqual(authorizer.lastAssertRPId, "sentinel.tailnet.ts.net")
        XCTAssertEqual(session.ttlSecs, 900)
        XCTAssertEqual(store.loadSession(), session)

        let feedReq = try client.authorizedRequest(
            url: URL(string: "https://sentinel.tailnet.ts.net/api/v1/events")!,
            session: session
        )
        XCTAssertEqual(feedReq.value(forHTTPHeaderField: "Authorization"), "Bearer tok_short_lived")
    }

    func testExpiredSessionFailsClosedAndClearsStore() async throws {
        let store = InMemoryPasskeySessionStore()
        let past = Date(timeIntervalSince1970: 1_700_000_000)
        let expiredISO = ISO8601DateFormatter().string(from: past.addingTimeInterval(-10))
        let session = PasskeySession(
            sessionToken: "expired_tok",
            expiresAt: expiredISO,
            ttlSecs: 900,
            deviceId: "dev_1",
            rpId: "sentinel.tailnet.ts.net"
        )
        try store.saveSession(session)

        let client = PasskeyClient(
            urlSession: makeMockSession(),
            authorizer: MockPasskeyAuthorizer(),
            sessionStore: store,
            now: { past }
        )

        XCTAssertThrowsError(
            try client.authorizedRequest(
                url: URL(string: "https://sentinel.tailnet.ts.net/api/v1/events")!,
                session: session
            )
        ) { error in
            XCTAssertEqual(error as? PasskeyError, .sessionExpired)
        }
        XCTAssertNil(store.loadSession(), "Expired session must be cleared, never silently refreshed")
    }

    func testUnknownCredentialMapsToCredentialLostNoSilentRegen() async throws {
        let store = InMemoryPasskeySessionStore()
        try store.saveCredentialId("old-cred-id")
        let client = PasskeyClient(
            urlSession: makeMockSession(),
            authorizer: MockPasskeyAuthorizer(),
            sessionStore: store
        )

        PasskeyMockURLProtocol.handler = { req in
            let url = req.url!
            let json = """
            {"error":{"code":"unknown_credential","message":"unknown passkey credential"}}
            """
            return (HTTPURLResponse(url: url, statusCode: 401, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
        }

        do {
            _ = try await client.authenticatePasskey(
                endpoint: "https://sentinel.tailnet.ts.net",
                deviceId: "dev_1"
            )
            XCTFail("Expected credentialLost error")
        } catch let error as PasskeyError {
            XCTAssertEqual(error, .credentialLost("unknown_credential"))
        }
    }

    func testAppStateHandleCredentialLostClearsStateAndPromptsRepair() {
        let suiteName = "PasskeyServiceTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = InMemoryPasskeySessionStore()
        try? store.saveCredentialId("cred_1")
        let appState = AppState(
            passkeySessionStore: store,
            userDefaults: defaults
        )
        XCTAssertEqual(appState.passkeyState, .ready(credentialId: "cred_1"))

        appState.handlePasskeyCredentialLost("unknown_credential")
        XCTAssertEqual(appState.passkeyState, .credentialLost("unknown_credential"))
        XCTAssertNil(store.loadCredentialId())
        XCTAssertNil(store.loadSession())
        XCTAssertFalse(appState.identityStatus.ownerPresencePasskeyEnrolled)
        XCTAssertFalse(appState.isAuthenticated)
    }

    func testAppStateHandleSessionExpiredTransitionsWithoutSilentRefresh() {
        let suiteName = "PasskeyServiceTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = InMemoryPasskeySessionStore()
        let expiry = ISO8601DateFormatter().string(from: Date().addingTimeInterval(900))
        try? store.saveCredentialId("cred_1")
        try? store.saveSession(PasskeySession(
            sessionToken: "tok_live",
            expiresAt: expiry,
            ttlSecs: 900,
            deviceId: "dev_1",
            rpId: "sentinel.tailnet.ts.net"
        ))

        let appState = AppState(
            passkeySessionStore: store,
            userDefaults: defaults
        )
        appState.handleFeedSessionExpired()
        XCTAssertEqual(appState.passkeyState, .expired)
        XCTAssertNil(appState.passkeySession)
        XCTAssertNil(store.loadSession())
        XCTAssertFalse(appState.isAuthenticated)
    }

    func testPasskeySessionAloneCannotSignDecisionWithoutDeviceKey() async {
        let suiteName = "PasskeyServiceTests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let store = InMemoryPasskeySessionStore()
        let expiry = ISO8601DateFormatter().string(from: Date().addingTimeInterval(900))
        try? store.saveCredentialId("cred_1")
        try? store.saveSession(PasskeySession(
            sessionToken: "tok_valid",
            expiresAt: expiry,
            ttlSecs: 900,
            deviceId: "dev_1",
            rpId: "sentinel.tailnet.ts.net"
        ))

        // Signing service has NO enrolled device key.
        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("passkey-test-queue-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }
        let mockSigning = MockSigningService(isEnrolled: false)
        let appState = AppState(
            signingService: mockSigning,
            passkeySessionStore: store,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        appState.endpoint = "https://sentinel.example.test"
        appState.events = [
            GateEvent(
                id: "evt_1",
                cursor: 1,
                caller: "tester",
                target: "demo-org/demo-repo",
                action: "open PR",
                title: "Pending decision",
                reason: "Verify passkey alone cannot sign without device key",
                bodyRef: nil,
                scan: .init(),
                risk: .orange,
                expiry: Date().addingTimeInterval(600),
                status: .pending
            )
        ]
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt_1", decision: .approve))
        XCTAssertTrue(appState.decisionHistory.isEmpty, "Valid Passkey session alone must never sign a decision")
        XCTAssertTrue(appState.statusBannerIsError)
    }

    func testServerRPIdMismatchFailsClosed() async throws {
        let store = InMemoryPasskeySessionStore()
        let keyStore = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        let client = PasskeyClient(
            urlSession: makeMockSession(),
            authorizer: MockPasskeyAuthorizer(),
            sessionStore: store,
            keyStore: keyStore
        )

        PasskeyMockURLProtocol.handler = { req in
            let url = req.url!
            let json = """
            {"rp_id":"evil.example.com","device_id":"dev_1","challenge":"Y2hhbF9hdXRo","allow_credentials":["Y3JlZC10ZXN0LTAx"],"expires_at":"2099-01-01T00:00:00Z"}
            """
            return (HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
        }

        do {
            _ = try await client.authenticatePasskey(
                endpoint: "https://sentinel.tailnet.ts.net",
                deviceId: "dev_1"
            )
            XCTFail("Expected rpIdMismatch error")
        } catch let error as PasskeyError {
            if case .rpIdMismatch = error {
                // expected
            } else {
                XCTFail("Expected rpIdMismatch, got \(error)")
            }
        }
    }

    func testDeviceRevokedAndRateLimitedErrorMapping() async throws {
        let store = InMemoryPasskeySessionStore()
        let keyStore = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        let client = PasskeyClient(
            urlSession: makeMockSession(),
            authorizer: MockPasskeyAuthorizer(),
            sessionStore: store,
            keyStore: keyStore
        )

        PasskeyMockURLProtocol.handler = { req in
            let json = """
            {"error":{"code":"device_revoked","message":"device revoked"}}
            """
            return (HTTPURLResponse(url: req.url!, statusCode: 403, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
        }
        do {
            _ = try await client.authenticatePasskey(endpoint: "https://sentinel.tailnet.ts.net", deviceId: "dev_1")
            XCTFail("Expected credentialLost")
        } catch let error as PasskeyError {
            XCTAssertEqual(error, .credentialLost("device_revoked"))
        }

        PasskeyMockURLProtocol.handler = { req in
            let json = """
            {"error":{"code":"rate_limited","message":"too many requests"}}
            """
            return (HTTPURLResponse(url: req.url!, statusCode: 429, httpVersion: nil, headerFields: nil)!, Data(json.utf8))
        }
        do {
            _ = try await client.authenticatePasskey(endpoint: "https://sentinel.tailnet.ts.net", deviceId: "dev_1")
            XCTFail("Expected rateLimited")
        } catch let error as PasskeyError {
            XCTAssertEqual(error, .rateLimited)
        }
    }
}
