import XCTest
import UIKit
import UserNotifications
@testable import Sentinel

private final class APNsStubURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static var handlers: [String: Handler] = [:]
    static let stubIDHeader = "X-Sentinel-APNs-Stub-ID"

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
        guard let id = request.value(forHTTPHeaderField: stubIDHeader) else { return nil }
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

private struct StubAuthorizer: NotificationCenterAuthorizing {
    let granted: Bool
    func requestAuthorization(options: UNAuthorizationOptions) async -> Bool {
        granted
    }
}

private final class SpyAuthorizer: NotificationCenterAuthorizing {
    let granted: Bool
    private(set) var requestAuthorizationCalls = 0
    var onRequestAuthorization: (() async -> Void)?
    init(granted: Bool) {
        self.granted = granted
    }
    func requestAuthorization(options: UNAuthorizationOptions) async -> Bool {
        requestAuthorizationCalls += 1
        await onRequestAuthorization?()
        return granted
    }
}

private final class StubPairingClient: PairingClientProtocol {
    func pair(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult {
        PairingResult(
            profile: EnrolledDeviceProfile(
                deviceId: "dev-paired-new",
                tailnetIdentity: "owner@example.com",
                keyId: "k-apns-test",
                publicKeyX963B64: "cHVi",
                passkeyCredentialId: passkeyCredentialId,
                apnsToken: apnsToken,
                apnsEnvironment: apnsEnvironment,
                enrolledAt: "2026-12-24T22:00:00Z",
                revoked: false
            ),
            rpId: "sentinel.example.ts.net",
            rpName: "Sentinel",
            keySource: .simulatorSoftwareKey,
            pairedAt: Date(timeIntervalSince1970: 1_766_613_600)
        )
    }

    func revokeDevice(endpoint: String, deviceId: String) async throws {}
}

@MainActor
private final class SpyRegistrar: RemoteNotificationRegistering {
    private(set) var registerCalls = 0
    func registerForRemoteNotifications() {
        registerCalls += 1
    }
}

private final class SpyAPNsTokenClient: APNsTokenClientProtocol {
    private(set) var uploaded: [(tokenHex: String, environment: APNsEnvironment, endpoint: String, deviceId: String)] = []
    private(set) var unregistered: [(endpoint: String, deviceId: String)] = []
    var uploadError: Error?
    var unregisterError: Error?

    func uploadToken(
        _ tokenHex: String,
        environment: APNsEnvironment,
        endpointRaw: String,
        deviceId: String
    ) async throws {
        if let uploadError { throw uploadError }
        uploaded.append((tokenHex, environment, endpointRaw, deviceId))
    }

    func unregisterToken(endpointRaw: String, deviceId: String) async throws {
        if let unregisterError { throw unregisterError }
        unregistered.append((endpointRaw, deviceId))
    }
}

private final class SpyGateClient: GateDiscoveryAndDecisionClientProtocol {
    var pendingEventsResult: Result<[GateEvent], Error> = .success([])
    private(set) var fetchCalls: [(endpoint: String, bearerToken: String?)] = []
    private(set) var submitDecisionCallCount = 0

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidEndpoint(endpointRaw)
    }

    func fetchPendingEvents(endpointRaw: String, bearerToken: String?, locale: String? = nil) async throws -> [GateEvent] {
        fetchCalls.append((endpointRaw, bearerToken))
        return try pendingEventsResult.get()
    }

    func submitDecision(_ request: SignedDecisionRequest, endpointRaw: String) async throws -> DecisionOutcomeResponse {
        submitDecisionCallCount += 1
        throw PairingError.invalidEndpoint(endpointRaw)
    }
}

private final class StubPasskeySessionStore: PasskeySessionStoring {
    var session: PasskeySession?
    var credentialId: String?

    init(session: PasskeySession? = nil, credentialId: String? = nil) {
        self.session = session
        self.credentialId = credentialId
    }

    func loadSession() -> PasskeySession? { session }
    func saveSession(_ session: PasskeySession) throws { self.session = session }
    func clearSession() { session = nil }
    func loadCredentialId() -> String? { credentialId }
    func saveCredentialId(_ credentialId: String) throws { self.credentialId = credentialId }
    func clearCredentialId() { credentialId = nil }
}

private final class APNsTestKeyStore: DeviceKeyStoring {
    func peekExistingKeyInfo() -> DeviceKeyInfo? { nil }
    func loadExistingKeyInfo() throws -> DeviceKeyInfo {
        throw NSError(domain: "APNsTest", code: 404)
    }
    func enrollNewKey() throws -> DeviceKeyInfo {
        DeviceKeyInfo(keyID: "k-apns-test", publicKeyX963Base64: "cHVi", keySource: .simulatorSoftwareKey)
    }
    func sign(preimage: Data) throws -> Data { Data() }
    func deleteKey() throws {}
}

private final class NoOpWebSocketHandle: EventFeedWebSocketHandle {
    func resume() {}
    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void) {
        completionHandler(nil)
    }
    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void) {
        pongReceiveHandler(nil)
    }
    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void) {}
    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {}
}

private final class NoOpEventFeedTransport: EventFeedTransport {
    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle {
        NoOpWebSocketHandle()
    }
}

private final class NoOpNetworkPathMonitor: NetworkPathMonitoring {
    func start(
        onPathSatisfied: @escaping () -> Void,
        onPathUnsatisfied: @escaping () -> Void
    ) {}
    func cancel() {}
}

private func makeStubSession(stubID: String) -> URLSession {
    let config = URLSessionConfiguration.ephemeral
    config.protocolClasses = [APNsStubURLProtocol.self]
    config.httpAdditionalHeaders = [APNsStubURLProtocol.stubIDHeader: stubID]
    return URLSession(configuration: config)
}

private func readBodyData(from request: URLRequest) -> Data {
    if let body = request.httpBody {
        return body
    }
    guard let stream = request.httpBodyStream else {
        return Data()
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

final class APNsServiceTests: XCTestCase {
    private var suiteName: String!
    private var userDefaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suiteName = "com.ttmuse.sentinel.apns-tests.\(UUID().uuidString)"
        userDefaults = UserDefaults(suiteName: suiteName)!
    }

    override func tearDown() {
        userDefaults.removePersistentDomain(forName: suiteName)
        userDefaults = nil
        suiteName = nil
        super.tearDown()
    }

    func testTokenEncoderProducesLowercaseHex() {
        let data = Data([0x00, 0x0a, 0x1b, 0xfe, 0xff])
        XCTAssertEqual(APNsTokenEncoder.hexString(from: data), "000a1bfeff")
    }

    func testDefaultConnectionModeIsAPNs() async {
        XCTAssertEqual(ConnectionMode.default, .apns)
        let state = await MainActor.run {
            AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: MockAPNsService(),
                userDefaults: userDefaults
            )
        }
        let mode = await MainActor.run { state.connectionMode }
        XCTAssertEqual(mode, .apns)
    }

    func testLiveTokenClientUploadAndUnregisterMatchDaemonContract() async throws {
        var requests: [(method: String, path: String, body: Data)] = []
        let stubID = APNsStubURLProtocol.register { req in
            let bodyData = readBodyData(from: req)
            requests.append((req.httpMethod ?? "", req.url?.path ?? "", bodyData))
            let statusCode = req.httpMethod == "DELETE" ? 204 : 200
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: statusCode,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, statusCode == 204 ? Data() : Data("{}".utf8))
        }
        defer { APNsStubURLProtocol.unregister(stubID) }

        let client = LiveAPNsTokenClient(session: makeStubSession(stubID: stubID))
        try await client.uploadToken(
            "deadbeef0102",
            environment: .sandbox,
            endpointRaw: "https://sentinel.example.ts.net/",
            deviceId: "dev-123"
        )
        try await client.unregisterToken(
            endpointRaw: "https://sentinel.example.ts.net",
            deviceId: "dev-123"
        )

        XCTAssertEqual(requests.count, 2)
        XCTAssertEqual(requests[0].method, "PATCH")
        XCTAssertEqual(requests[0].path, "/api/v1/devices/dev-123/apns")
        let uploadBody = try JSONDecoder().decode(UpdateApnsTokenRequest.self, from: requests[0].body)
        XCTAssertEqual(uploadBody.apnsToken, "deadbeef0102")
        XCTAssertEqual(uploadBody.apnsEnvironment, "sandbox")

        XCTAssertEqual(requests[1].method, "DELETE")
        XCTAssertEqual(requests[1].path, "/api/v1/devices/dev-123/apns")
        XCTAssertTrue(requests[1].body.isEmpty, "DELETE unregister must not send a JSON body")
    }

    func testLiveTokenClientNon2xxThrowsForUploadAndUnregister() async {
        let stubID = APNsStubURLProtocol.register { req in
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 500,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data("{\"error\":{\"code\":\"internal\",\"message\":\"boom\"}}".utf8))
        }
        defer { APNsStubURLProtocol.unregister(stubID) }

        let client = LiveAPNsTokenClient(session: makeStubSession(stubID: stubID))
        do {
            try await client.uploadToken(
                "deadbeef",
                environment: .sandbox,
                endpointRaw: "https://sentinel.example.ts.net",
                deviceId: "dev-500"
            )
            XCTFail("Expected uploadToken to throw on HTTP 500")
        } catch {
            guard case PairingError.httpError(let code, _, _) = error else {
                return XCTFail("Expected PairingError.httpError, got \(error)")
            }
            XCTAssertEqual(code, 500)
        }

        do {
            try await client.unregisterToken(
                endpointRaw: "https://sentinel.example.ts.net",
                deviceId: "dev-500"
            )
            XCTFail("Expected unregisterToken to throw on HTTP 500")
        } catch {
            guard case PairingError.httpError(let code, _, _) = error else {
                return XCTFail("Expected PairingError.httpError, got \(error)")
            }
            XCTAssertEqual(code, 500)
        }
    }

    func testUnregisterPropagatesErrorAndRecordsLastUnregisterError() async {
        let tokenClient = SpyAPNsTokenClient()
        tokenClient.unregisterError = PairingError.transportError("network down")
        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: tokenClient,
            environment: .sandbox
        )

        do {
            try await service.unregisterToken(
                endpointRaw: "https://sentinel.example.ts.net",
                deviceId: "dev-unreg"
            )
            XCTFail("Expected unregisterToken to propagate error")
        } catch {
            XCTAssertEqual(service.lastUnregisterError, PairingError.transportError("network down").localizedDescription)
        }
    }

    func testLiveTokenClientNoOpsWhenEndpointOrDeviceMissing() async throws {
        var called = false
        let stubID = APNsStubURLProtocol.register { req in
            called = true
            let resp = HTTPURLResponse(url: req.url!, statusCode: 200, httpVersion: nil, headerFields: nil)!
            return (resp, Data("{}".utf8))
        }
        defer { APNsStubURLProtocol.unregister(stubID) }

        let client = LiveAPNsTokenClient(session: makeStubSession(stubID: stubID))
        try await client.uploadToken("abc", environment: .sandbox, endpointRaw: "   ", deviceId: "dev-1")
        try await client.uploadToken("abc", environment: .sandbox, endpointRaw: "https://sentinel.example.ts.net", deviceId: "")
        try await client.unregisterToken(endpointRaw: "", deviceId: "dev-1")

        XCTAssertFalse(called)
    }

    func testDeniedPermissionLeavesForegroundFlowUsable() async {
        let registrar = await MainActor.run { SpyRegistrar() }
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: StubAuthorizer(granted: false),
            registrar: registrar,
            tokenClient: tokenClient,
            environment: .sandbox
        )
        userDefaults.set("dev-denied-1", forKey: "sentinel.paired_device_id")
        let state = await MainActor.run {
            let s = AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: service,
                userDefaults: userDefaults
            )
            s.events = [AppState.samplePrimaryEvent()]
            return s
        }

        await state.registerForPushIfNeeded()

        let regCalls = await MainActor.run { registrar.registerCalls }
        XCTAssertEqual(regCalls, 0)
        let apnsState = await MainActor.run { state.apnsRegistrationState }
        XCTAssertEqual(apnsState, .denied)
        let bannerIsError = await MainActor.run { state.statusBannerIsError }
        XCTAssertFalse(bannerIsError)
        let eventsCount = await MainActor.run { state.events.count }
        XCTAssertGreaterThan(eventsCount, 0)
    }

    func testRegistrationFailureLeavesForegroundFlowUsable() async {
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: tokenClient,
            environment: .sandbox
        )
        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        let state = await MainActor.run {
            let s = AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: service,
                userDefaults: userDefaults
            )
            s.events = [AppState.samplePrimaryEvent()]
            return s
        }

        let err = NSError(domain: "APNsTest", code: 3000, userInfo: [NSLocalizedDescriptionKey: "no valid aps-environment"])
        delegate.application(UIApplication.shared, didFailToRegisterForRemoteNotificationsWithError: err)

        // Allow main-actor mirror task to settle.
        await Task.yield()

        XCTAssertEqual(service.registrationState, .failed("no valid aps-environment"))
        let bannerIsError = await MainActor.run { state.statusBannerIsError }
        XCTAssertFalse(bannerIsError)
        let eventsCount = await MainActor.run { state.events.count }
        XCTAssertGreaterThan(eventsCount, 0)
    }

    func testAppDelegateForwardsDeviceTokenAndUploadsToDaemon() async {
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: tokenClient,
            environment: .sandbox
        )
        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        delegate.application(
            UIApplication.shared,
            didRegisterForRemoteNotificationsWithDeviceToken: Data([0xde, 0xad, 0xbe, 0xef])
        )
        XCTAssertEqual(service.currentTokenHex, "deadbeef")
        XCTAssertEqual(service.registrationState, .registered(tokenHex: "deadbeef"))

        await service.syncToken(endpointRaw: "https://sentinel.example.ts.net", deviceId: "dev-99")
        XCTAssertEqual(tokenClient.uploaded.count, 1)
        XCTAssertEqual(tokenClient.uploaded[0].tokenHex, "deadbeef")
        XCTAssertEqual(tokenClient.uploaded[0].deviceId, "dev-99")
        XCTAssertEqual(tokenClient.uploaded[0].environment, .sandbox)
    }

    func testRegisterThenDelegateCallbackUploadsTokenAndHandlesRotation() async {
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: tokenClient,
            environment: .sandbox
        )
        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        userDefaults.set("dev-rot-1", forKey: "sentinel.paired_device_id")
        let state = await MainActor.run {
            let s = AppState(
                passkeySessionStore: StubPasskeySessionStore(),
                keyStore: APNsTestKeyStore(),
                gateClient: SpyGateClient(),
                apnsService: service,
                userDefaults: userDefaults,
                wsTransportFactory: { NoOpEventFeedTransport() },
                networkPathMonitor: NoOpNetworkPathMonitor()
            )
            s.endpoint = "https://sentinel.example.ts.net"
            return s
        }

        // Register returns synchronously before the OS delivers the token.
        await state.registerForPushIfNeeded()
        XCTAssertEqual(tokenClient.uploaded.count, 0)

        // First callback delivers initial token -> must auto-upload without any manual syncToken call.
        delegate.application(
            UIApplication.shared,
            didRegisterForRemoteNotificationsWithDeviceToken: Data([0xaa, 0xbb, 0xcc, 0xdd])
        )
        for _ in 0..<20 where tokenClient.uploaded.count < 1 {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(tokenClient.uploaded.count, 1)
        XCTAssertEqual(tokenClient.uploaded[0].tokenHex, "aabbccdd")
        XCTAssertEqual(tokenClient.uploaded[0].deviceId, "dev-rot-1")
        XCTAssertEqual(service.tokenSyncState, .synced(tokenHex: "aabbccdd"))

        // Second callback rotates token -> must re-upload new token via the same callback path.
        delegate.application(
            UIApplication.shared,
            didRegisterForRemoteNotificationsWithDeviceToken: Data([0x11, 0x22, 0x33, 0x44])
        )
        for _ in 0..<20 where tokenClient.uploaded.count < 2 {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(tokenClient.uploaded.count, 2)
        XCTAssertEqual(tokenClient.uploaded[1].tokenHex, "11223344")
        XCTAssertEqual(tokenClient.uploaded[1].deviceId, "dev-rot-1")
        XCTAssertEqual(service.registrationState, .registered(tokenHex: "11223344"))
        XCTAssertEqual(service.tokenSyncState, .synced(tokenHex: "11223344"))
    }

    func testSyncTokenFailureDoesNotOverwriteRegisteredState() async {
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: tokenClient,
            environment: .sandbox
        )

        service.didRegisterForRemoteNotifications(deviceToken: Data([0xde, 0xad, 0xbe, 0xef]))
        XCTAssertEqual(service.registrationState, .registered(tokenHex: "deadbeef"))

        let uploadErr = PairingError.transportError("offline")
        tokenClient.uploadError = uploadErr
        await service.syncToken(endpointRaw: "https://sentinel.example.ts.net", deviceId: "dev-99")

        XCTAssertEqual(
            service.registrationState,
            .registered(tokenHex: "deadbeef"),
            "Transient upload failure must not overwrite OS .registered state"
        )
        XCTAssertEqual(service.tokenSyncState, .failed(uploadErr.localizedDescription))
    }

    func testSilentPushWakeupTriggersUnifiedCatchUpWithoutMakingDecisions() async {
        let gateClient = SpyGateClient()
        let incoming = GateEvent(
            id: "evt-wake-001",
            caller: "openab-agent",
            target: "prod-db",
            action: "schema.migrate",
            title: "Run migration 42",
            reason: "Owner review required",
            bodyRef: "ref://evt-wake-001",
            scan: .init(hits: ["host": 1], escalated: false),
            risk: .orange,
            expiry: Date(timeIntervalSince1970: 1_900_000_000)
        )
        gateClient.pendingEventsResult = .success([incoming])

        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: SpyAPNsTokenClient(),
            environment: .sandbox
        )
        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("apns-test-queue-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }
        let isolatedQueue = OfflineDecisionQueue(fileURL: tempQueueURL)

        let passkeyStore = StubPasskeySessionStore(
            session: PasskeySession(
                sessionToken: "sess-bearer-123",
                expiresAt: "2099-01-01T00:00:00Z",
                ttlSecs: 3600,
                deviceId: "dev-wake-1",
                rpId: "sentinel.example.ts.net"
            ),
            credentialId: "cred-wake-1"
        )
        let state = await MainActor.run {
            let s = AppState(
                passkeySessionStore: passkeyStore,
                keyStore: APNsTestKeyStore(),
                gateClient: gateClient,
                apnsService: service,
                decisionQueue: isolatedQueue,
                userDefaults: userDefaults,
                wsTransportFactory: { NoOpEventFeedTransport() },
                networkPathMonitor: NoOpNetworkPathMonitor()
            )
            s.endpoint = "https://sentinel.example.ts.net"
            return s
        }

        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        // 1. First wakeup fetches new data -> .newData, bearer token forwarded, zero decisions & empty queue
        let firstExp = expectation(description: "first silent push")
        var firstResult: UIBackgroundFetchResult?
        delegate.application(
            UIApplication.shared,
            didReceiveRemoteNotification: ["aps": ["content-available": 1], "event_id": "evt-wake-001"]
        ) { result in
            firstResult = result
            firstExp.fulfill()
        }
        await fulfillment(of: [firstExp], timeout: 2.0)

        XCTAssertEqual(firstResult, .newData)
        XCTAssertEqual(gateClient.fetchCalls.count, 1)
        XCTAssertEqual(gateClient.fetchCalls[0].bearerToken, "sess-bearer-123")
        XCTAssertEqual(gateClient.submitDecisionCallCount, 0)
        let queuedAfterFirst = try? isolatedQueue.load()
        XCTAssertEqual(queuedAfterFirst?.count, 0, "Offline decision queue must stay empty on silent push")
        let eventsAfterFirst = await MainActor.run { state.events }
        let historyAfterFirst = await MainActor.run { state.decisionHistory }
        XCTAssertEqual(eventsAfterFirst, [incoming])
        XCTAssertTrue(historyAfterFirst.isEmpty, "Silent push must never create approval/deny decisions")

        // 2. Second wakeup with bogus event_id and unchanged pending events -> .noData, pending list unchanged
        let secondExp = expectation(description: "bogus event_id silent push")
        var secondResult: UIBackgroundFetchResult?
        delegate.application(
            UIApplication.shared,
            didReceiveRemoteNotification: ["aps": ["content-available": 1], "event_id": "evt-bogus-999"]
        ) { result in
            secondResult = result
            secondExp.fulfill()
        }
        await fulfillment(of: [secondExp], timeout: 2.0)
        XCTAssertEqual(secondResult, .noData)
        let eventsAfterBogus = await MainActor.run { state.events }
        XCTAssertEqual(eventsAfterBogus, [incoming])
        XCTAssertEqual(gateClient.submitDecisionCallCount, 0)
        XCTAssertEqual((try? isolatedQueue.load())?.count, 0)

        // 3. Failing fetch -> .failed, existing events preserved
        gateClient.pendingEventsResult = .failure(PairingError.transportError("offline"))
        let thirdExp = expectation(description: "third silent push")
        var thirdResult: UIBackgroundFetchResult?
        delegate.application(
            UIApplication.shared,
            didReceiveRemoteNotification: ["aps": ["content-available": 1]]
        ) { result in
            thirdResult = result
            thirdExp.fulfill()
        }
        await fulfillment(of: [thirdExp], timeout: 2.0)
        XCTAssertEqual(thirdResult, .failed)
        let eventsAfterFailure = await MainActor.run { state.events }
        XCTAssertEqual(eventsAfterFailure, [incoming])
        XCTAssertEqual(gateClient.submitDecisionCallCount, 0)
    }

    func testFetchPendingEventsHitsExpectedURLAndDecodesISO8601() async throws {
        var capturedURL: URL?
        var capturedAuth: String?
        let stubID = APNsStubURLProtocol.register { req in
            capturedURL = req.url
            capturedAuth = req.value(forHTTPHeaderField: "Authorization")
            let json = """
            [
              {
                "id": "evt-100",
                "cursor": 1,
                "caller": "agent-a",
                "target": "server-1",
                "action": "restart",
                "title": "Restart service",
                "payload_ref": "mem://evt-100",
                "reason": "Health check",
                "risk": "none",
                "scan": { "hits": {}, "escalated": false },
                "expiry": "2026-12-24T22:00:00Z",
                "status": "pending"
              }
            ]
            """
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data(json.utf8))
        }
        defer { APNsStubURLProtocol.unregister(stubID) }

        let client = GateDiscoveryAndDecisionClient(session: makeStubSession(stubID: stubID))
        let events = try await client.fetchPendingEvents(
            endpointRaw: "https://sentinel.example.ts.net",
            bearerToken: "tok-xyz"
        )

        XCTAssertEqual(capturedURL?.path, "/api/v1/events")
        XCTAssertEqual(capturedURL?.query, "status=pending")
        XCTAssertEqual(capturedAuth, "Bearer tok-xyz")
        XCTAssertEqual(events.count, 1)
        XCTAssertEqual(events[0].id, "evt-100")
        XCTAssertEqual(events[0].risk, .none)
    }

    func testUnpairedLaunchSkipsPushPermissionPrompt() async {
        let authorizer = SpyAuthorizer(granted: true)
        let registrar = await MainActor.run { SpyRegistrar() }
        let service = APNsService(
            authorizer: authorizer,
            registrar: registrar,
            tokenClient: SpyAPNsTokenClient(),
            environment: .sandbox
        )
        let state = await MainActor.run {
            AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: service,
                userDefaults: userDefaults
            )
        }

        await state.registerForPushIfNeeded()

        XCTAssertEqual(authorizer.requestAuthorizationCalls, 0)
        let regCalls = await MainActor.run { registrar.registerCalls }
        XCTAssertEqual(regCalls, 0)
        let apnsState = await MainActor.run { state.apnsRegistrationState }
        XCTAssertEqual(apnsState, .idle)
    }

    func testPairedLaunchAndPostPairingTransitionTriggerPushRegistration() async {
        // 1. Existing paired install registers on launch.
        let pairedAuthorizer = SpyAuthorizer(granted: true)
        let pairedRegistrar = await MainActor.run { SpyRegistrar() }
        let pairedService = APNsService(
            authorizer: pairedAuthorizer,
            registrar: pairedRegistrar,
            tokenClient: SpyAPNsTokenClient(),
            environment: .sandbox
        )
        userDefaults.set("dev-paired-existing", forKey: "sentinel.paired_device_id")
        let pairedState = await MainActor.run {
            AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: pairedService,
                userDefaults: userDefaults
            )
        }
        await pairedState.registerForPushIfNeeded()
        XCTAssertEqual(pairedAuthorizer.requestAuthorizationCalls, 1)
        let pairedRegCalls = await MainActor.run { pairedRegistrar.registerCalls }
        XCTAssertEqual(pairedRegCalls, 1)

        // 2. Fresh unpaired install skips prompt until pairing completes.
        let freshSuiteName = "com.ttmuse.sentinel.apns-fresh.\(UUID().uuidString)"
        let freshDefaults = UserDefaults(suiteName: freshSuiteName)!
        defer { freshDefaults.removePersistentDomain(forName: freshSuiteName) }
        let freshAuthorizer = SpyAuthorizer(granted: true)
        let freshRegistrar = await MainActor.run { SpyRegistrar() }
        let freshService = APNsService(
            authorizer: freshAuthorizer,
            registrar: freshRegistrar,
            tokenClient: SpyAPNsTokenClient(),
            environment: .sandbox
        )
        let freshState = await MainActor.run {
            let s = AppState(
                pairingClient: StubPairingClient(),
                passkeySessionStore: StubPasskeySessionStore(),
                keyStore: APNsTestKeyStore(),
                gateClient: SpyGateClient(),
                apnsService: freshService,
                userDefaults: freshDefaults,
                wsTransportFactory: { NoOpEventFeedTransport() },
                networkPathMonitor: NoOpNetworkPathMonitor()
            )
            s.endpoint = "https://sentinel.example.ts.net"
            return s
        }

        await freshState.registerForPushIfNeeded()
        XCTAssertEqual(freshAuthorizer.requestAuthorizationCalls, 0)
        let prePairRegCalls = await MainActor.run { freshRegistrar.registerCalls }
        XCTAssertEqual(prePairRegCalls, 0)

        var lockHeldDuringPrompt: Bool?
        freshAuthorizer.onRequestAuthorization = {
            lockHeldDuringPrompt = await MainActor.run { freshState.isPairingMutationInFlight }
        }
        await freshState.pairDevice(deviceName: "Test iPhone")
        XCTAssertEqual(lockHeldDuringPrompt, false, "Pairing mutation lock must be released before awaiting push permission prompt")
        XCTAssertEqual(freshAuthorizer.requestAuthorizationCalls, 1)
        let postPairRegCalls = await MainActor.run { freshRegistrar.registerCalls }
        XCTAssertEqual(postPairRegCalls, 1)
        let activeDeviceId = await MainActor.run { freshState.activePairedDeviceId }
        XCTAssertEqual(activeDeviceId, "dev-paired-new")
    }

    func testPairedCallbackDuringDemoUploadsAfterExit() async {
        let authorizer = SpyAuthorizer(granted: true)
        let registrar = await MainActor.run { SpyRegistrar() }
        let tokenClient = SpyAPNsTokenClient()
        let service = APNsService(
            authorizer: authorizer,
            registrar: registrar,
            tokenClient: tokenClient,
            environment: .sandbox
        )
        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        userDefaults.set("dev-demo-1", forKey: "sentinel.paired_device_id")
        let state = await MainActor.run {
            let s = AppState(
                passkeySessionStore: StubPasskeySessionStore(),
                keyStore: APNsTestKeyStore(),
                gateClient: SpyGateClient(),
                apnsService: service,
                userDefaults: userDefaults,
                wsTransportFactory: { NoOpEventFeedTransport() },
                networkPathMonitor: NoOpNetworkPathMonitor()
            )
            s.endpoint = "https://sentinel.example.ts.net"
            s.enterDemoMode()
            return s
        }

        // Token callback delivered while in Demo Mode must NOT upload.
        delegate.application(
            UIApplication.shared,
            didRegisterForRemoteNotificationsWithDeviceToken: Data([0xde, 0xad, 0xbe, 0xef])
        )
        try? await Task.sleep(nanoseconds: 50_000_000)
        XCTAssertEqual(tokenClient.uploaded.count, 0)

        // Exiting Demo Mode must re-register / retry sync for the restored paired profile without relaunch.
        await MainActor.run { state.exitDemoMode() }
        for _ in 0..<20 where tokenClient.uploaded.count < 1 {
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(tokenClient.uploaded.count, 1)
        XCTAssertEqual(tokenClient.uploaded[0].tokenHex, "deadbeef")
        XCTAssertEqual(tokenClient.uploaded[0].deviceId, "dev-demo-1")
        XCTAssertEqual(service.tokenSyncState, .synced(tokenHex: "deadbeef"))
    }

    func testInfoPlistIncludesRemoteNotificationBackgroundMode() {
        let modes = Bundle.main.object(forInfoDictionaryKey: "UIBackgroundModes") as? [String] ?? []
        XCTAssertTrue(modes.contains("remote-notification"))
    }

    func testForegroundNotificationSuppressedWhenEventAlreadyInLiveFeed() {
        let liveFeed = LiveFeedState()
        liveFeed.reset(endpoint: "https://sentinel.example.ts.net", epoch: 1)
        let event = GateEvent(
            id: "evt-fg-dedup-1",
            cursor: 10,
            caller: "agent",
            target: "github",
            action: "github.issue.create",
            title: "Open issue",
            reason: "review",
            bodyRef: "ref://evt-fg-dedup-1",
            scan: .init(hits: [:], escalated: false),
            risk: .none,
            expiry: Date().addingTimeInterval(300)
        )
        _ = liveFeed.mergeEventsIfActive(
            endpoint: "https://sentinel.example.ts.net",
            epoch: 1,
            isDemoMode: false,
            incoming: [event]
        )

        let delegate = SentinelAppDelegate()
        delegate.isAppInForegroundProvider = { true }
        delegate.hasLiveFeedEventProvider = { eventId in
            liveFeed.currentEvents.contains(where: { $0.id == eventId })
        }

        // Foreground + event_id already present in LiveFeedState -> suppressed ([])
        let suppressed = delegate.foregroundPresentationOptions(
            for: ["event_id": "evt-fg-dedup-1"]
        )
        XCTAssertTrue(suppressed.isEmpty, "Duplicate foreground APNs banner/sound must be suppressed when event_id is already in LiveFeedState")

        // Foreground + unknown event_id not yet in LiveFeedState -> presented ([.banner, .sound])
        let unseenInForeground = delegate.foregroundPresentationOptions(
            for: ["event_id": "evt-fg-new-2"]
        )
        XCTAssertEqual(unseenInForeground, [.banner, .sound])

        // Foreground + missing/blank event_id -> fails closed ([]) so dedup cannot be bypassed
        let missingId = delegate.foregroundPresentationOptions(for: [:])
        XCTAssertTrue(missingId.isEmpty, "Missing event_id in foreground must fail closed and suppress duplicate banner/sound")
        let blankId = delegate.foregroundPresentationOptions(for: ["event_id": "   "])
        XCTAssertTrue(blankId.isEmpty, "Blank event_id in foreground must fail closed")

        // Background + event_id already in LiveFeedState -> presented ([.banner, .sound])
        delegate.isAppInForegroundProvider = { false }
        let backgrounded = delegate.foregroundPresentationOptions(
            for: ["event_id": "evt-fg-dedup-1"]
        )
        XCTAssertEqual(backgrounded, [.banner, .sound])

        // Background + missing event_id -> still presented ([.banner, .sound])
        let backgroundMissingId = delegate.foregroundPresentationOptions(for: [:])
        XCTAssertEqual(backgroundMissingId, [.banner, .sound])
    }

    @MainActor
    func testProductionApnsPayloadEndToEndDedupAndTapRouting() async {
        final class SpyWakeupScheduler: WakeupNotificationScheduling {
            var scheduled: [(identifier: String, content: UNNotificationContent)] = []
            func schedule(identifier: String, content: UNNotificationContent) {
                scheduled.append((identifier, content))
            }
        }

        let gateClient = SpyGateClient()
        let incoming = GateEvent(
            id: "evt-prod-e2e-1",
            cursor: 42,
            caller: "openab-agent",
            target: "prod-repo",
            action: "github.pull_request.merge",
            title: "Merge PR #465",
            reason: "Owner review required",
            bodyRef: "ref://evt-prod-e2e-1",
            scan: .init(hits: [:], escalated: false),
            risk: .red,
            expiry: Date().addingTimeInterval(600)
        )
        gateClient.pendingEventsResult = .success([incoming])

        let service = APNsService(
            authorizer: StubAuthorizer(granted: true),
            registrar: await MainActor.run { SpyRegistrar() },
            tokenClient: SpyAPNsTokenClient(),
            environment: .production
        )
        let scheduler = SpyWakeupScheduler()
        let state = await MainActor.run {
            let s = AppState(
                passkeySessionStore: StubPasskeySessionStore(),
                keyStore: APNsTestKeyStore(),
                gateClient: gateClient,
                apnsService: service,
                userDefaults: userDefaults,
                wsTransportFactory: { NoOpEventFeedTransport() },
                networkPathMonitor: NoOpNetworkPathMonitor()
            )
            s.endpoint = "https://sentinel.example.ts.net"
            s.wakeupNotificationScheduler = scheduler
            return s
        }

        let delegate = SentinelAppDelegate()
        delegate.apnsService = service
        delegate.isAppInForegroundProvider = { state.isAppInForeground }
        delegate.hasLiveFeedEventProvider = { eventId in
            state.liveFeedState.currentEvents.contains(where: { $0.id == eventId })
        }

        // 0. Initial foreground seed (empty pending list) before app enters background
        gateClient.pendingEventsResult = .success([])
        _ = await state.refreshPendingEvents()
        XCTAssertEqual(gateClient.fetchCalls.count, 1)

        // Exact production APNs alert payload shape asserted in Rust `apns_contract.rs`
        let prodPayload: [AnyHashable: Any] = [
            "aps": [
                "alert": [
                    "title": "Sentinel",
                    "body": "New approval request"
                ],
                "sound": "default"
            ],
            "event_id": "evt-prod-e2e-1"
        ]

        // 1. Backgrounded: iOS presents the APNs alert banner directly ([.banner, .sound]);
        // didReceiveRemoteNotification does NOT double-post a local wakeup notification.
        state.handleScenePhaseChanged(.background)
        let bgOpts = delegate.foregroundPresentationOptions(for: prodPayload)
        XCTAssertEqual(bgOpts, [.banner, .sound])

        let bgExp = expectation(description: "background production alert push does not double-notify")
        var bgResult: UIBackgroundFetchResult?
        delegate.application(UIApplication.shared, didReceiveRemoteNotification: prodPayload) { result in
            bgResult = result
            bgExp.fulfill()
        }
        await fulfillment(of: [bgExp], timeout: 2.0)
        XCTAssertEqual(bgResult, .noData)
        XCTAssertEqual(scheduler.scheduled.count, 0, "Alert-type APNs push must never schedule a duplicate local notification")

        // 2. Foregrounded BEFORE event is in LiveFeedState: banner + sound are presented
        state.handleScenePhaseChanged(.active)
        try? await Task.sleep(nanoseconds: 50_000_000)
        let fgBeforeFeedOpts = delegate.foregroundPresentationOptions(for: prodPayload)
        XCTAssertEqual(fgBeforeFeedOpts, [.banner, .sound])

        // 3. Foregrounded AFTER event is in LiveFeedState: willPresent suppresses banner/sound ([])
        gateClient.pendingEventsResult = .success([incoming])
        _ = await state.refreshPendingEvents()
        let fgAfterFeedOpts = delegate.foregroundPresentationOptions(for: prodPayload)
        XCTAssertTrue(fgAfterFeedOpts.isEmpty, "Production APNs alert must be suppressed in foreground once event is in LiveFeedState")

        // 4. Foregrounded: didReceiveRemoteNotification for alert push never triggers redundant fetch or duplicate local notification
        let fetchesBeforeDuplicate = gateClient.fetchCalls.count
        let fgExp = expectation(description: "foreground alert push no-op")
        var fgResult: UIBackgroundFetchResult?
        delegate.application(UIApplication.shared, didReceiveRemoteNotification: prodPayload) { result in
            fgResult = result
            fgExp.fulfill()
        }
        await fulfillment(of: [fgExp], timeout: 2.0)
        XCTAssertEqual(fgResult, .noData)
        XCTAssertEqual(gateClient.fetchCalls.count, fetchesBeforeDuplicate)
        XCTAssertEqual(scheduler.scheduled.count, 0)

        // 5. Tap routing extracts top-level event_id from the production APNs alert userInfo
        var tappedEventId: String?
        service.onOpenEvent = { tappedEventId = $0 }
        let extractedId = APNsForegroundPresentationPolicy.extractEventId(from: prodPayload)
        XCTAssertEqual(extractedId, "evt-prod-e2e-1")
        if let extractedId {
            service.handleNotificationTap(payload: APNsWakePayload(eventId: extractedId, action: "", target: ""))
        }
        XCTAssertEqual(tappedEventId, "evt-prod-e2e-1")
    }

    @MainActor
    func testProductionApnsPayloadsWithAllThreeFinalTiersDedupAndTapRouting() async {
        final class SpyWakeupScheduler: WakeupNotificationScheduling {
            var scheduled: [(identifier: String, content: UNNotificationContent)] = []
            func schedule(identifier: String, content: UNNotificationContent) {
                scheduled.append((identifier, content))
            }
        }

        let cases: [(eventId: String, tier: String, title: String, zhTitle: String, titleLocKey: String, risk: GateEvent.RiskLevel)] = [
            ("evt-tier-green-1", "green", "🟢 Sentinel · Green", "🟢 Sentinel · 綠卡", "notif_wakeup_title_green", .none),
            ("evt-tier-orange-1", "orange", "🟠 Sentinel · Orange", "🟠 Sentinel · 橘卡", "notif_wakeup_title_orange", .orange),
            ("evt-tier-red-1", "red", "🔴 Sentinel · Red", "🔴 Sentinel · 紅卡", "notif_wakeup_title_red", .red),
        ]

        for c in cases {
            let gateClient = SpyGateClient()
            let incoming = GateEvent(
                id: c.eventId,
                cursor: 100,
                caller: "openab-agent",
                target: "secret-org/secret-repo",
                action: "github.pull_request.merge",
                title: "Secret PR Title #482",
                reason: "Secret reason",
                bodyRef: "ref://\(c.eventId)",
                scan: .init(hits: [:], escalated: false),
                risk: c.risk,
                expiry: Date().addingTimeInterval(600)
            )
            gateClient.pendingEventsResult = .success([])

            let service = APNsService(
                authorizer: StubAuthorizer(granted: true),
                registrar: await MainActor.run { SpyRegistrar() },
                tokenClient: SpyAPNsTokenClient(),
                environment: .production
            )
            let scheduler = SpyWakeupScheduler()
            let state = await MainActor.run {
                let s = AppState(
                    passkeySessionStore: StubPasskeySessionStore(),
                    keyStore: APNsTestKeyStore(),
                    gateClient: gateClient,
                    apnsService: service,
                    userDefaults: userDefaults,
                    wsTransportFactory: { NoOpEventFeedTransport() },
                    networkPathMonitor: NoOpNetworkPathMonitor()
                )
                s.endpoint = "https://sentinel.example.ts.net"
                s.wakeupNotificationScheduler = scheduler
                return s
            }

            let delegate = SentinelAppDelegate()
            delegate.apnsService = service
            delegate.isAppInForegroundProvider = { state.isAppInForeground }
            delegate.hasLiveFeedEventProvider = { eventId in
                state.liveFeedState.currentEvents.contains(where: { $0.id == eventId })
            }

            _ = await state.refreshPendingEvents()

            let prodPayload: [AnyHashable: Any] = [
                "aps": [
                    "alert": [
                        "title": c.title,
                        "body": "New approval request",
                        "title-loc-key": c.titleLocKey,
                        "loc-key": "notif_wakeup_body"
                    ],
                    "sound": "default",
                    "category": WakeupNotificationBuilder.categoryIdentifier(for: c.risk)
                ],
                "event_id": c.eventId,
                "final_tier": c.tier
            ]

            // Backgrounded: system presents APNs alert directly without scheduling duplicate local notification
            state.handleScenePhaseChanged(.background)
            XCTAssertEqual(delegate.foregroundPresentationOptions(for: prodPayload), [.banner, .sound])

            let bgExp = expectation(description: "bg alert no-op \(c.tier)")
            var bgResult: UIBackgroundFetchResult?
            delegate.application(UIApplication.shared, didReceiveRemoteNotification: prodPayload) { result in
                bgResult = result
                bgExp.fulfill()
            }
            await fulfillment(of: [bgExp], timeout: 2.0)
            XCTAssertEqual(bgResult, .noData)
            XCTAssertEqual(scheduler.scheduled.count, 0)

            // Foregrounded after event arrives in LiveFeedState: suppressed
            state.handleScenePhaseChanged(.active)
            gateClient.pendingEventsResult = .success([incoming])
            _ = await state.refreshPendingEvents()
            XCTAssertTrue(delegate.foregroundPresentationOptions(for: prodPayload).isEmpty)

            // Tap routing preserves event_id and final_tier
            var tappedEventId: String?
            service.onOpenEvent = { tappedEventId = $0 }
            let extractedId = APNsForegroundPresentationPolicy.extractEventId(from: prodPayload)
            XCTAssertEqual(extractedId, c.eventId)
            let wakePayload = APNsWakePayload(
                eventId: extractedId ?? "",
                action: "",
                target: "",
                finalTier: prodPayload["final_tier"] as? String
            )
            XCTAssertEqual(wakePayload.finalTier, c.tier)
            service.handleNotificationTap(payload: wakePayload)
            XCTAssertEqual(tappedEventId, c.eventId)

            // Local wakeup notification builder includes tier title, final_tier, and zero card secrets
            let localEn = WakeupNotificationBuilder.makeContent(
                language: .en,
                eventId: c.eventId,
                risk: c.risk
            )
            XCTAssertEqual(localEn.title, c.title)
            XCTAssertEqual(localEn.body, "New approval request")
            XCTAssertEqual(localEn.userInfo["event_id"] as? String, c.eventId)
            XCTAssertEqual(localEn.userInfo["final_tier"] as? String, c.tier)
            XCTAssertFalse(localEn.title.contains("Secret"))
            XCTAssertFalse(localEn.body.contains("Secret"))

            // Remote APNs title-loc-key / loc-key resolves identically to local wakeup copy in both en and zh-Hant
            XCTAssertEqual(L10n.t(c.titleLocKey, .en), localEn.title)
            XCTAssertEqual(L10n.t("notif_wakeup_body", .en), localEn.body)

            let localZh = WakeupNotificationBuilder.makeContent(
                language: .zhHant,
                eventId: c.eventId,
                risk: c.risk
            )
            XCTAssertEqual(localZh.title, c.zhTitle)
            XCTAssertEqual(localZh.body, "新的核准請求")
            XCTAssertEqual(L10n.t(c.titleLocKey, .zhHant), localZh.title)
            XCTAssertEqual(L10n.t("notif_wakeup_body", .zhHant), localZh.body)
        }

        // Neutral fallback when risk is nil
        let neutral = WakeupNotificationBuilder.makeContent(language: .en, eventId: "evt-neutral", risk: nil)
        XCTAssertEqual(neutral.title, "Sentinel")
        XCTAssertEqual(neutral.body, "New approval request")
        XCTAssertNil(neutral.userInfo["final_tier"])
    }
}
