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

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidEndpoint(endpointRaw)
    }

    func fetchPendingEvents(endpointRaw: String, bearerToken: String?) async throws -> [GateEvent] {
        fetchCalls.append((endpointRaw, bearerToken))
        return try pendingEventsResult.get()
    }

    func submitDecision(_ request: SignedDecisionRequest, endpointRaw: String) async throws -> DecisionOutcomeResponse {
        throw PairingError.invalidEndpoint(endpointRaw)
    }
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
        var requests: [(method: String, path: String, body: UpdateApnsTokenRequest)] = []
        let stubID = APNsStubURLProtocol.register { req in
            let bodyData = readBodyData(from: req)
            let decoded = try JSONDecoder().decode(UpdateApnsTokenRequest.self, from: bodyData)
            requests.append((req.httpMethod ?? "", req.url?.path ?? "", decoded))
            let resp = HTTPURLResponse(
                url: req.url!,
                statusCode: 200,
                httpVersion: nil,
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data("{}".utf8))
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
        XCTAssertEqual(requests[0].body.apnsToken, "deadbeef0102")
        XCTAssertEqual(requests[0].body.apnsEnvironment, "sandbox")

        XCTAssertEqual(requests[1].method, "PATCH")
        XCTAssertEqual(requests[1].path, "/api/v1/devices/dev-123/apns")
        XCTAssertEqual(requests[1].body.apnsToken, "")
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
        let state = await MainActor.run {
            AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: service,
                userDefaults: userDefaults
            )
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
            AppState(
                keyStore: APNsTestKeyStore(),
                apnsService: service,
                userDefaults: userDefaults
            )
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

        let state = await MainActor.run {
            let s = AppState(
                keyStore: APNsTestKeyStore(),
                gateClient: gateClient,
                apnsService: service,
                decisionQueue: isolatedQueue,
                userDefaults: userDefaults
            )
            s.endpoint = "https://sentinel.example.ts.net"
            return s
        }

        let delegate = SentinelAppDelegate()
        delegate.apnsService = service

        // 1. First wakeup fetches new data -> .newData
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
        let eventsAfterFirst = await MainActor.run { state.events }
        let historyAfterFirst = await MainActor.run { state.decisionHistory }
        XCTAssertEqual(eventsAfterFirst, [incoming])
        XCTAssertTrue(historyAfterFirst.isEmpty, "Silent push must never create approval/deny decisions")

        // 2. Second wakeup with identical events -> .noData
        let secondExp = expectation(description: "second silent push")
        var secondResult: UIBackgroundFetchResult?
        delegate.application(
            UIApplication.shared,
            didReceiveRemoteNotification: ["aps": ["content-available": 1]]
        ) { result in
            secondResult = result
            secondExp.fulfill()
        }
        await fulfillment(of: [secondExp], timeout: 2.0)
        XCTAssertEqual(secondResult, .noData)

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

    func testInfoPlistIncludesRemoteNotificationBackgroundMode() {
        let modes = Bundle.main.object(forInfoDictionaryKey: "UIBackgroundModes") as? [String] ?? []
        XCTAssertTrue(modes.contains("remote-notification"))
    }
}
