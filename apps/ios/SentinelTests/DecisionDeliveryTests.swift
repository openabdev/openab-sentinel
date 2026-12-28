import SwiftUI
import XCTest
@testable import Sentinel

private final class DecisionBoundaryURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static var handlers: [String: Handler] = [:]
    static let stubIDHeader = "X-Sentinel-Decision-Boundary-Stub-ID"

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
        guard let id = request.value(forHTTPHeaderField: stubIDHeader) else {
            return nil
        }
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

private final class RecordingGateClient: GateDiscoveryAndDecisionClientProtocol {
    struct SubmitCall: Equatable {
        let request: SignedDecisionRequest
        let endpointRaw: String
    }

    private(set) var submitCalls: [SubmitCall] = []
    var submitHandler: ((SignedDecisionRequest, String) async throws -> DecisionOutcomeResponse)?

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidResponse("unused")
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent] {
        []
    }

    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        submitCalls.append(SubmitCall(request: request, endpointRaw: endpointRaw))
        if let submitHandler {
            return try await submitHandler(request, endpointRaw)
        }
        return DecisionOutcomeResponse(
            decisionId: request.decisionId,
            eventId: request.eventId,
            decision: request.decision,
            status: request.decision == .approve ? .approved : .denied,
            idempotentReplay: false,
            ownerPresenceVerified: request.ownerPresenceVerified,
            resolvedAt: request.signedAt
        )
    }
}

private final class StubDeliverySigningService: SigningServiceProtocol {
    let deviceId = "ios-dev-380"
    let rpId = "sentinel.example.test"
    let keyId = "key-380"

    func authenticateOwnerPresence(reason: String) async throws -> String {
        "Mock Face ID"
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        try await signDecision(eventId: eventId, decision: decision, requireOwnerPresence: true)
    }

    func signDecision(
        eventId: String,
        decision: DecisionKind,
        requireOwnerPresence: Bool
    ) async throws -> SignedDecision {
        SignedDecision(
            rpId: rpId,
            deviceId: deviceId,
            eventId: eventId,
            decision: decision,
            keyID: keyId,
            keySource: .simulatorSoftwareKey,
            signatureBase64: "MEUCIQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            ownerPresenceVerified: requireOwnerPresence,
            authMethodLabel: requireOwnerPresence ? "Mock Face ID" : LocalAuthSigningService.policyBypassAuthMethodLabel,
            simulated: false
        )
    }
}

@MainActor
final class DecisionDeliveryTests: XCTestCase {
    private var defaults: UserDefaults!
    private var suiteName: String!
    private var queueURL: URL!
    private var demoQueueURL: URL!

    override func setUpWithError() throws {
        suiteName = "com.ttmuse.sentinel.tests.delivery-\(UUID().uuidString)"
        defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        let tmp = FileManager.default.temporaryDirectory
        queueURL = tmp.appendingPathComponent("delivery-live-\(UUID().uuidString).json")
        demoQueueURL = tmp.appendingPathComponent("delivery-demo-\(UUID().uuidString).json")
    }

    override func tearDown() {
        defaults?.removePersistentDomain(forName: suiteName)
        try? FileManager.default.removeItem(at: queueURL)
        try? FileManager.default.removeItem(at: demoQueueURL)
        defaults = nil
        suiteName = nil
        queueURL = nil
        demoQueueURL = nil
    }

    private func makeEvent(id: String = "evt-380-1", risk: GateEvent.RiskLevel = .orange) -> GateEvent {
        GateEvent(
            id: id,
            caller: "ttmuse",
            target: "openab-sentinel",
            action: "approve",
            title: "Decision delivery test",
            reason: "Verify POST /api/v1/decisions",
            bodyRef: nil,
            scan: .init(),
            risk: risk,
            expiry: Date().addingTimeInterval(600)
        )
    }

    private func makeState(
        gateClient: GateDiscoveryAndDecisionClientProtocol,
        passkeySessionStore: PasskeySessionStoring = InMemoryPasskeySessionStore(),
        endpoint: String = "https://sentinel.example.test"
    ) -> AppState {
        let state = AppState(
            signingService: StubDeliverySigningService(),
            passkeySessionStore: passkeySessionStore,
            gateClient: gateClient,
            decisionQueue: OfflineDecisionQueue(fileURL: queueURL),
            userDefaults: defaults,
            demoSigningService: DemoSigningService(allowUnavailableFallback: true),
            demoDecisionQueue: OfflineDecisionQueue(fileURL: demoQueueURL),
            demoPreferences: InMemoryPreferencesStore()
        )
        state.endpoint = endpoint
        state.isAuthenticated = true
        return state
    }

    func testLiveApproveAndDenySubmitSignedDecisionAndDismissOnlyAfterAcceptance() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient)
        let approveEvent = makeEvent(id: "evt-approve-1", risk: .orange)
        let denyEvent = makeEvent(id: "evt-deny-1", risk: .red)
        state.events = [approveEvent, denyEvent]
        state.selectedEventForDetail = approveEvent

        await state.signDecision(request: SignDecisionRequest(eventId: approveEvent.id, decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: denyEvent.id, decision: .deny))

        XCTAssertEqual(gateClient.submitCalls.count, 2)
        XCTAssertEqual(gateClient.submitCalls[0].endpointRaw, "https://sentinel.example.test")
        XCTAssertEqual(gateClient.submitCalls[0].request.eventId, approveEvent.id)
        XCTAssertEqual(gateClient.submitCalls[0].request.decision, .approve)
        XCTAssertEqual(gateClient.submitCalls[1].request.eventId, denyEvent.id)
        XCTAssertEqual(gateClient.submitCalls[1].request.decision, .deny)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertEqual(state.decisionHistory.count, 2)
        XCTAssertEqual(state.decisionHistory[0].eventId, denyEvent.id)
        XCTAssertEqual(state.decisionHistory[1].eventId, approveEvent.id)
        XCTAssertEqual((try OfflineDecisionQueue(fileURL: queueURL).load()).count, 2)
        XCTAssertFalse(state.statusBannerIsError)
    }

    func testNetworkAnd5xxFailureKeepCardPendingAndShowErrorBanner() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient)
        let event = makeEvent(id: "evt-net-fail")
        state.events = [event]
        state.selectedEventForDetail = event

        gateClient.submitHandler = { _, _ in
            throw PairingError.transportError("connection reset")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        XCTAssertEqual(gateClient.submitCalls.count, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)
        XCTAssertNotNil(state.statusBanner)

        gateClient.submitHandler = { _, _ in
            throw PairingError.httpError(statusCode: 503, code: "unavailable", message: "try later")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .deny))
        XCTAssertEqual(gateClient.submitCalls.count, 2)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 2)
        XCTAssertTrue(state.statusBanner?.contains("503") == true)
    }

    func testEmptyEndpointInLiveModeFailsClosedWithoutDismissingCard() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient, endpoint: "")
        let event = makeEvent(id: "evt-no-endpoint")
        state.events = [event]

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        XCTAssertEqual(gateClient.submitCalls.count, 0)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)
    }

    func testHttp401TriggersSessionExpiredAndKeepsCardPending() async throws {
        let gateClient = RecordingGateClient()
        let sessionStore = InMemoryPasskeySessionStore()
        try sessionStore.saveCredentialId("cred-380")
        try sessionStore.saveSession(PasskeySession(
            sessionToken: "tok-380",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "ios-dev-380",
            rpId: "sentinel.example.test"
        ))
        let state = makeState(gateClient: gateClient, passkeySessionStore: sessionStore)
        let event = makeEvent(id: "evt-401")
        state.events = [event]

        gateClient.submitHandler = { _, _ in
            throw PairingError.httpError(statusCode: 401, code: "unauthorized", message: "expired")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertFalse(state.isAuthenticated)
        XCTAssertEqual(state.passkeyState, .expired)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)
    }

    func testHttp409NonAlreadyResolvedKeepsCardPendingAnd404EventNotFoundAutoDiscards() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        let event = makeEvent(id: "evt-conflict")
        state.events = [event]

        gateClient.submitHandler = { _, _ in
            throw PairingError.httpError(statusCode: 409, code: "already_decided", message: "conflict")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBanner?.contains("409") == true)

        gateClient.submitHandler = { _, _ in
            throw PairingError.httpError(statusCode: 404, code: "event_not_found", message: "missing")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .deny))
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertNil(state.statusBanner)
        XCTAssertFalse(state.statusBannerIsError)
    }

    func testHttp410RetiresCardToExpiredWithoutRecordingDecision() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient)
        let event = makeEvent(id: "evt-410")
        state.events = [event]

        gateClient.submitHandler = { _, _ in
            throw PairingError.httpError(statusCode: 410, code: "event_expired", message: "gone")
        }
        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertEqual(state.retainedExpiredEvents.map(\.id), [event.id])
        XCTAssertTrue(state.statusBannerIsError)
    }

    func testDemoModeNeverInvokesSubmitDecision() async throws {
        let gateClient = RecordingGateClient()
        let state = makeState(gateClient: gateClient)
        state.enterDemoMode()
        let demoEvent = try XCTUnwrap(state.events.first)

        await state.signDecision(request: SignDecisionRequest(eventId: demoEvent.id, decision: .approve))
        XCTAssertEqual(gateClient.submitCalls.count, 0)
        XCTAssertEqual(state.decisionHistory.count, 1)
        XCTAssertEqual(state.decisionHistory[0].eventId, demoEvent.id)
    }

    func testDuplicateConcurrentSubmissionSendsOnlyOnce() async throws {
        let gateClient = RecordingGateClient()
        let started = expectation(description: "submit started")
        var continuation: CheckedContinuation<DecisionOutcomeResponse, Error>?
        gateClient.submitHandler = { req, _ in
            started.fulfill()
            return try await withCheckedThrowingContinuation { cont in
                continuation = cont
            }
        }
        let state = makeState(gateClient: gateClient)
        let event = makeEvent(id: "evt-dup")
        state.events = [event]

        let first = Task {
            await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        }
        await fulfillment(of: [started], timeout: 2.0)

        let second = Task {
            await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        }
        await second.value

        XCTAssertEqual(gateClient.submitCalls.count, 1)
        continuation?.resume(returning: DecisionOutcomeResponse(
            decisionId: "dec-1",
            eventId: event.id,
            decision: .approve,
            status: .approved,
            idempotentReplay: false,
            ownerPresenceVerified: true,
            resolvedAt: DecisionCanonicalPayload.formatRFC3339UTCSeconds(Date())
        ))
        await first.value

        XCTAssertEqual(gateClient.submitCalls.count, 1)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertEqual(state.decisionHistory.count, 1)
    }

    func testProfileSwitchDuringInFlightSubmitDoesNotMutateNewProfileState() async throws {
        let gateClient = RecordingGateClient()
        let started = expectation(description: "submit started")
        var continuation: CheckedContinuation<DecisionOutcomeResponse, Error>?
        gateClient.submitHandler = { req, _ in
            started.fulfill()
            return try await withCheckedThrowingContinuation { cont in
                continuation = cont
            }
        }
        let state = makeState(gateClient: gateClient)
        let event = makeEvent(id: "evt-stale-profile")
        state.events = [event]

        let submitTask = Task {
            await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))
        }
        await fulfillment(of: [started], timeout: 2.0)

        state.enterDemoMode()
        let demoHistoryBefore = state.decisionHistory
        let demoEventsBefore = state.events
        let demoBannerBefore = state.statusBanner

        continuation?.resume(returning: DecisionOutcomeResponse(
            decisionId: "dec-stale",
            eventId: event.id,
            decision: .approve,
            status: .approved,
            idempotentReplay: false,
            ownerPresenceVerified: true,
            resolvedAt: DecisionCanonicalPayload.formatRFC3339UTCSeconds(Date())
        ))
        await submitTask.value

        XCTAssertTrue(state.isDemoMode)
        XCTAssertEqual(state.decisionHistory, demoHistoryBefore)
        XCTAssertEqual(state.events, demoEventsBefore)
        XCTAssertEqual(state.statusBanner, demoBannerBefore)
    }

    private func makeRealGateClient(
        handler: @escaping DecisionBoundaryURLProtocol.Handler
    ) -> GateDiscoveryAndDecisionClient {
        let stubID = DecisionBoundaryURLProtocol.register(handler)
        addTeardownBlock {
            DecisionBoundaryURLProtocol.unregister(stubID)
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [DecisionBoundaryURLProtocol.self]
        cfg.httpAdditionalHeaders = [DecisionBoundaryURLProtocol.stubIDHeader: stubID]
        return GateDiscoveryAndDecisionClient(session: URLSession(configuration: cfg))
    }

    private func makeDecisionOutcomeJSON(eventId: String, decision: DecisionKind = .approve) -> Data {
        let status = decision == .approve ? "approved" : "denied"
        return """
        {
          "decision_id": "dec-boundary-\(eventId)",
          "event_id": "\(eventId)",
          "decision": "\(decision.rawValue)",
          "status": "\(status)",
          "idempotent_replay": false,
          "owner_presence_verified": true,
          "resolved_at": "2026-12-28T00:00:00Z"
        }
        """.data(using: .utf8)!
    }

    func testRealClientAcceptsHttp201AndRecordsDecision() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-201")
        let responseBody = makeDecisionOutcomeJSON(eventId: event.id, decision: .approve)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.url?.path, "/api/v1/decisions")
            let resp = HTTPURLResponse(url: req.url!, statusCode: 201, httpVersion: nil, headerFields: nil)!
            return (resp, responseBody)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertEqual(state.decisionHistory.count, 1)
        XCTAssertEqual(state.decisionHistory[0].eventId, event.id)
        XCTAssertFalse(state.statusBannerIsError)
    }

    func testRealClientRejectsHttp202AndKeepsCardPending() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-202")
        let responseBody = makeDecisionOutcomeJSON(eventId: event.id, decision: .approve)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.url?.path, "/api/v1/decisions")
            let resp = HTTPURLResponse(url: req.url!, statusCode: 202, httpVersion: nil, headerFields: nil)!
            return (resp, responseBody)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)
        XCTAssertTrue(state.statusBanner?.contains("202") == true, "Expected error banner mentioning 202, got: \(String(describing: state.statusBanner))")
    }

    func testRealClientRejectsHttp204AndKeepsCardPending() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-204")
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            XCTAssertEqual(req.httpMethod, "POST")
            XCTAssertEqual(req.url?.path, "/api/v1/decisions")
            let resp = HTTPURLResponse(url: req.url!, statusCode: 204, httpVersion: nil, headerFields: nil)!
            return (resp, Data())
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)
        XCTAssertTrue(state.statusBanner?.contains("204") == true, "Expected error banner mentioning 204, got: \(String(describing: state.statusBanner))")
    }

    func testRealClientSubmitDecisionThrowsHttpErrorFor202And204() async throws {
        for statusCode in [202, 204] {
            let body = statusCode == 202 ? makeDecisionOutcomeJSON(eventId: "evt-\(statusCode)") : Data()
            let client = makeRealGateClient { req in
                let resp = HTTPURLResponse(url: req.url!, statusCode: statusCode, httpVersion: nil, headerFields: nil)!
                return (resp, body)
            }
            let payload = SignedDecisionRequest(
                rpId: "sentinel.example.test",
                deviceId: "ios-dev-380",
                keyId: "key-380",
                decisionId: "dec-\(statusCode)",
                eventId: "evt-\(statusCode)",
                decision: .approve,
                signedAt: "2026-12-28T00:00:00Z",
                signatureDerB64: "MEQCID==",
                ownerPresenceVerified: true,
                simulated: false
            )
            do {
                _ = try await client.submitDecision(payload, endpointRaw: "https://sentinel.example.test")
                XCTFail("Expected httpError(\(statusCode))")
            } catch let error as PairingError {
                guard case .httpError(let actualStatus, _, _) = error else {
                    XCTFail("Expected PairingError.httpError(\(statusCode)), got \(error)")
                    continue
                }
                XCTAssertEqual(actualStatus, statusCode)
            }
        }
    }

    func testRealClientAlreadyResolvedDiscardsCardWithoutErrorBanner() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-already-resolved")
        let body = Data(#"{"error":{"code":"already_resolved","message":"event 'evt-already-resolved' is already resolved (Approved)"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.liveFeedState.reset(endpoint: "https://sentinel.example.test", epoch: 1, initialCursor: 0, initialInstanceId: "inst-1")
        _ = state.liveFeedState.mergeEventsIfActive(
            endpoint: "https://sentinel.example.test",
            epoch: 1,
            isDemoMode: false,
            incoming: [event],
            now: Date()
        )
        state.events = [event]
        state.selectedEventForDetail = event
        state.setStatusBanner("Previous error", isError: true)

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertNil(state.statusBanner)
        XCTAssertFalse(state.statusBannerIsError)
        XCTAssertEqual(state.cardRenderRevision, 1)

        // Stale frame containing the same event must not resurrect it.
        let resurrected = state.liveFeedState.mergeEventsIfActive(
            endpoint: "https://sentinel.example.test",
            epoch: 1,
            isDemoMode: false,
            incoming: [event],
            now: Date()
        )
        XCTAssertTrue(resurrected)
        XCTAssertTrue(state.liveFeedState.currentEvents.isEmpty)
    }

    func testRealClientEventNotFound404DiscardsCardWithoutErrorBanner() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-not-found-404")
        let body = Data(#"{"error":{"code":"event_not_found","message":"event 'evt-not-found-404' not found"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.liveFeedState.reset(endpoint: "https://sentinel.example.test", epoch: 1, initialCursor: 0, initialInstanceId: "inst-1")
        _ = state.liveFeedState.mergeEventsIfActive(
            endpoint: "https://sentinel.example.test",
            epoch: 1,
            isDemoMode: false,
            incoming: [event],
            now: Date()
        )
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertFalse(state.statusBannerIsError)
        XCTAssertNil(state.statusBanner)

        // Stale frame containing the same event must not resurrect it.
        let resurrected = state.liveFeedState.mergeEventsIfActive(
            endpoint: "https://sentinel.example.test",
            epoch: 1,
            isDemoMode: false,
            incoming: [event],
            now: Date()
        )
        XCTAssertTrue(resurrected)
        XCTAssertTrue(state.liveFeedState.currentEvents.isEmpty)
    }

    func testLocalSimulatedEventResolvesLocallyWithZeroNetworkRequests() async throws {
        var requestCount = 0
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!
            return (resp, Data())
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.endpoint = "" // Simulated events must work even with no configured endpoint.
        state.events = []
        state.simulateIncomingGateEvent()
        let simEvent = try XCTUnwrap(state.events.first)
        XCTAssertTrue(simEvent.isLocalSimulated)
        XCTAssertTrue(simEvent.id.hasPrefix("evt_sim_"))
        state.selectedEventForDetail = simEvent

        await state.signDecision(request: SignDecisionRequest(eventId: simEvent.id, decision: .approve))

        XCTAssertEqual(requestCount, 0)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertFalse(state.statusBannerIsError)
    }

    func testNonAlreadyResolvedConflict409KeepsCardPendingAndShowsError() async throws {
        let event = makeEvent(id: "evt-replay-conflict")
        let body = Data(#"{"error":{"code":"replay_conflict","message":"decision_id was already used with different request parameters"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertNotNil(state.statusBanner)
    }

    func testAlreadyResolvedDoesNotMatchLooseMessageWithoutExactCode() async throws {
        let event = makeEvent(id: "evt-loose-msg")
        let body = Data(#"{"error":{"code":"other_conflict","message":"event already processed"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 409, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertNotNil(state.statusBanner)
    }

    func testGenuine500ErrorKeepsCardPendingAndShowsError() async throws {
        let event = makeEvent(id: "evt-500")
        let body = Data(#"{"error":{"code":"internal_error","message":"boom"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            let resp = HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .deny))

        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertTrue(state.statusBanner?.contains("500") == true)
    }

    func testDeviceNotFound404KeepsCardPendingAndShowsError() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-device-not-found-404")
        let body = Data(#"{"error":{"code":"device_not_found","message":"device not found"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertTrue(state.statusBanner?.contains("404") == true)
    }

    func testBare404NonJsonKeepsCardPendingAndShowsError() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-bare-404")
        let body = Data("<html><body>404 Not Found</body></html>".utf8)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertTrue(state.statusBanner?.contains("404") == true)
    }

    func testLooseNotFound404CodeKeepsCardPendingAndShowsError() async throws {
        var requestCount = 0
        let event = makeEvent(id: "evt-loose-not-found-404")
        let body = Data(#"{"error":{"code":"not_found","message":"not found"}}"#.utf8)
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 404, httpVersion: nil, headerFields: nil)!
            return (resp, body)
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.events = [event]
        state.selectedEventForDetail = event

        await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

        XCTAssertEqual(requestCount, 1)
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertEqual(state.selectedEventForDetail?.id, event.id)
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBannerIsError)
        XCTAssertTrue(state.statusBanner?.contains("404") == true)
    }

    func testLocalSimulatedEventWithConfiguredEndpointResolvesLocallyWithZeroNetworkRequests() async throws {
        var requestCount = 0
        let gateClient = makeRealGateClient { req in
            requestCount += 1
            let resp = HTTPURLResponse(url: req.url!, statusCode: 500, httpVersion: nil, headerFields: nil)!
            return (resp, Data())
        }
        let state = makeState(gateClient: gateClient)
        state.appLanguage = .en
        state.endpoint = "https://sentinel.example.test"
        state.events = []
        state.simulateIncomingGateEvent()
        let simEvent = try XCTUnwrap(state.events.first)
        XCTAssertTrue(simEvent.isLocalSimulated)
        XCTAssertTrue(simEvent.id.hasPrefix("evt_sim_"))
        state.selectedEventForDetail = simEvent

        await state.signDecision(request: SignDecisionRequest(eventId: simEvent.id, decision: .approve))

        XCTAssertEqual(requestCount, 0)
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertNil(state.selectedEventForDetail)
        XCTAssertFalse(state.statusBannerIsError)
    }

    func testWireDecodeIgnoresForgedLocalSimulatedSource() throws {
        let json = """
        {
          "id": "evt_sim_forged",
          "cursor": 1,
          "caller": "agent-forged",
          "target": "repo/test",
          "action": "push",
          "title": "Forged simulated card",
          "reason": "attempt to bypass network",
          "risk": "none",
          "expiry": "2030-01-01T00:00:00Z",
          "status": "pending",
          "source": "localSimulated"
        }
        """.data(using: .utf8)!
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(decoded.source, .live)
        XCTAssertFalse(decoded.isLocalSimulated)
    }

    func testStatusBannerOverlayAnchorsToBottomAboveSafeArea() {
        XCTAssertEqual(RootView.statusBannerAlignment, .bottom)
        XCTAssertEqual(RootView.statusBannerTransitionEdge, .bottom)
    }
}
