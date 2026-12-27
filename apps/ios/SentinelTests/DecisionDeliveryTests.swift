import XCTest
@testable import Sentinel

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

    func testHttp409And404KeepCardPendingWithHonestLocalizedMessages() async throws {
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
        XCTAssertEqual(state.events.map(\.id), [event.id])
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertTrue(state.statusBanner?.contains("404") == true)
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
}
