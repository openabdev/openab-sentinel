import XCTest
@testable import Sentinel

@MainActor
final class HoldExpiryTests: XCTestCase {

    private func makeEvent(
        id: String,
        expiry: Date,
        cursor: Int64 = 1,
        status: EventStatus = .pending,
        risk: GateEvent.RiskLevel = .orange
    ) -> GateEvent {
        GateEvent(
            id: id,
            cursor: cursor,
            caller: "tester",
            target: "demo-org/demo-repo",
            action: "open PR",
            title: "Event \(id)",
            reason: "test",
            bodyRef: nil,
            scan: .init(),
            risk: risk,
            expiry: expiry,
            status: status
        )
    }

    private func makeTestAppState(now: Date, signer: SigningServiceProtocol = MockSigningService()) -> AppState {
        let suiteName = "sentinel.holdexpiry.tests.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        let demoDefaults = UserDefaults(suiteName: "\(suiteName).demo")!
        let queueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("hold-expiry-\(UUID().uuidString).json")
        let demoQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("hold-expiry-demo-\(UUID().uuidString).json")
        let state = AppState(
            signingService: signer,
            decisionQueue: OfflineDecisionQueue(fileURL: queueURL),
            userDefaults: defaults,
            demoSigningService: signer,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: demoQueueURL),
            demoPreferences: demoDefaults
        )
        state.nowProvider = { now }
        return state
    }

    func testPruneExpiredRemovesOnlyExpiredAndPreventsResurrection() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let t1 = t0.addingTimeInterval(300)

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let soon = makeEvent(id: "evt-soon", expiry: t0.addingTimeInterval(120), cursor: 1)
        let later = makeEvent(id: "evt-later", expiry: t0.addingTimeInterval(600), cursor: 2)

        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [soon, later],
            now: t0
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-soon", "evt-later"])

        let pruned = feed.pruneExpired(now: t1)
        XCTAssertEqual(pruned.map(\.id), ["evt-soon"])
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-later"])

        // Stale frame must not resurrect the expired event.
        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-soon", expiry: t1.addingTimeInterval(600), cursor: 3)],
            now: t1
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-later"])
    }

    func testMergeAndReconcileDropServerExpiredAndPastTtlEvents() {
        let endpoint = "https://gate.example.com"
        let now = Date(timeIntervalSince1970: 1_800_000_000)

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let live = makeEvent(id: "evt-live", expiry: now.addingTimeInterval(600), cursor: 1)
        let past = makeEvent(id: "evt-past", expiry: now.addingTimeInterval(-1), cursor: 2)

        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [live, past],
            now: now
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-live"])

        // Server pushes explicit expired event over WS.
        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-live", expiry: now.addingTimeInterval(600), cursor: 3, status: .expired)],
            now: now
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Snapshot reconcile excludes expired entries.
        let snapFresh = makeEvent(id: "evt-fresh", expiry: now.addingTimeInterval(900), cursor: 4)
        let snapExpired = makeEvent(id: "evt-snap-exp", expiry: now.addingTimeInterval(-5), cursor: 5)
        feed.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [snapFresh, snapExpired],
            now: now
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-fresh"])
    }

    func testExpiredGestureIsInertLocalDiscardWithNoSigningOrHistoryRecord() async {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let signer = MockSigningService()
        let appState = makeTestAppState(now: now, signer: signer)

        let expired = makeEvent(id: "evt-expired", expiry: now.addingTimeInterval(-10), risk: .red)
        let active = makeEvent(id: "evt-active", expiry: now.addingTimeInterval(300), risk: .orange)
        appState.events = [expired, active]

        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-expired", decision: .approve))

        XCTAssertEqual(signer.authenticateCallCount, 0, "Expired card must not prompt Face ID")
        XCTAssertTrue(appState.decisionHistory.isEmpty, "Expired discard must never record a deny/approve decision")
        XCTAssertEqual(appState.events.map(\.id), ["evt-active"])
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)

        // Also verify deny on expired card is inert local discard only.
        let expiredDeny = makeEvent(id: "evt-expired-deny", expiry: now.addingTimeInterval(-1), risk: .none)
        appState.events.append(expiredDeny)
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-expired-deny", decision: .deny))
        XCTAssertTrue(appState.decisionHistory.isEmpty)
        XCTAssertEqual(appState.events.map(\.id), ["evt-active"])
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
    }

    func testHandle410EventExpiredRetiresCardWithExplicitExpiredMessage() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)
        let evt = makeEvent(id: "evt-race", expiry: now.addingTimeInterval(5))
        appState.events = [evt]

        let error410 = PairingError.httpError(
            statusCode: 410,
            code: "event_expired",
            message: "event 'evt-race' has expired"
        )
        XCTAssertTrue(error410.isEventExpiredError)

        appState.handleDecisionSubmissionError(error410, eventId: "evt-race")
        XCTAssertTrue(appState.events.isEmpty)
        XCTAssertTrue(appState.decisionHistory.isEmpty)
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)

        // Generic 500 error keeps generic failure banner and preserves card for retry.
        let evt2 = makeEvent(id: "evt-other", expiry: now.addingTimeInterval(60))
        appState.events = [evt2]
        let error500 = PairingError.httpError(statusCode: 500, code: "internal_error", message: "boom")
        XCTAssertFalse(error500.isEventExpiredError)
        appState.handleDecisionSubmissionError(error500, eventId: "evt-other")
        XCTAssertEqual(appState.events.map(\.id), ["evt-other"])
        XCTAssertNotEqual(appState.statusBanner, GateEvent.expiredMessage)
    }

    func testKnownExpiredEventIsInertAcrossOpenAndSignEvenAfterPruning() async {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let signer = MockSigningService()
        let appState = makeTestAppState(now: now, signer: signer)

        let expired = makeEvent(id: "evt-pruned", expiry: now.addingTimeInterval(-5), risk: .red)
        appState.events = [expired]
        let pruned = appState.pruneExpiredEvents(now: now)
        XCTAssertEqual(pruned.map(\.id), ["evt-pruned"])
        XCTAssertTrue(appState.events.isEmpty)
        XCTAssertTrue(appState.isEventKnownExpired(id: "evt-pruned"))

        // openEvent must NOT synthesize a fresh actionable placeholder card.
        appState.openEvent(id: "evt-pruned")
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)

        // signDecision on the pruned expired ID must be strictly inert (no Face ID, no signing, no history).
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-pruned", decision: .approve))
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-pruned", decision: .deny))
        XCTAssertEqual(signer.authenticateCallCount, 0)
        XCTAssertTrue(appState.decisionHistory.isEmpty)
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
    }

    func testOpenNeverSeenEventDoesNotSynthesizeActionablePlaceholder() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)
        appState.events = []

        appState.openEvent(id: "evt-never-seen")
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)
    }

    func testSnapshotOmittedEventIsInertForApproveAndDeny() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let signer = MockSigningService()
        let appState = makeTestAppState(now: now, signer: signer)

        let eventE = makeEvent(id: "evt-omitted", expiry: now.addingTimeInterval(600), cursor: 1, risk: .red)
        appState.liveFeedState.reset(endpoint: endpoint, epoch: 0, initialCursor: 0)
        appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            incoming: [eventE],
            now: now
        )
        appState.events = appState.liveFeedState.currentEvents
        XCTAssertEqual(appState.events.map(\.id), ["evt-omitted"])

        // Authoritative empty status=pending snapshot omits E without explicit EXPIRED status.
        appState.liveFeedState.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            snapshot: [],
            now: now
        )
        appState.events = appState.liveFeedState.currentEvents
        XCTAssertTrue(appState.events.isEmpty)

        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-omitted", decision: .approve))
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-omitted", decision: .deny))

        XCTAssertEqual(signer.authenticateCallCount, 0, "Snapshot-omitted event must never invoke biometrics")
        XCTAssertTrue(appState.decisionHistory.isEmpty, "Snapshot-omitted event must never record history")
        let queued = try appState.decisionQueue.load()
        XCTAssertTrue(queued.isEmpty, "Snapshot-omitted event must never enqueue a signed decision")
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)
    }

    func testSnapshotOmittedEventWithStaleDetailCopyIsInertForApproveAndDeny() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let signer = MockSigningService()
        let appState = makeTestAppState(now: now, signer: signer)

        let eventE = makeEvent(id: "evt-omitted-detail", expiry: now.addingTimeInterval(600), cursor: 1, risk: .red)
        appState.liveFeedState.reset(endpoint: endpoint, epoch: 0, initialCursor: 0)
        appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            incoming: [eventE],
            now: now
        )
        appState.events = appState.liveFeedState.currentEvents
        appState.selectedEventForDetail = eventE

        // Authoritative empty snapshot omits E while selectedEventForDetail still holds stale copy.
        appState.liveFeedState.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            snapshot: [],
            now: now
        )
        appState.events = appState.liveFeedState.currentEvents
        XCTAssertTrue(appState.events.isEmpty)

        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-omitted-detail", decision: .approve))
        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-omitted-detail", decision: .deny))

        XCTAssertEqual(signer.authenticateCallCount, 0, "Stale detail copy must not authorize signing")
        XCTAssertTrue(appState.decisionHistory.isEmpty, "Stale detail copy must never record history")
        let queued = try appState.decisionQueue.load()
        XCTAssertTrue(queued.isEmpty, "Stale detail copy must never enqueue a signed decision")
        XCTAssertEqual(appState.statusBanner, GateEvent.expiredMessage)
        XCTAssertTrue(appState.statusBannerIsError)
    }
}
