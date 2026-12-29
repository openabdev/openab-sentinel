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

        // openEvent on a retained grey expired card opens read-only detail (status == .expired),
        // keeping the existing expired banner and disabled controls (#304).
        appState.openEvent(id: "evt-pruned")
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-pruned")
        XCTAssertEqual(appState.selectedEventForDetail?.status, .expired)
        XCTAssertTrue(appState.selectedEventForDetail?.isExpired(at: now) == true)

        // signDecision on the retained expired ID must be strictly inert (no Face ID, no signing, no history).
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
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-never-seen"))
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
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-omitted"))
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
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-omitted-detail"))
    }

    func testExpiredCardTransitionsToRetainedGreyCardWithOriginalSummary() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let tExpired = t0.addingTimeInterval(300)

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)
        let evt = GateEvent(
            id: "evt-grey",
            cursor: 1,
            caller: "agent-alpha",
            target: "org/repo",
            action: "合併 PR",
            title: "Ship #304",
            reason: "test",
            bodyRef: nil,
            scan: .init(),
            risk: .orange,
            expiry: t0.addingTimeInterval(120),
            status: .pending
        )

        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [evt], now: t0)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-grey"])
        XCTAssertTrue(feed.retainedExpiredEvents.isEmpty)

        let transitioned = feed.pruneExpired(now: tExpired)
        XCTAssertEqual(transitioned.map(\.id), ["evt-grey"])
        XCTAssertTrue(feed.currentEvents.isEmpty, "Expired card must leave active pending deck")
        XCTAssertEqual(feed.retainedExpiredEvents.count, 1)

        let retained = feed.retainedExpiredEvents[0]
        XCTAssertEqual(retained.id, "evt-grey")
        XCTAssertEqual(retained.status, .expired)
        XCTAssertEqual(retained.caller, "agent-alpha")
        XCTAssertEqual(retained.action, "合併 PR")
        XCTAssertEqual(retained.target, "org/repo")
        XCTAssertEqual(retained.title, "Ship #304")
        XCTAssertEqual(feed.displayEvents.map(\.id), ["evt-grey"])
        XCTAssertEqual(GateEvent.expiredLabel, "已過期")
        XCTAssertEqual(GateEvent.expiredMessage, "此請求已過期")
    }

    func testRetainedExpiredPrunesAfter24HoursAndClearsOnColdLaunch() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let tServerExpiryA = t0.addingTimeInterval(30)
        let tExpireA = t0.addingTimeInterval(60)
        let tExpireB = tExpireA.addingTimeInterval(3600)
        let tAlmost24hAfterA = tServerExpiryA.addingTimeInterval(GateEvent.expiredRetentionInterval - 1)
        let t24hAfterA = tServerExpiryA.addingTimeInterval(GateEvent.expiredRetentionInterval)

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)
        let evtA = makeEvent(id: "evt-a", expiry: tServerExpiryA, cursor: 1)
        let evtB = makeEvent(id: "evt-b", expiry: t0.addingTimeInterval(1800), cursor: 2)

        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [evtA, evtB], now: t0)
        feed.pruneExpired(now: tExpireA)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-a"])

        feed.pruneExpired(now: tExpireB)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-b", "evt-a"])

        // Just before 24h after A's server expiry: both retained.
        XCTAssertEqual(feed.pruneRetainedExpired(now: tAlmost24hAfterA), 0)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-b", "evt-a"])

        // Exactly 24h after A's server expiry: A evicted, B still retained.
        XCTAssertEqual(feed.pruneRetainedExpired(now: t24hAfterA), 1)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-b"])

        // Cold launch (fresh LiveFeedState) starts empty.
        let coldLaunchFeed = LiveFeedState()
        XCTAssertTrue(coldLaunchFeed.retainedExpiredEvents.isEmpty)
        XCTAssertTrue(coldLaunchFeed.displayEvents.isEmpty)

        // Session reset also clears retained expired cards.
        feed.reset(endpoint: endpoint, epoch: 2, initialCursor: 0)
        XCTAssertTrue(feed.retainedExpiredEvents.isEmpty)
    }

    func testRetainedExpiredCapsAt20EvictingOldestFirst() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        for i in 1...25 {
            let evt = makeEvent(id: "evt-\(i)", expiry: t0.addingTimeInterval(-60 + TimeInterval(i)), cursor: Int64(i))
            feed.discardExpiredEvent(eventId: evt.id, fallbackEvent: evt, now: t0.addingTimeInterval(TimeInterval(i)))
        }

        XCTAssertEqual(feed.retainedExpiredEvents.count, GateEvent.maxRetainedExpiredCards)
        let expectedIds = (1...25).reversed().prefix(20).map { "evt-\($0)" }
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), expectedIds)
        XCTAssertTrue(feed.isKnownExpired(eventId: "evt-1"))
        XCTAssertTrue(feed.isKnownExpired(eventId: "evt-25"))
    }

    func testServerExpiredWsFrameTransitionsPendingCardToRetainedGreyCard() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let live = makeEvent(id: "evt-ws", expiry: t0.addingTimeInterval(1800), cursor: 1)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [live], now: t0)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-ws"])

        let expiredFrame = makeEvent(id: "evt-ws", expiry: t0.addingTimeInterval(1800), cursor: 2, status: .expired)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [expiredFrame], now: t0.addingTimeInterval(5))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-ws"])
        XCTAssertEqual(feed.retainedExpiredEvents[0].status, .expired)
    }

    func testOmittedExpiredEventBeforePruneTickTransitionsToGreyCard() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let tAfterExpiry = t0.addingTimeInterval(120)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let expiringSoon = makeEvent(id: "evt-race-omit", expiry: t0.addingTimeInterval(60), cursor: 1)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [expiringSoon], now: t0)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-race-omit"])

        // Snapshot arrives before pruneExpired() tick and omits the newly expired card.
        feed.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            now: tAfterExpiry
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-race-omit"])
        XCTAssertEqual(feed.retainedExpiredEvents[0].status, .expired)
    }

    func testRetentionAnchorsToServerExpiryWhenObservedAlreadyExpired() {
        let endpoint = "https://gate.example.com"
        let twelveHours: TimeInterval = 12 * 60 * 60
        let tServerExpiry = Date(timeIntervalSince1970: 1_800_000_000)
        let tObserved = tServerExpiry.addingTimeInterval(twelveHours)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let staleEvt = makeEvent(id: "evt-12h-old", expiry: tServerExpiry, cursor: 1)
        feed.discardExpiredEvent(eventId: staleEvt.id, fallbackEvent: staleEvt, now: tObserved)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-12h-old"])

        // 11h59m after observation (~23h59m after server expiry): still retained.
        XCTAssertEqual(feed.pruneRetainedExpired(now: tObserved.addingTimeInterval(twelveHours - 60)), 0)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-12h-old"])

        // 12h after observation (24h after server expiry): evicted.
        XCTAssertEqual(feed.pruneRetainedExpired(now: tObserved.addingTimeInterval(twelveHours)), 1)
        XCTAssertTrue(feed.retainedExpiredEvents.isEmpty)
    }

    func testRetainedGreyCardCannotCoexistWithPendingCardOfSameId() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let evt = makeEvent(id: "evt-dup", expiry: t0.addingTimeInterval(60), cursor: 10)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [evt], now: t0)
        feed.pruneExpired(now: t0.addingTimeInterval(120))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-dup"])

        // Reconcile/merge with same ID must not allow coexistence (grey wins).
        let revived = makeEvent(id: "evt-dup", expiry: t0.addingTimeInterval(3600), cursor: 1, status: .pending)
        feed.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [revived],
            previousCursor: 10,
            now: t0.addingTimeInterval(120)
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-dup"])
    }

    func testDismissRetainedExpiredRemovesCardAndPreventsResurrection() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let expLeft = makeEvent(id: "evt-exp-left", expiry: t0.addingTimeInterval(-10), cursor: 1, status: .expired)
        let expRight = makeEvent(id: "evt-exp-right", expiry: t0.addingTimeInterval(-5), cursor: 2, status: .expired)
        feed.discardExpiredEvent(eventId: expLeft.id, fallbackEvent: expLeft, now: t0)
        feed.discardExpiredEvent(eventId: expRight.id, fallbackEvent: expRight, now: t0)
        XCTAssertEqual(feed.retainedExpiredEvents.count, 2)

        XCTAssertTrue(feed.dismissRetainedExpired(eventId: expLeft.id))
        XCTAssertEqual(feed.retainedExpiredEvents.map(\.id), ["evt-exp-right"])

        // Second dismiss is idempotent and returns false.
        XCTAssertFalse(feed.dismissRetainedExpired(eventId: expLeft.id))

        XCTAssertTrue(feed.dismissRetainedExpired(eventId: expRight.id))
        XCTAssertTrue(feed.retainedExpiredEvents.isEmpty)

        // Neither live WS merge nor snapshot refresh may resurrect dismissed expired cards.
        let revivedLeft = makeEvent(id: "evt-exp-left", expiry: t0.addingTimeInterval(600), cursor: 10, status: .pending)
        let revivedRight = makeEvent(id: "evt-exp-right", expiry: t0.addingTimeInterval(600), cursor: 11, status: .expired)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [revivedLeft, revivedRight], now: t0)
        feed.reconcileSnapshotIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, snapshot: [revivedLeft, revivedRight], previousCursor: 11, now: t0)
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertTrue(feed.retainedExpiredEvents.isEmpty)
    }

    func testDismissRetainedExpiredDoesNotRemoveActivePendingCard() {
        let endpoint = "https://gate.example.com"
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        let pending = makeEvent(id: "evt-pending", expiry: now.addingTimeInterval(600), cursor: 1)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [pending], now: now)
        XCTAssertFalse(feed.dismissRetainedExpired(eventId: pending.id))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-pending"])

        let state = makeTestAppState(now: now)
        state.events = [pending]
        let revBefore = state.cardRenderRevision
        XCTAssertFalse(state.dismissRetainedExpired(eventId: pending.id))
        XCTAssertEqual(state.events.map(\.id), ["evt-pending"])
        XCTAssertEqual(state.cardRenderRevision, revBefore)
        XCTAssertTrue(state.decisionHistory.isEmpty)
    }

    func testAppStateDismissRetainedExpiredUpdatesCountDisappearsAndSendsZeroDecisions() {
        final class SpySigningService: SigningServiceProtocol {
            let base = MockSigningService()
            private(set) var signCallCount = 0
            func authenticateOwnerPresence(reason: String) async throws -> String {
                try await base.authenticateOwnerPresence(reason: reason)
            }
            func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
                signCallCount += 1
                return try await base.signDecision(eventId: eventId, decision: decision)
            }
            func signDecision(eventId: String, decision: DecisionKind, requireOwnerPresence: Bool) async throws -> SignedDecision {
                signCallCount += 1
                return try await base.signDecision(eventId: eventId, decision: decision, requireOwnerPresence: requireOwnerPresence)
            }
        }

        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let spy = SpySigningService()
        let state = makeTestAppState(now: now, signer: spy)

        let exp1 = makeEvent(id: "evt-e1", expiry: now.addingTimeInterval(-30), cursor: 1, status: .expired)
        let exp2 = makeEvent(id: "evt-e2", expiry: now.addingTimeInterval(-10), cursor: 2, status: .expired)
        state.events = [exp1, exp2]
        state.discardExpiredEvent(eventId: exp1.id, showBanner: false)
        state.discardExpiredEvent(eventId: exp2.id, showBanner: false)
        XCTAssertEqual(state.retainedExpiredCards.count, 2)

        let rev1 = state.cardRenderRevision
        XCTAssertTrue(state.dismissRetainedExpired(eventId: exp1.id))
        XCTAssertEqual(state.retainedExpiredCards.count, 1)
        XCTAssertEqual(state.retainedExpiredEvents.map(\.id), ["evt-e2"])
        XCTAssertGreaterThan(state.cardRenderRevision, rev1)

        let rev2 = state.cardRenderRevision
        XCTAssertTrue(state.dismissRetainedExpired(eventId: exp2.id))
        XCTAssertTrue(state.retainedExpiredCards.isEmpty)
        XCTAssertTrue(state.displayEvents.isEmpty)
        XCTAssertGreaterThan(state.cardRenderRevision, rev2)

        XCTAssertEqual(spy.signCallCount, 0)
        XCTAssertEqual(spy.base.authenticateCallCount, 0)
        XCTAssertTrue(state.decisionHistory.isEmpty)
    }

    func testDismissRetainedExpiredDemoMode() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let state = makeTestAppState(now: now)
        state.enterDemoMode()

        let exp = makeEvent(id: "evt-demo-exp", expiry: now.addingTimeInterval(-15), cursor: 1, status: .expired)
        state.events = [exp]
        state.discardExpiredEvent(eventId: exp.id, showBanner: false)
        XCTAssertEqual(state.retainedExpiredCards.map(\.event.id), ["evt-demo-exp"])

        let revBefore = state.cardRenderRevision
        XCTAssertTrue(state.dismissRetainedExpired(eventId: exp.id))
        XCTAssertTrue(state.retainedExpiredCards.isEmpty)
        XCTAssertGreaterThan(state.cardRenderRevision, revBefore)
        XCTAssertTrue(state.decisionHistory.isEmpty)
    }

    func testPlaceholderCardHTMLExpiredSwipeDiscardBothDirectionsAndPendingRegression() throws {
        let htmlURL = try XCTUnwrap(
            Bundle(for: AppState.self).url(forResource: "placeholder-card", withExtension: "html"),
            "placeholder-card.html must be bundled"
        )
        let html = try String(contentsOf: htmlURL, encoding: .utf8)
        XCTAssertTrue(html.contains("function sendDismissExpired(id)"))
        XCTAssertTrue(html.contains("window.webkit?.messageHandlers?.dismissExpired?.postMessage({ id })"))
        XCTAssertTrue(html.contains("function attachExpiredSwipeHandlers(cardEl, signal)"))
        XCTAssertTrue(html.contains("discardCard('right')"))
        XCTAssertTrue(html.contains("discardCard('left')"))
        XCTAssertTrue(html.contains("state.expiredCards = state.expiredCards.filter((ev) => ev.id !== eventId)"))
        // Pending card swipe semantics remain intact.
        XCTAssertTrue(html.contains("const topCard = container.querySelector('.deck-card.is-top:not(.is-expired)')"))
        XCTAssertTrue(html.contains("function attachSwipeHandlers(cardEl)"))
        XCTAssertTrue(html.contains("function swipeDirectionMap()"))
        // Ensure attachExpiredSwipeHandlers never calls sendSignDecision.
        let expiredFnRange = try XCTUnwrap(html.range(of: "function attachExpiredSwipeHandlers"))
        let renderFnRange = try XCTUnwrap(html.range(of: "function render()"))
        let expiredFnBody = String(html[expiredFnRange.lowerBound..<renderFnRange.lowerBound])
        XCTAssertFalse(expiredFnBody.contains("sendSignDecision"))
        XCTAssertTrue(expiredFnBody.contains("sendDismissExpired(eventId)"))
        XCTAssertTrue(expiredFnBody.contains("if (isDiscarding) return;"))
        // Dead non-AbortController fallback branch removed so window listeners cannot leak.
        XCTAssertFalse(html.contains("attachExpiredSwipeHandlers(expiredCard, null)"))
    }

    func testDismissExpiredPrePruneRaceAtomicallyExpiresAndPreventsResurrection() {
        let endpoint = "https://gate.example.com"
        let t0 = Date(timeIntervalSince1970: 1_800_000_000)
        let tAfterExpiry = t0.addingTimeInterval(120)
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        // Event is still in currentEvents when expiry < now (pruneExpired has not run yet).
        let expiringSoon = makeEvent(id: "evt-pre-prune-race", expiry: t0.addingTimeInterval(60), cursor: 1)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [expiringSoon], now: t0)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-pre-prune-race"])
        XCTAssertTrue(feed.retainedExpiredCards.isEmpty)

        // Atomic expire-then-dismiss removes it from currentEvents and writes both tombstones.
        XCTAssertTrue(feed.dismissRetainedExpired(eventId: expiringSoon.id, now: tAfterExpiry))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertTrue(feed.retainedExpiredCards.isEmpty)
        XCTAssertTrue(feed.isKnownExpired(eventId: expiringSoon.id))

        // Repeat dismiss is idempotent and returns false.
        XCTAssertFalse(feed.dismissRetainedExpired(eventId: expiringSoon.id, now: tAfterExpiry))

        // Neither live WS merge nor snapshot refresh may resurrect it.
        let revived = makeEvent(id: "evt-pre-prune-race", expiry: tAfterExpiry.addingTimeInterval(600), cursor: 10, status: .pending)
        feed.mergeEventsIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, incoming: [revived], now: tAfterExpiry)
        feed.reconcileSnapshotIfActive(endpoint: endpoint, epoch: 1, isDemoMode: false, snapshot: [revived], previousCursor: 10, now: tAfterExpiry)
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertTrue(feed.retainedExpiredCards.isEmpty)

        // Demo mode AppState pre-prune race also removes expired pending event without decision history.
        let state = makeTestAppState(now: tAfterExpiry)
        state.enterDemoMode()
        state.events = [expiringSoon]
        let revBefore = state.cardRenderRevision
        XCTAssertTrue(state.dismissRetainedExpired(eventId: expiringSoon.id))
        XCTAssertTrue(state.events.isEmpty)
        XCTAssertTrue(state.retainedExpiredCards.isEmpty)
        XCTAssertGreaterThan(state.cardRenderRevision, revBefore)
        XCTAssertTrue(state.decisionHistory.isEmpty)
    }

    // MARK: - Expanded card snapshot semantics (#333)

    func testMergeLiveEventsSyncsSameIdUpdateToSelectedEventForDetail() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let appState = makeTestAppState(now: now)
        let epoch: UInt64 = 0

        let initial = GateEvent(
            id: "evt-sync",
            cursor: 1,
            caller: "agent-alpha",
            target: "org/repo",
            action: "write",
            title: "Initial title",
            reason: "Initial reason",
            bodyRef: nil,
            scan: .init(),
            risk: .orange,
            expiry: now.addingTimeInterval(300),
            status: .pending
        )
        appState.mergeLiveEvents([initial], endpoint: endpoint, epoch: epoch)
        appState.openEvent(id: "evt-sync")
        XCTAssertEqual(appState.selectedEventForDetail?.title, "Initial title")
        XCTAssertEqual(appState.selectedEventForDetail?.risk, .orange)

        let updated = GateEvent(
            id: "evt-sync",
            cursor: 2,
            caller: "agent-alpha",
            target: "org/repo",
            action: "write",
            title: "Updated title",
            reason: "Escalated reason",
            bodyRef: nil,
            scan: .init(),
            risk: .red,
            expiry: now.addingTimeInterval(120),
            status: .pending
        )
        appState.mergeLiveEvents([updated], endpoint: endpoint, epoch: epoch)

        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-sync")
        XCTAssertEqual(appState.selectedEventForDetail?.title, "Updated title")
        XCTAssertEqual(appState.selectedEventForDetail?.reason, "Escalated reason")
        XCTAssertEqual(appState.selectedEventForDetail?.risk, .red)
        XCTAssertEqual(appState.selectedEventForDetail?.expiry, now.addingTimeInterval(120))
    }

    func testReconcileSelectedEventForDetailSyncsSameIdUpdateAndPreservesRetainedExpired() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)

        let oldPending = makeEvent(id: "evt-snap-sync", expiry: now.addingTimeInterval(300), cursor: 1, risk: .orange)
        let newPending = GateEvent(
            id: "evt-snap-sync",
            cursor: 2,
            caller: oldPending.caller,
            target: oldPending.target,
            action: oldPending.action,
            title: "Snapshot updated title",
            reason: "Updated reason",
            bodyRef: nil,
            scan: .init(),
            risk: .red,
            expiry: now.addingTimeInterval(90),
            status: .pending
        )
        appState.events = [newPending]
        appState.selectedEventForDetail = oldPending
        appState.reconcileSelectedEventForDetail(removedNotice: true)
        XCTAssertEqual(appState.selectedEventForDetail, newPending)
        XCTAssertNil(appState.statusBanner)

        // Retained expired card stays open across authoritative refresh even when absent from `events`.
        let endpoint = "https://gate.example.com"
        appState.liveFeedState.reset(endpoint: endpoint, epoch: 0, initialCursor: 0)
        let expiredEvt = makeEvent(id: "evt-retained-open", expiry: now.addingTimeInterval(-60), cursor: 3, risk: .orange)
        appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            incoming: [expiredEvt],
            now: now.addingTimeInterval(-120)
        )
        appState.pruneExpiredEvents(now: now)
        appState.events = []
        appState.openEvent(id: "evt-retained-open")
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-retained-open")
        XCTAssertEqual(appState.selectedEventForDetail?.status, .expired)

        appState.reconcileSelectedEventForDetail(removedNotice: true)
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-retained-open")
        XCTAssertEqual(appState.selectedEventForDetail?.status, .expired)
        XCTAssertNil(appState.statusBanner)
    }

    func testReconcileSelectedEventForDetailShowsRemovedNoticeOnExternalRemoval() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)
        let pending = makeEvent(id: "evt-removed-remotely", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        appState.events = []
        appState.selectedEventForDetail = pending

        // Incremental merge (removedNotice: false) does not dismiss.
        appState.reconcileSelectedEventForDetail(removedNotice: false)
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-removed-remotely")
        XCTAssertNil(appState.statusBanner)

        // Authoritative snapshot (removedNotice: true) dismisses and posts localized notice.
        appState.reconcileSelectedEventForDetail(removedNotice: true)
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
    }

    func testReconcileSelectedEventForDetailShowsExpiredBannerWhenTombstonedExpired() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)
        let tombstoned = makeEvent(id: "evt-tombstoned", expiry: now.addingTimeInterval(-30), cursor: 1, risk: .orange)
        appState.events = []
        appState.discardExpiredEvent(eventId: "evt-tombstoned", showBanner: false)
        appState.selectedEventForDetail = tombstoned

        appState.reconcileSelectedEventForDetail(removedNotice: true)
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)
    }

    func testRefreshPendingEventsClearsRemovedNonRetainedCardAndShowsBanner() async {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.refresh.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let pending = makeEvent(id: "evt-refresh-removed", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [pending],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-refresh-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }

        // Initial authoritative snapshot populates `events`.
        _ = await appState.refreshPendingEvents()
        XCTAssertEqual(appState.events.map(\.id), ["evt-refresh-removed"])

        // User opens the non-retained pending card.
        appState.openEvent(id: "evt-refresh-removed")
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-refresh-removed")
        XCTAssertNil(appState.statusBanner)

        // Subsequent authoritative snapshot omits the card -> refresh path clears overlay and fires banner.
        stub.nextSnapshot = EventsSnapshot(
            events: [],
            latestCursor: 2,
            instanceId: "boot-1"
        )
        _ = await appState.refreshPendingEvents()

        XCTAssertTrue(appState.events.isEmpty)
        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
    }

    func testReconcileSelectedEventForDetailSyncsMutatedRetainedExpiredContent() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let appState = makeTestAppState(now: now)
        appState.liveFeedState.reset(endpoint: endpoint, epoch: 0, initialCursor: 0)

        let originalExpired = GateEvent(
            id: "evt-retained-refresh",
            cursor: 1,
            caller: "tester",
            target: "demo-org/demo-repo",
            action: "open PR",
            title: "Original retained title",
            reason: "Original retained reason",
            bodyRef: nil,
            scan: .init(),
            risk: .orange,
            expiry: now.addingTimeInterval(-60),
            status: .pending
        )
        appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            incoming: [originalExpired],
            now: now.addingTimeInterval(-120)
        )
        appState.pruneExpiredEvents(now: now)
        appState.events = []

        appState.openEvent(id: "evt-retained-refresh")
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-retained-refresh")
        XCTAssertEqual(appState.selectedEventForDetail?.title, "Original retained title")
        XCTAssertEqual(appState.selectedEventForDetail?.reason, "Original retained reason")
        XCTAssertEqual(appState.selectedEventForDetail?.status, .expired)

        // Mutate the retained record's title/reason and sync into AppState.retainedExpiredCards.
        let updatedExpired = GateEvent(
            id: "evt-retained-refresh",
            cursor: 2,
            caller: "tester",
            target: "demo-org/demo-repo",
            action: "open PR",
            title: "Updated retained title",
            reason: "Updated retained reason",
            bodyRef: nil,
            scan: .init(),
            risk: .red,
            expiry: now.addingTimeInterval(-60),
            status: .pending
        )
        appState.liveFeedState.reset(endpoint: endpoint, epoch: 0, initialCursor: 0)
        appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 0,
            isDemoMode: false,
            incoming: [updatedExpired],
            now: now.addingTimeInterval(-120)
        )
        appState.pruneExpiredEvents(now: now)
        appState.events = []

        appState.reconcileSelectedEventForDetail(removedNotice: true)
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-retained-refresh")
        XCTAssertEqual(appState.selectedEventForDetail?.title, "Updated retained title")
        XCTAssertEqual(appState.selectedEventForDetail?.reason, "Updated retained reason")
        XCTAssertEqual(appState.selectedEventForDetail?.risk, .red)
        XCTAssertEqual(appState.selectedEventForDetail?.status, .expired)
        XCTAssertNil(appState.statusBanner)
    }

    func testAutopilotDeadlineDecodesAndAnchorsRemainingSeconds() throws {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601

        let withDeadlineJSON = """
        {
          "id": "evt-ap-ios",
          "cursor": 9,
          "caller": "agent",
          "target": "owner/repo",
          "action": "留下留言",
          "title": "Comment on #1",
          "reason": "Automated note",
          "risk": "none",
          "expiry": "2030-01-01T00:10:00Z",
          "status": "pending",
          "autopilot_deadline_at": "2030-01-01T00:00:15Z"
        }
        """.data(using: .utf8)!
        let event = try decoder.decode(GateEvent.self, from: withDeadlineJSON)
        let deadline = try XCTUnwrap(event.autopilotDeadlineAt)
        XCTAssertEqual(event.autopilotRemainingSeconds(at: deadline.addingTimeInterval(-15)), 15)
        XCTAssertEqual(event.autopilotRemainingSeconds(at: deadline.addingTimeInterval(-8.8)), 9)
        XCTAssertEqual(event.autopilotRemainingSeconds(at: deadline), 0)
        XCTAssertEqual(event.autopilotRemainingSeconds(at: deadline.addingTimeInterval(5)), 0)

        let spaJS = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [event]))
        XCTAssertTrue(spaJS.contains("autopilot_deadline_at"))

        // Fractional seconds must survive bridge re-encoding (B5 F1) so iOS matches Android/server.
        let fractionalEvent = GateEvent(
            id: "evt-ap-frac",
            cursor: 12,
            caller: "agent",
            target: "owner/repo",
            action: "留下留言",
            title: "Comment frac",
            reason: "Automated note",
            bodyRef: nil,
            scan: event.scan,
            risk: .none,
            expiry: event.expiry,
            status: .pending,
            visibility: nil,
            payload: nil,
            autopilotDeadlineAt: deadline.addingTimeInterval(0.75)
        )
        let fracJS = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [fractionalEvent]))
        XCTAssertTrue(
            fracJS.contains("2030-01-01T00:00:15.750Z"),
            "Expected fractional seconds preserved in bridge JS, got: \(fracJS)"
        )

        let nonPending = GateEvent(
            id: event.id,
            cursor: event.cursor,
            caller: event.caller,
            target: event.target,
            action: event.action,
            title: event.title,
            reason: event.reason,
            bodyRef: nil,
            scan: event.scan,
            risk: event.risk,
            expiry: event.expiry,
            status: .approved,
            visibility: nil,
            payload: nil,
            autopilotDeadlineAt: deadline
        )
        XCTAssertNil(nonPending.autopilotRemainingSeconds(at: deadline.addingTimeInterval(-10)))

        let invalidDeadlineJSON = """
        {
          "id": "evt-ap-bad",
          "cursor": 10,
          "caller": "agent",
          "target": "owner/repo",
          "action": "留下留言",
          "title": "Comment on #2",
          "reason": "Note",
          "risk": "none",
          "expiry": "2030-01-01T00:10:00Z",
          "status": "pending",
          "autopilot_deadline_at": "not-a-timestamp"
        }
        """.data(using: .utf8)!
        let lenientEvent = try decoder.decode(GateEvent.self, from: invalidDeadlineJSON)
        XCTAssertNil(lenientEvent.autopilotDeadlineAt)
        XCTAssertNil(lenientEvent.autopilotRemainingSeconds(at: deadline.addingTimeInterval(-10)))

        let absentJSON = """
        {
          "id": "evt-ap-none",
          "cursor": 11,
          "caller": "agent",
          "target": "owner/repo",
          "action": "留下留言",
          "title": "Comment on #3",
          "reason": "Note",
          "risk": "none",
          "expiry": "2030-01-01T00:10:00Z",
          "status": "pending"
        }
        """.data(using: .utf8)!
        let absentEvent = try decoder.decode(GateEvent.self, from: absentJSON)
        XCTAssertNil(absentEvent.autopilotDeadlineAt)
        let absentJS = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [absentEvent]))
        XCTAssertFalse(absentJS.contains("autopilot_deadline_at"))
    }

    func testAutopilotCountdownTracksNonDefaultServerDeadlinesAndOmitsOrangeRed() throws {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let now = ISO8601DateFormatter().date(from: "2030-01-01T00:00:00Z")!

        for seconds in [47, 75] {
            let deadlineStr = ISO8601DateFormatter().string(from: now.addingTimeInterval(TimeInterval(seconds)))
            let json = """
            {
              "id": "evt-ap-\(seconds)",
              "cursor": \(seconds),
              "caller": "agent",
              "target": "owner/repo",
              "action": "留下留言",
              "title": "Comment",
              "reason": "Note",
              "risk": "none",
              "expiry": "2030-01-01T00:10:00Z",
              "status": "pending",
              "autopilot_deadline_at": "\(deadlineStr)"
            }
            """.data(using: .utf8)!
            let ev = try decoder.decode(GateEvent.self, from: json)
            XCTAssertEqual(ev.autopilotRemainingSeconds(at: now), seconds)
        }

        for risk in ["orange", "red"] {
            let json = """
            {
              "id": "evt-ap-\(risk)",
              "cursor": 100,
              "caller": "agent",
              "target": "owner/repo",
              "action": "刪除",
              "title": "Risky",
              "reason": "Note",
              "risk": "\(risk)",
              "expiry": "2030-01-01T00:10:00Z",
              "status": "pending",
              "autopilot_deadline_at": "2030-01-01T00:00:47Z"
            }
            """.data(using: .utf8)!
            let ev = try decoder.decode(GateEvent.self, from: json)
            XCTAssertNil(ev.autopilotRemainingSeconds(at: now))
        }
    }

    // MARK: - Push-Open Sync & False Expired Banner Regression Tests (#543)

    private func waitUntil(
        timeoutNanoseconds: UInt64 = 2_000_000_000,
        condition: @MainActor () -> Bool
    ) async {
        let step: UInt64 = 10_000_000
        var elapsed: UInt64 = 0
        while !condition() && elapsed < timeoutNanoseconds {
            try? await Task.sleep(nanoseconds: step)
            elapsed += step
        }
    }

    func testPushOpenWhileUnsyncedRefreshesAndOpensValidCardWithoutExpiredBanner() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.sync.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let fresh = makeEvent(id: "evt-push-fresh", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [fresh],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-push-sync-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        // Seed a stale expired error banner to verify the async resolve path clears it once the valid card opens.
        appState.setStatusBanner(L10n.t("detail_expired_banner", appState.appLanguage), isError: true)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)

        // Simulate tapping push notification before local state has synced.
        appState.openEvent(id: "evt-push-fresh")

        await waitUntil {
            appState.selectedEventForDetail?.id == "evt-push-fresh" && appState.pendingOpenEventId == nil
        }

        XCTAssertEqual(stub.fetchSnapshotCallCount, 1)
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-push-fresh")
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
    }

    func testPushOpenWhileUnsyncedWhenRefreshFailsDoesNotShowExpiredBanner() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.fail.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let stub = HoldExpiryStubGateClient(nextError: URLError(.notConnectedToInternet))
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-push-fail-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        // Pre-seed a stale expired banner to verify refresh failure clears it rather than leaving it pinned.
        appState.setStatusBanner(L10n.t("detail_expired_banner", appState.appLanguage), isError: true)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)

        appState.openEvent(id: "evt-push-offline")
        await waitUntil {
            stub.fetchSnapshotCallCount >= 1 && appState.pendingOpenEventId == nil
        }

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-push-offline"))
    }

    func testPushOpenRemotelyResolvedEventAfterRefreshShowsNeutralRemovedBanner() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.remote.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        // Authoritative snapshot succeeds with empty pending list (event resolved elsewhere).
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 5,
                instanceId: "boot-1"
            )
        )
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-push-remote-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        appState.openEvent(id: "evt-handled-elsewhere")
        await waitUntil {
            stub.fetchSnapshotCallCount >= 1 && appState.pendingOpenEventId == nil
        }

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-handled-elsewhere"))
    }

    func testPushOpenTrulyExpiredEventStillShowsExpiredBanner() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)

        let expired = makeEvent(id: "evt-truly-expired", expiry: now.addingTimeInterval(-30), risk: .orange)
        appState.events = [expired]

        appState.openEvent(id: "evt-truly-expired")
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)
        XCTAssertTrue(appState.isEventKnownExpired(id: "evt-truly-expired"))
    }

    func testOpeningValidCardClearsStaleExpiredErrorBanner() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let appState = makeTestAppState(now: now)
        let valid = makeEvent(id: "evt-valid-clear", expiry: now.addingTimeInterval(600), risk: .orange)
        appState.events = [valid]

        // Seed a lingering expired error banner.
        appState.setStatusBanner(L10n.t("detail_expired_banner", appState.appLanguage), isError: true)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)

        // Opening a valid non-expired card must clear the stale expired toast.
        appState.openEvent(id: "evt-valid-clear")
        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-valid-clear")
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
    }

    func testSignDecisionPostAwaitRemovedEventShowsNeutralBannerWithoutExpiredTombstone() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let valid = makeEvent(id: "evt-removed-mid-sign", expiry: now.addingTimeInterval(600), risk: .orange)

        var onSignStarted: (@MainActor () -> Void)?
        let signer = HookedSigningService {
            await MainActor.run {
                onSignStarted?()
            }
        }
        let appState = makeTestAppState(now: now, signer: signer)
        appState.endpoint = endpoint
        appState.events = [valid]
        appState.selectedEventForDetail = valid

        onSignStarted = {
            // Simulate event resolved remotely while signing was in flight.
            appState.events.removeAll { $0.id == "evt-removed-mid-sign" }
        }

        await appState.signDecision(request: SignDecisionRequest(eventId: "evt-removed-mid-sign", decision: .approve))

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertTrue(appState.decisionHistory.isEmpty)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_removed_remotely_banner", appState.appLanguage))
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-removed-mid-sign"))
    }

    func testPendingOpenCancelledWhenEndpointChangesDuringInFlightRefresh() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.epchange.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let fresh = makeEvent(id: "evt-inflight-ep", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [fresh],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        var resumeFetch: CheckedContinuation<Void, Never>?
        stub.onFetchSnapshot = {
            await withCheckedContinuation { continuation in
                resumeFetch = continuation
            }
        }

        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-epchange-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        appState.openEvent(id: "evt-inflight-ep")
        await waitUntil { stub.fetchSnapshotCallCount == 1 && resumeFetch != nil }

        // Change endpoint while refreshPendingEvents() is still in flight.
        appState.endpoint = "https://other-gate.example.com"
        XCTAssertNil(appState.pendingOpenEventId)

        // Complete the stale snapshot fetch and let any pending tasks drain.
        resumeFetch?.resume()
        resumeFetch = nil
        try? await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertNil(appState.pendingOpenEventId)
    }

    func testPendingOpenCancelledWhenEnteringDemoModeDuringInFlightRefresh() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.demo.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: "\(suiteName).demo"))
        defer {
            defaults.removePersistentDomain(forName: suiteName)
            demoDefaults.removePersistentDomain(forName: "\(suiteName).demo")
        }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let fresh = makeEvent(id: "evt-inflight-demo", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [fresh],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        var resumeFetch: CheckedContinuation<Void, Never>?
        stub.onFetchSnapshot = {
            await withCheckedContinuation { continuation in
                resumeFetch = continuation
            }
        }

        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-demo-cancel-\(UUID().uuidString).json")
            ),
            userDefaults: defaults,
            demoSigningService: MockSigningService(),
            demoDecisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-demo-cancel-q-\(UUID().uuidString).json")
            ),
            demoPreferences: demoDefaults
        )
        appState.nowProvider = { now }
        appState.events = []

        appState.openEvent(id: "evt-inflight-demo")
        await waitUntil { stub.fetchSnapshotCallCount == 1 && resumeFetch != nil }

        // Enter Demo Mode (bumps profileGeneration and switches mode) while refresh is in flight.
        appState.enterDemoMode()
        appState.dismissStatusBanner()
        XCTAssertNil(appState.pendingOpenEventId)

        // Complete the stale snapshot fetch and let any pending tasks drain.
        resumeFetch?.resume()
        resumeFetch = nil
        try? await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertNil(appState.pendingOpenEventId)
    }

    func testPushOpenIgnoredSnapshotDoesNotShowRemovedOrExpiredBanner() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.ignored.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        // First establish synced epoch/seq state via an authoritative sync-header snapshot.
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 10,
                instanceId: "boot-1",
                syncEpoch: "epoch-1",
                syncSeq: 10
            )
        )
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-ignored-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        _ = await appState.refreshPendingEvents()
        XCTAssertEqual(stub.fetchSnapshotCallCount, 1)

        // Next snapshot is stale (older syncSeq on same epoch) -> LiveFeedState ignores it (snapshotApplied == false).
        stub.nextSnapshot = EventsSnapshot(
            events: [],
            latestCursor: 5,
            instanceId: "boot-1",
            syncEpoch: "epoch-1",
            syncSeq: 5
        )
        appState.setStatusBanner(L10n.t("detail_expired_banner", appState.appLanguage), isError: true)

        appState.openEvent(id: "evt-ignored-snap")
        await waitUntil {
            stub.fetchSnapshotCallCount == 2 && appState.pendingOpenEventId == nil
        }

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertFalse(appState.isEventKnownExpired(id: "evt-ignored-snap"))
    }

    func testPushOpenUnsyncedRefreshReturnsAlreadyExpiredEventShowsExpiredBanner() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.expiredsnap.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let alreadyExpired = makeEvent(
            id: "evt-unsynced-expired",
            expiry: now.addingTimeInterval(-30),
            cursor: 1,
            risk: .orange
        )
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [alreadyExpired],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-unsynced-exp-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        appState.openEvent(id: "evt-unsynced-expired")
        await waitUntil {
            stub.fetchSnapshotCallCount == 1 && appState.pendingOpenEventId == nil
        }

        XCTAssertNil(appState.selectedEventForDetail)
        XCTAssertEqual(appState.statusBanner, L10n.t("detail_expired_banner", appState.appLanguage))
        XCTAssertTrue(appState.statusBannerIsError)
        XCTAssertTrue(appState.isEventKnownExpired(id: "evt-unsynced-expired"))
    }

    func testRapidReentrantOpenEventSupersedesEarlierInFlightRefresh() async throws {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let endpoint = "https://gate.example.com"
        let suiteName = "sentinel.holdexpiry.pushopen.reentrant.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let eventA = makeEvent(id: "evt-reentrant-A", expiry: now.addingTimeInterval(600), cursor: 1, risk: .orange)
        let eventB = makeEvent(id: "evt-reentrant-B", expiry: now.addingTimeInterval(600), cursor: 2, risk: .red)
        let stub = HoldExpiryStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [eventA],
                latestCursor: 1,
                instanceId: "boot-1"
            )
        )
        var resumeFirstFetch: CheckedContinuation<Void, Never>?
        stub.onFetchSnapshot = {
            if stub.fetchSnapshotCallCount == 1 {
                await withCheckedContinuation { continuation in
                    resumeFirstFetch = continuation
                }
            }
        }

        let appState = AppState(
            signingService: MockSigningService(),
            passkeySessionStore: HoldExpiryInMemorySessionStore(),
            gateClient: stub,
            decisionQueue: OfflineDecisionQueue(
                fileURL: FileManager.default.temporaryDirectory
                    .appendingPathComponent("hold-expiry-reentrant-\(UUID().uuidString).json")
            ),
            userDefaults: defaults
        )
        appState.nowProvider = { now }
        appState.events = []

        // Trigger A and pause its refresh in flight.
        appState.openEvent(id: "evt-reentrant-A")
        await waitUntil { stub.fetchSnapshotCallCount == 1 && resumeFirstFetch != nil }

        // Immediately supersede with B, whose refresh returns [eventB] without blocking.
        stub.nextSnapshot = EventsSnapshot(
            events: [eventB],
            latestCursor: 2,
            instanceId: "boot-1"
        )
        appState.openEvent(id: "evt-reentrant-B")
        await waitUntil {
            appState.selectedEventForDetail?.id == "evt-reentrant-B" && appState.pendingOpenEventId == nil
        }

        // Now complete A's stale in-flight refresh; it must NOT overwrite or clear B.
        stub.nextSnapshot = EventsSnapshot(
            events: [eventA],
            latestCursor: 1,
            instanceId: "boot-1"
        )
        resumeFirstFetch?.resume()
        resumeFirstFetch = nil
        try? await Task.sleep(nanoseconds: 50_000_000)

        XCTAssertEqual(appState.selectedEventForDetail?.id, "evt-reentrant-B")
        XCTAssertNil(appState.statusBanner)
        XCTAssertFalse(appState.statusBannerIsError)
        XCTAssertNil(appState.pendingOpenEventId)
    }
}

private final class HoldExpiryStubGateClient: GateDiscoveryAndDecisionClientProtocol {
    var nextSnapshot: EventsSnapshot
    var nextError: Error?
    var fetchSnapshotCallCount: Int = 0
    var onFetchSnapshot: (() async -> Void)?

    init(nextSnapshot: EventsSnapshot = EventsSnapshot(events: []), nextError: Error? = nil) {
        self.nextSnapshot = nextSnapshot
        self.nextError = nextError
    }

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidResponse("unused")
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent] {
        if let nextError {
            throw nextError
        }
        return nextSnapshot.events
    }

    func fetchPendingEventsSnapshot(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> EventsSnapshot {
        fetchSnapshotCallCount += 1
        if let onFetchSnapshot {
            await onFetchSnapshot()
        }
        if let nextError {
            throw nextError
        }
        return nextSnapshot
    }

    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        throw PairingError.invalidResponse("unused")
    }
}

private final class HoldExpiryInMemorySessionStore: PasskeySessionStoring {
    private var session: PasskeySession?
    private var credentialId: String?
    func loadSession() -> PasskeySession? { session }
    func saveSession(_ session: PasskeySession) throws { self.session = session }
    func clearSession() { session = nil }
    func loadCredentialId() -> String? { credentialId }
    func saveCredentialId(_ credentialId: String) throws { self.credentialId = credentialId }
    func clearCredentialId() { credentialId = nil }
}


private final class HookedSigningService: SigningServiceProtocol {
    private let base = MockSigningService()
    private let onSign: () async -> Void

    init(onSign: @escaping () async -> Void) {
        self.onSign = onSign
    }

    func authenticateOwnerPresence(reason: String) async throws -> String {
        try await base.authenticateOwnerPresence(reason: reason)
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        await onSign()
        return try await base.signDecision(eventId: eventId, decision: decision)
    }

    func signDecision(
        eventId: String,
        decision: DecisionKind,
        requireOwnerPresence: Bool
    ) async throws -> SignedDecision {
        await onSign()
        return try await base.signDecision(
            eventId: eventId,
            decision: decision,
            requireOwnerPresence: requireOwnerPresence
        )
    }
}
