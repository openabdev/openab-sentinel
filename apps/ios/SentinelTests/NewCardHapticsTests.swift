import XCTest
import UserNotifications
@testable import Sentinel

private final class SpyHapticPlayer: CardHapticsPlaying {
    private(set) var playedRisks: [GateEvent.RiskLevel] = []

    @MainActor func play(for risk: GateEvent.RiskLevel) {
        playedRisks.append(risk)
    }
}

private final class StubCallStateChecker: CallStateChecking {
    var isInCall: Bool = false
    init(isInCall: Bool = false) {
        self.isInCall = isInCall
    }
}

private final class SpyWakeupNotificationScheduler: WakeupNotificationScheduling {
    private(set) var scheduled: [(identifier: String, content: UNNotificationContent)] = []

    func schedule(identifier: String, content: UNNotificationContent) {
        scheduled.append((identifier: identifier, content: content))
    }
}

private final class SpyCategoryAuthorizer: NotificationCenterAuthorizing {
    private(set) var registeredLanguages: [AppLanguage] = []
    var granted = true

    func requestAuthorization(options: UNAuthorizationOptions) async -> Bool {
        granted
    }

    func registerNotificationCategories(language: AppLanguage) async {
        registeredLanguages.append(language)
    }
}

private final class NoopRemoteRegistrar: RemoteNotificationRegistering {
    @MainActor func registerForRemoteNotifications() {}
}

private final class StubGateClientForHaptics: GateDiscoveryAndDecisionClientProtocol {
    var pendingEvents: [GateEvent] = []
    var fetchError: Error?
    var autopilotStatusResponse: AutopilotStatusResponse?
    var autopilotStatusFetchCount: Int = 0
    var onGetAutopilotStatus: (() async -> Void)?

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidResponse("unused")
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent] {
        if let fetchError {
            throw fetchError
        }
        return pendingEvents
    }

    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        throw PairingError.invalidResponse("unused")
    }

    func getAutopilotStatus(
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> AutopilotStatusResponse {
        autopilotStatusFetchCount += 1
        if let onGetAutopilotStatus {
            await onGetAutopilotStatus()
        }
        guard let response = autopilotStatusResponse else {
            throw PairingError.invalidResponse("no stubbed autopilot status")
        }
        return response
    }
}

final class NewCardHapticsTests: XCTestCase {
    private let baseNow = Date(timeIntervalSince1970: 1_760_000_000)

    private func makeEvent(
        id: String,
        cursor: Int64 = 1,
        risk: GateEvent.RiskLevel = .none,
        status: EventStatus = .pending,
        expiresIn: TimeInterval = 300
    ) -> GateEvent {
        GateEvent(
            id: id,
            cursor: cursor,
            caller: "demo-agent",
            target: "demo-org/demo-repo",
            action: "POST /repos/demo-org/demo-repo/issues",
            title: "Demo approval request",
            reason: "Unit test fixture",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(),
            risk: risk,
            expiry: baseNow.addingTimeInterval(expiresIn),
            status: status
        )
    }

    // MARK: - Risk Tier -> Haptic Pattern Mapping

    func testRiskTierMappingProducesDistinctOneTwoThreePatterns() {
        XCTAssertEqual(
            NewCardHaptics.pattern(for: .none),
            CardHapticPattern(tier: 1, pulseCount: 1, style: .light)
        )
        XCTAssertEqual(
            NewCardHaptics.pattern(for: .orange),
            CardHapticPattern(tier: 2, pulseCount: 2, style: .medium)
        )
        XCTAssertEqual(
            NewCardHaptics.pattern(for: .red),
            CardHapticPattern(tier: 3, pulseCount: 3, style: .heavy)
        )
    }

    func testHighestRiskPicksMostSevereTier() {
        XCTAssertNil(NewCardHaptics.highestRisk(in: []))
        XCTAssertEqual(NewCardHaptics.highestRisk(in: [makeEvent(id: "e1", risk: .none)]), GateEvent.RiskLevel.none)
        XCTAssertEqual(
            NewCardHaptics.highestRisk(in: [
                makeEvent(id: "e1", risk: .none),
                makeEvent(id: "e2", risk: .orange),
            ]),
            .orange
        )
        XCTAssertEqual(
            NewCardHaptics.highestRisk(in: [
                makeEvent(id: "e1", risk: .none),
                makeEvent(id: "e2", risk: .red),
                makeEvent(id: "e3", risk: .orange),
            ]),
            .red
        )
    }

    // MARK: - HapticPolicy

    func testHapticPolicySuppressesInCallAndBackground() {
        XCTAssertTrue(HapticPolicy.shouldVibrate(isInCall: false, isForeground: true))
        XCTAssertFalse(HapticPolicy.shouldVibrate(isInCall: true, isForeground: true))
        XCTAssertFalse(HapticPolicy.shouldVibrate(isInCall: false, isForeground: false))
        XCTAssertFalse(HapticPolicy.shouldVibrate(isInCall: true, isForeground: false))
    }

    // MARK: - NewCardTracker Deduplication & Suppression

    func testInitialSnapshotSeedsWithoutTriggeringVibration() {
        let tracker = NewCardTracker()
        let initial = [makeEvent(id: "evt_1", cursor: 1), makeEvent(id: "evt_2", cursor: 2)]

        let result = tracker.reconcileWakeupSnapshot(initial, now: baseNow)
        XCTAssertTrue(result.isEmpty)
        XCTAssertTrue(tracker.isSeeded)
        XCTAssertTrue(tracker.hasSeen(eventId: "evt_1"))
        XCTAssertTrue(tracker.hasSeen(eventId: "evt_2"))
    }

    func testReconnectReplayAndDuplicateLiveFramesDoNotReVibrate() {
        let tracker = NewCardTracker()
        let existing = makeEvent(id: "evt_1", cursor: 1, risk: .orange)
        tracker.seedFromSnapshot([existing])

        // Reconnect replay of already-seen event
        XCTAssertTrue(tracker.onLiveEvents([existing], now: baseNow).isEmpty)

        // Genuinely new card arrives once
        let fresh = makeEvent(id: "evt_2", cursor: 2, risk: .red)
        XCTAssertEqual(tracker.onLiveEvents([fresh], now: baseNow).map(\.id), ["evt_2"])

        // Duplicate live frame for evt_2
        XCTAssertTrue(tracker.onLiveEvents([fresh], now: baseNow).isEmpty)

        // State change for already-seen card
        let updated = makeEvent(id: "evt_2", cursor: 3, risk: .red, status: .approved)
        XCTAssertTrue(tracker.onLiveEvents([updated], now: baseNow).isEmpty)

        // Refresh snapshot containing evt_1 and evt_2
        XCTAssertTrue(tracker.reconcileWakeupSnapshot([existing, fresh], now: baseNow).isEmpty)
    }

    func testExpiredOrNonPendingEventsNeverTriggerVibration() {
        let tracker = NewCardTracker()
        tracker.seedFromSnapshot([])

        let expired = makeEvent(id: "evt_exp", cursor: 1, risk: .red, expiresIn: -10)
        let denied = makeEvent(id: "evt_den", cursor: 2, risk: .orange, status: .denied)
        let pending = makeEvent(id: "evt_ok", cursor: 3, risk: .none, status: .pending)

        let newlyArrived = tracker.onLiveEvents([expired, denied, pending], now: baseNow)
        XCTAssertEqual(newlyArrived.map(\.id), ["evt_ok"])
    }

    func testMarkSeededIfUnseededAllowsSubsequentLiveEventsToVibrate() {
        let tracker = NewCardTracker()
        let beforeSeed = makeEvent(id: "evt_0", cursor: 1)
        XCTAssertTrue(tracker.onLiveEvents([beforeSeed], now: baseNow).isEmpty)

        tracker.markSeededIfUnseeded()
        let afterSeed = makeEvent(id: "evt_1", cursor: 2, risk: .orange)
        XCTAssertEqual(tracker.onLiveEvents([afterSeed], now: baseNow).map(\.id), ["evt_1"])
    }

    func testWakeupSnapshotAfterSeedReturnsOnlyNewPendingCards() {
        let tracker = NewCardTracker()
        let evt1 = makeEvent(id: "evt_1", cursor: 1)
        XCTAssertTrue(tracker.reconcileWakeupSnapshot([evt1], now: baseNow).isEmpty)

        let evt2 = makeEvent(id: "evt_2", cursor: 2, risk: .red)
        let evt3Expired = makeEvent(id: "evt_3", cursor: 3, risk: .orange, expiresIn: -5)
        let arrived = tracker.reconcileWakeupSnapshot([evt1, evt2, evt3Expired], now: baseNow)
        XCTAssertEqual(arrived.map(\.id), ["evt_2"])
    }

    func testResetClearsSeenIdsAndUnseeds() {
        let tracker = NewCardTracker()
        let evt1 = makeEvent(id: "evt_1", cursor: 1)
        tracker.seedFromSnapshot([evt1])
        XCTAssertTrue(tracker.hasSeen(eventId: "evt_1"))

        tracker.reset()
        XCTAssertFalse(tracker.isSeeded)
        XCTAssertFalse(tracker.hasSeen(eventId: "evt_1"))
    }

    // MARK: - Generic Lock-Screen Notification Builder (#224 Scenarios 1 & 2)

    func testGenericWakeupNotificationContentNeverExposesRequestDetails() {
        for lang in AppLanguage.allCases {
            let content = WakeupNotificationBuilder.makeContent(language: lang)
            XCTAssertFalse(content.title.isEmpty)
            XCTAssertFalse(content.body.isEmpty)
            XCTAssertEqual(content.sound, .default)
            XCTAssertEqual(content.categoryIdentifier, WakeupNotificationBuilder.categoryIdentifier)
            XCTAssertFalse(content.body.contains("DELETE"))
            XCTAssertFalse(content.body.contains("POST"))
            XCTAssertFalse(content.body.contains("http"))

            let category = WakeupNotificationBuilder.makeCategory(language: lang)
            XCTAssertEqual(category.identifier, WakeupNotificationBuilder.categoryIdentifier)
            XCTAssertEqual(category.hiddenPreviewsBodyPlaceholder, content.body)
        }
    }

    func testNotificationIdentifierIsPerEventWithFallback() {
        XCTAssertEqual(
            WakeupNotificationBuilder.notificationIdentifier(for: "evt_abc123"),
            "sentinel_event_evt_abc123"
        )
        XCTAssertEqual(
            WakeupNotificationBuilder.notificationIdentifier(for: "   "),
            WakeupNotificationBuilder.genericIdentifier
        )
        XCTAssertEqual(
            WakeupNotificationBuilder.notificationIdentifier(for: nil),
            WakeupNotificationBuilder.genericIdentifier
        )
    }

    // MARK: - AppState Integration

    @MainActor
    func testAppStateSeedsOnInitialSnapshotVibratesOncePerNewLiveCardAndRespectsSuppression() async throws {
        let suite = "com.ttmuse.sentinel.tests.haptics-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory
            .appendingPathComponent("haptics-queue-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let stubClient = StubGateClientForHaptics()
        let spy = SpyHapticPlayer()
        let callChecker = StubCallStateChecker(isInCall: false)

        let state = AppState(
            gateClient: stubClient,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: InMemoryPreferencesStore()
        )
        state.nowProvider = { self.baseNow }
        state.hapticPlayer = spy
        state.callStateChecker = callChecker
        state.endpoint = "https://demo.example.invalid"

        // 1. Initial snapshot seeds without vibration
        let evt1 = makeEvent(id: "evt_seed_1", cursor: 1, risk: .orange)
        stubClient.pendingEvents = [evt1]
        _ = await state.refreshPendingEvents()
        XCTAssertEqual(spy.playedRisks, [])

        // 2. Live arrival of a new red card plays tier 3 haptic once
        let evt2 = makeEvent(id: "evt_live_2", cursor: 2, risk: .red)
        state.mergeLiveEvents([evt2], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.red])

        // 3. Replaying evt2 via WS or refresh does NOT vibrate again
        state.mergeLiveEvents([evt2], endpoint: state.endpoint, epoch: 0)
        stubClient.pendingEvents = [evt1, evt2]
        _ = await state.refreshPendingEvents()
        XCTAssertEqual(spy.playedRisks, [.red])

        // 4. In-call suppression prevents haptic even for a brand-new card
        callChecker.isInCall = true
        let evt3 = makeEvent(id: "evt_call_3", cursor: 3, risk: .orange)
        state.mergeLiveEvents([evt3], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.red])

        // 5. Background suppression prevents foreground haptic
        callChecker.isInCall = false
        state.handleScenePhaseChanged(.background)
        let evt4 = makeEvent(id: "evt_bg_4", cursor: 4, risk: .none)
        state.mergeLiveEvents([evt4], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.red])

        // 6. Returning to foreground and resyncing does NOT re-vibrate for background-suppressed evt4
        state.handleScenePhaseChanged(.active)
        stubClient.pendingEvents = [evt1, evt2, evt4]
        _ = await state.refreshPendingEvents()
        XCTAssertEqual(spy.playedRisks, [.red])

        // 7. .inactive phase suppresses haptics as non-foreground
        state.handleScenePhaseChanged(.inactive)
        let evt5 = makeEvent(id: "evt_inactive_5", cursor: 5, risk: .orange)
        state.mergeLiveEvents([evt5], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.red])
    }

    @MainActor
    func testFailedSnapshotFollowedByWSReplayDoesNotVibrateUntilSnapshotSeeds() async throws {
        let suite = "com.ttmuse.sentinel.tests.haptics-seed-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory
            .appendingPathComponent("haptics-seed-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let stubClient = StubGateClientForHaptics()
        let spy = SpyHapticPlayer()
        let callChecker = StubCallStateChecker(isInCall: false)
        let scheduler = SpyWakeupNotificationScheduler()

        let state = AppState(
            gateClient: stubClient,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: InMemoryPreferencesStore()
        )
        state.nowProvider = { self.baseNow }
        state.hapticPlayer = spy
        state.callStateChecker = callChecker
        state.wakeupNotificationScheduler = scheduler
        state.endpoint = "https://demo.example.invalid"

        // 1. Initial REST snapshot fails -> tracker must remain unseeded
        stubClient.fetchError = URLError(.notConnectedToInternet)
        let failedResult = await state.refreshPendingEvents()
        XCTAssertEqual(failedResult, .failed)
        XCTAssertFalse(state.newCardTracker.isSeeded)

        // 2. WS backlog replays old pending cards while unseeded -> ZERO vibration
        let replayed1 = makeEvent(id: "evt_old_1", cursor: 1, risk: .orange)
        let replayed2 = makeEvent(id: "evt_old_2", cursor: 2, risk: .red)
        state.mergeLiveEvents([replayed1, replayed2], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [])
        XCTAssertFalse(state.newCardTracker.isSeeded)

        // 3. Subsequent REST snapshot succeeds -> seeds cleanly without vibrating
        stubClient.fetchError = nil
        stubClient.pendingEvents = [replayed1, replayed2]
        _ = await state.refreshPendingEvents()
        XCTAssertTrue(state.newCardTracker.isSeeded)
        XCTAssertEqual(spy.playedRisks, [])
        XCTAssertTrue(scheduler.scheduled.isEmpty)

        // 4. Genuinely new batch arrives via WS -> vibrates ONCE at highest tier (.red)
        let batchLow = makeEvent(id: "evt_batch_low", cursor: 3, risk: .none)
        let batchHigh = makeEvent(id: "evt_batch_high", cursor: 4, risk: .red)
        let batchMid = makeEvent(id: "evt_batch_mid", cursor: 5, risk: .orange)
        state.mergeLiveEvents([batchLow, batchHigh, batchMid], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.red])
    }

    @MainActor
    func testMergeLiveEventsForwardsClockAndFiltersDecidedOrExpiredEvents() async throws {
        let suite = "com.ttmuse.sentinel.tests.haptics-clock-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory
            .appendingPathComponent("haptics-clock-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let stubClient = StubGateClientForHaptics()
        let spy = SpyHapticPlayer()

        let state = AppState(
            gateClient: stubClient,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: InMemoryPreferencesStore()
        )
        let injectedNow = baseNow.addingTimeInterval(600)
        state.nowProvider = { injectedNow }
        state.hapticPlayer = spy
        state.callStateChecker = StubCallStateChecker(isInCall: false)
        state.endpoint = "https://demo.example.invalid"

        // Seed with empty snapshot
        stubClient.pendingEvents = []
        _ = await state.refreshPendingEvents()
        XCTAssertTrue(state.newCardTracker.isSeeded)

        // Card expires at baseNow + 300 (before injectedNow = baseNow + 600)
        let expiredByInjectedClock = makeEvent(id: "evt_clock_exp", cursor: 1, risk: .red, expiresIn: 300)
        state.mergeLiveEvents([expiredByInjectedClock], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [])

        // Locally decided card replayed via WS must not vibrate
        let decidedId = "evt_decided_1"
        state.liveFeedState.removeEvent(eventId: decidedId)
        let replayedDecided = makeEvent(id: decidedId, cursor: 2, risk: .red, expiresIn: 1200)
        state.mergeLiveEvents([replayedDecided], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [])

        // Truly unexpired pending card relative to injectedNow vibrates once
        let fresh = makeEvent(id: "evt_clock_ok", cursor: 3, risk: .orange, expiresIn: 1200)
        state.mergeLiveEvents([fresh], endpoint: state.endpoint, epoch: 0)
        XCTAssertEqual(spy.playedRisks, [.orange])
    }

    @MainActor
    func testSilentPushWakeupSchedulesGenericPerEventNotificationsInBackground() async throws {
        let suite = "com.ttmuse.sentinel.tests.haptics-notif-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory
            .appendingPathComponent("haptics-notif-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let stubClient = StubGateClientForHaptics()
        let spy = SpyHapticPlayer()
        let scheduler = SpyWakeupNotificationScheduler()

        let state = AppState(
            gateClient: stubClient,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: InMemoryPreferencesStore()
        )
        state.nowProvider = { self.baseNow }
        state.hapticPlayer = spy
        state.callStateChecker = StubCallStateChecker(isInCall: false)
        state.wakeupNotificationScheduler = scheduler
        state.appLanguage = .en
        state.endpoint = "https://demo.example.invalid"

        // Unseeded silent push wakeup seeds without posting notifications
        let oldEvt = makeEvent(id: "evt_old", cursor: 1, risk: .orange)
        stubClient.pendingEvents = [oldEvt]
        state.handleScenePhaseChanged(.background)
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertTrue(scheduler.scheduled.isEmpty)
        XCTAssertEqual(spy.playedRisks, [])

        // New card arriving on background silent push schedules generic per-event notification
        let newEvt = makeEvent(id: "evt_bg_new", cursor: 2, risk: .red)
        stubClient.pendingEvents = [oldEvt, newEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertEqual(scheduler.scheduled.count, 1)
        XCTAssertEqual(scheduler.scheduled[0].identifier, "sentinel_event_evt_bg_new")
        XCTAssertEqual(
            scheduler.scheduled[0].content.body,
            L10n.t("notif_wakeup_body", .en)
        )
        XCTAssertEqual(
            scheduler.scheduled[0].content.categoryIdentifier,
            WakeupNotificationBuilder.categoryIdentifierRed
        )
        XCTAssertEqual(spy.playedRisks, [])

        // Foreground silent push does not post local notification
        state.handleScenePhaseChanged(.active)
        let fgEvt = makeEvent(id: "evt_fg_new", cursor: 3, risk: .orange)
        stubClient.pendingEvents = [oldEvt, newEvt, fgEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertEqual(scheduler.scheduled.count, 1)
        XCTAssertEqual(spy.playedRisks, [.orange])
    }

    func testMergingCategoryPreservesExistingCategoriesAndUpdatesLanguage() {
        let unrelated = UNNotificationCategory(
            identifier: "unrelated_category",
            actions: [],
            intentIdentifiers: [],
            options: []
        )
        let initial: Set<UNNotificationCategory> = [
            unrelated,
            WakeupNotificationBuilder.makeCategory(language: .en),
        ]

        let merged = WakeupNotificationBuilder.mergingCategory(into: initial, language: .zhHant)
        XCTAssertEqual(merged.count, 5)
        XCTAssertTrue(merged.contains { $0.identifier == "unrelated_category" })
        let wakeup = merged.first { $0.identifier == WakeupNotificationBuilder.categoryIdentifier }
        XCTAssertEqual(
            wakeup?.hiddenPreviewsBodyPlaceholder,
            L10n.t("notif_wakeup_body", .zhHant)
        )
        XCTAssertEqual(wakeup?.options, [.hiddenPreviewsShowTitle])

        for (risk, expectedId, expectedPlaceholderKey) in [
            (GateEvent.RiskLevel.none, "sentinel_approval_wakeup_green", "notif_wakeup_placeholder_green"),
            (GateEvent.RiskLevel.orange, "sentinel_approval_wakeup_orange", "notif_wakeup_placeholder_orange"),
            (GateEvent.RiskLevel.red, "sentinel_approval_wakeup_red", "notif_wakeup_placeholder_red"),
        ] {
            let category = merged.first { $0.identifier == expectedId }
            XCTAssertNotNil(category, "missing category \(expectedId)")
            XCTAssertEqual(category?.options, [.hiddenPreviewsShowTitle])
            XCTAssertEqual(
                category?.hiddenPreviewsBodyPlaceholder,
                L10n.t(expectedPlaceholderKey, .zhHant)
            )
            let enPlaceholder = WakeupNotificationBuilder.hiddenPreviewsBodyPlaceholder(language: .en, risk: risk)
            XCTAssertFalse(enPlaceholder.isEmpty)
            XCTAssertFalse(enPlaceholder.contains("http"))
            XCTAssertFalse(enPlaceholder.contains("DELETE"))

            let content = WakeupNotificationBuilder.makeContent(
                language: .en,
                eventId: "evt-\(expectedId)",
                risk: risk
            )
            XCTAssertEqual(content.categoryIdentifier, expectedId)
        }
    }

    func testAPNsServiceRegistersCategoriesWithConfiguredAppLanguage() async {
        let auth = SpyCategoryAuthorizer()
        var currentLanguage: AppLanguage = .en
        let service = APNsService(
            authorizer: auth,
            registrar: NoopRemoteRegistrar(),
            languageProvider: { currentLanguage }
        )

        _ = await service.registerForRemoteNotifications()
        XCTAssertEqual(auth.registeredLanguages, [.en])

        currentLanguage = .zhHant
        _ = await service.registerForRemoteNotifications()
        XCTAssertEqual(auth.registeredLanguages, [.en, .zhHant])
    }

    @MainActor
    func testBackgroundWakeupSuppressesGreenNotificationsOnlyWhenAutopilotAndIgnoreGreenActive541() async {
        let suite = "com.ttmuse.sentinel.tests.541.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let stubClient = StubGateClientForHaptics()
        let state = AppState(
            gateClient: stubClient,
            userDefaults: defaults
        )
        let scheduler = SpyWakeupNotificationScheduler()
        state.wakeupNotificationScheduler = scheduler
        state.endpoint = "https://sentinel.example.test"
        state.nowProvider = { self.baseNow }
        state.handleScenePhaseChanged(.background)

        // Seed initial snapshot so subsequent events are treated as newly arrived
        let seedEvt = makeEvent(id: "evt_seed_541", cursor: 1, risk: .none)
        stubClient.pendingEvents = [seedEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertTrue(scheduler.scheduled.isEmpty)

        // (a) Background wakeup Green card + autopilotEnabled=true (mode=.green), ignoreGreenNotifications=true -> 0 local notifications
        state.autopilotStatus = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: true
        )
        let greenSuppressed = makeEvent(id: "evt_green_suppressed_541", cursor: 2, risk: .none)
        stubClient.pendingEvents = [seedEvt, greenSuppressed]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertTrue(
            scheduler.scheduled.isEmpty,
            "Green card must NOT schedule local wakeup notification when autopilot enabled && ignoreGreenNotifications == true"
        )

        // (c) Background wakeup Orange + Red cards + switch ON -> local notifications scheduled normally
        let orangeEvt = makeEvent(id: "evt_orange_541", cursor: 3, risk: .orange)
        let redEvt = makeEvent(id: "evt_red_541", cursor: 4, risk: .red)
        stubClient.pendingEvents = [seedEvt, greenSuppressed, orangeEvt, redEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertEqual(
            scheduler.scheduled.map(\.identifier),
            ["sentinel_event_evt_orange_541", "sentinel_event_evt_red_541"]
        )

        // (b1) Control group: ignoreGreenNotifications=false -> Green card IS notified
        state.autopilotStatus = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: false
        )
        let greenControl1 = makeEvent(id: "evt_green_ctrl1_541", cursor: 5, risk: .none)
        stubClient.pendingEvents = [seedEvt, greenSuppressed, orangeEvt, redEvt, greenControl1]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertEqual(scheduler.scheduled.last?.identifier, "sentinel_event_evt_green_ctrl1_541")

        // (b2) Control group: autopilotEnabled=false (mode=.off), ignoreGreenNotifications=true -> Green card IS notified (aligned with server)
        state.autopilotStatus = AutopilotStatusResponse(
            mode: .off,
            diskMode: .off,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: true
        )
        let greenControl2 = makeEvent(id: "evt_green_ctrl2_541", cursor: 6, risk: .none)
        stubClient.pendingEvents = [seedEvt, greenSuppressed, orangeEvt, redEvt, greenControl1, greenControl2]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertEqual(scheduler.scheduled.last?.identifier, "sentinel_event_evt_green_ctrl2_541")
    }

    @MainActor
    func testBackgroundWakeupRefreshesNilAutopilotStatusAndSuppressesGreen541R2() async {
        let suite = "com.ttmuse.sentinel.tests.541r2.nil.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let stubClient = StubGateClientForHaptics()
        stubClient.autopilotStatusResponse = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: true
        )

        let state = AppState(gateClient: stubClient, userDefaults: defaults)
        let scheduler = SpyWakeupNotificationScheduler()
        state.wakeupNotificationScheduler = scheduler
        state.endpoint = "https://sentinel.example.test"
        state.setPairingStateForTesting(
            .paired(
                PairingRecord(
                    deviceId: "dev_541r2",
                    rpId: "sentinel.example.test",
                    keyId: "key_541r2",
                    pairedAt: baseNow
                )
            )
        )
        state.nowProvider = { self.baseNow }
        state.handleScenePhaseChanged(.background)

        // Seed initial snapshot so subsequent Green card is treated as newly arrived
        let seedEvt = makeEvent(id: "evt_seed_nil_541r2", cursor: 1, risk: .none)
        stubClient.pendingEvents = [seedEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)
        XCTAssertNil(state.autopilotStatus)
        XCTAssertEqual(stubClient.autopilotStatusFetchCount, 0)

        // Silent wakeup with new Green card while cache is nil -> refreshes status -> 0 notifications scheduled
        let greenEvt = makeEvent(id: "evt_green_nil_541r2", cursor: 2, risk: .none)
        stubClient.pendingEvents = [seedEvt, greenEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)

        XCTAssertEqual(stubClient.autopilotStatusFetchCount, 1)
        XCTAssertEqual(state.autopilotStatus?.ignoreGreenNotifications, true)
        XCTAssertTrue(
            scheduler.scheduled.isEmpty,
            "Nil autopilotStatus cache must refresh on background Green wakeup and suppress local notification"
        )
    }

    @MainActor
    func testBackgroundWakeupRefreshesStaleAutopilotStatusAndSuppressesGreen541R2() async {
        let suite = "com.ttmuse.sentinel.tests.541r2.stale.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let stubClient = StubGateClientForHaptics()
        let state = AppState(gateClient: stubClient, userDefaults: defaults)
        let scheduler = SpyWakeupNotificationScheduler()
        state.wakeupNotificationScheduler = scheduler
        state.endpoint = "https://sentinel.example.test"
        state.setPairingStateForTesting(
            .paired(
                PairingRecord(
                    deviceId: "dev_541r2",
                    rpId: "sentinel.example.test",
                    keyId: "key_541r2",
                    pairedAt: baseNow
                )
            )
        )
        state.nowProvider = { self.baseNow }
        state.handleScenePhaseChanged(.background)

        // Cached stale status has ignoreGreenNotifications = false
        state.autopilotStatus = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: false
        )
        // Server now returns ignoreGreenNotifications = true (flipped on another device)
        stubClient.autopilotStatusResponse = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 2,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: true
        )

        let seedEvt = makeEvent(id: "evt_seed_stale_541r2", cursor: 1, risk: .none)
        stubClient.pendingEvents = [seedEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)

        let greenEvt = makeEvent(id: "evt_green_stale_541r2", cursor: 2, risk: .none)
        stubClient.pendingEvents = [seedEvt, greenEvt]
        _ = await state.refreshPendingEvents(scheduleWakeupNotifications: true)

        XCTAssertEqual(stubClient.autopilotStatusFetchCount, 1)
        XCTAssertEqual(state.autopilotStatus?.ignoreGreenNotifications, true)
        XCTAssertTrue(
            scheduler.scheduled.isEmpty,
            "Stale cached ignoreGreenNotifications=false must refresh on background Green wakeup and suppress local notification"
        )
    }

    @MainActor
    func testRefreshAutopilotStatusSilentlyDiscardsStaleResponseAfterEndpointChange541R2() async {
        let suite = "com.ttmuse.sentinel.tests.541r2.guard.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suite)!
        defer { defaults.removePersistentDomain(forName: suite) }

        let stubClient = StubGateClientForHaptics()
        stubClient.autopilotStatusResponse = AutopilotStatusResponse(
            mode: .green,
            diskMode: .green,
            overridden: false,
            pendingWindowSecs: 10,
            policyGeneration: 1,
            orangeLocked: true,
            activeScope: [],
            ignoreGreenNotifications: true
        )

        let state = AppState(gateClient: stubClient, userDefaults: defaults)
        state.endpoint = "https://endpoint-a.example.test"
        state.setPairingStateForTesting(
            .paired(
                PairingRecord(
                    deviceId: "dev_541r2",
                    rpId: "endpoint-a.example.test",
                    keyId: "key_541r2",
                    pairedAt: baseNow
                )
            )
        )
        XCTAssertNil(state.autopilotStatus)

        stubClient.onGetAutopilotStatus = { @MainActor in
            state.endpoint = "https://endpoint-b.example.test"
        }

        await state.refreshAutopilotStatusSilently()

        XCTAssertEqual(stubClient.autopilotStatusFetchCount, 1)
        XCTAssertNil(
            state.autopilotStatus,
            "Stale in-flight autopilotStatus response must be discarded when endpoint changes during await"
        )
    }
}
