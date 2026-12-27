import XCTest
@testable import Sentinel

private final class SnapshotStubURLProtocol: URLProtocol {
    typealias Handler = (URLRequest) throws -> (HTTPURLResponse, Data)

    private static let lock = NSLock()
    private static var handlers: [String: Handler] = [:]
    static let stubIDHeader = "X-Sentinel-Snapshot-Stub-ID"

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

private final class SnapshotStubGateClient: GateDiscoveryAndDecisionClientProtocol {
    var nextSnapshot: EventsSnapshot

    init(nextSnapshot: EventsSnapshot = EventsSnapshot(events: [])) {
        self.nextSnapshot = nextSnapshot
    }

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidResponse("unused")
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent] {
        nextSnapshot.events
    }

    func fetchPendingEventsSnapshot(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> EventsSnapshot {
        nextSnapshot
    }

    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        throw PairingError.invalidResponse("unused")
    }
}

private final class SnapshotInMemorySessionStore: PasskeySessionStoring {
    private var session: PasskeySession?
    private var credentialId: String?
    func loadSession() -> PasskeySession? { session }
    func saveSession(_ session: PasskeySession) throws { self.session = session }
    func clearSession() { session = nil }
    func loadCredentialId() -> String? { credentialId }
    func saveCredentialId(_ credentialId: String) throws { self.credentialId = credentialId }
    func clearCredentialId() { credentialId = nil }
}

final class SnapshotHeadersTests: XCTestCase {
    private let endpoint = "https://gate.example.test"
    private let futureNow = Date(timeIntervalSince1970: 1_750_000_000)

    private func makeEvent(
        id: String,
        cursor: Int64,
        status: EventStatus = .pending,
        title: String = "Test Action"
    ) -> GateEvent {
        GateEvent(
            id: id,
            cursor: cursor,
            caller: "agent-alpha",
            target: "service-beta",
            action: "restart",
            title: title,
            reason: "Unit test event",
            bodyRef: nil,
            scan: .init(),
            risk: .none,
            expiry: Date(timeIntervalSince1970: 1_800_000_000),
            status: status
        )
    }

    private func makeClient(
        handler: @escaping SnapshotStubURLProtocol.Handler
    ) -> GateDiscoveryAndDecisionClient {
        let stubID = SnapshotStubURLProtocol.register(handler)
        addTeardownBlock {
            SnapshotStubURLProtocol.unregister(stubID)
        }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [SnapshotStubURLProtocol.self]
        cfg.httpAdditionalHeaders = [SnapshotStubURLProtocol.stubIDHeader: stubID]
        return GateDiscoveryAndDecisionClient(session: URLSession(configuration: cfg))
    }

    func testSameInstanceEmptyPendingSnapshotDoesNotRegressCursorOrReconnect() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 40)

        var regressedCalls = 0
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_40", cursor: 40, title: "Latest pending")],
            previousCursor: 40,
            latestCursor: 40,
            instanceId: "boot-aaa",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )
        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 40)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-aaa")

        // Event resolved -> empty pending snapshot with same instanceId & latestCursor=40.
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            previousCursor: 40,
            latestCursor: 40,
            instanceId: "boot-aaa",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 40)
        XCTAssertEqual(state.highestCursor, 40)
        XCTAssertTrue(state.currentEvents.isEmpty)
    }

    func testSameInstanceEmptyPendingSnapshotAdvancesHigherLatestCursor() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 40, initialInstanceId: "boot-aaa")

        var regressedCalls = 0
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            previousCursor: 40,
            latestCursor: 52,
            instanceId: "boot-aaa",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 52)
        XCTAssertEqual(state.highestCursor, 52)
        XCTAssertTrue(state.currentEvents.isEmpty)
    }

    func testSameInstanceOlderPendingEventDoesNotRegressCursorOrReconnect() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 55, initialInstanceId: "boot-bbb")

        var regressedCalls = 0
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_older", cursor: 12, title: "Older pending")],
            previousCursor: 55,
            latestCursor: 55,
            instanceId: "boot-bbb",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 55)
        XCTAssertEqual(state.highestCursor, 55)
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_older"])
    }

    func testDifferentInstanceIdTriggersCursorResetReconnectAndClearsDecidedIds() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 42)

        // First boot sees evt_1 decided locally.
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_1", cursor: 42, title: "Old boot")],
            previousCursor: 42,
            latestCursor: 42,
            instanceId: "boot-1",
            now: futureNow
        )
        state.removeEvent(eventId: "evt_1")

        // Daemon restarted with new instanceId and reset latestCursor=1.
        var regressedTo: Int64?
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_1", cursor: 1, title: "New boot event")],
            previousCursor: 42,
            latestCursor: 1,
            instanceId: "boot-2",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { regressedTo = $0 }
        )

        XCTAssertEqual(regressedTo, 1)
        XCTAssertEqual(resetCursor, 1)
        XCTAssertEqual(state.highestCursor, 1)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-2")
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_1"])

        // Explicit proof: previously decided evt_1 is no longer suppressed after instance_id change.
        state.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt_1", cursor: 2, title: "New boot live frame")],
            now: futureNow
        )
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_1"])
        XCTAssertEqual(state.currentEvents.first?.cursor, 2)
    }

    func testChangedInstanceIdWithMalformedLatestCursorTriggersRegression() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 42, initialInstanceId: "boot-1")
        state.removeEvent(eventId: "evt_new")

        var regressedTo: Int64?
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_new", cursor: 3, title: "After restart")],
            previousCursor: 42,
            latestCursor: nil,
            instanceId: "boot-2",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { regressedTo = $0 }
        )

        XCTAssertEqual(regressedTo, 3)
        XCTAssertEqual(resetCursor, 3)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-2")
        XCTAssertEqual(state.highestCursor, 3)
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_new"])
    }

    func testSameInstanceWithMalformedLatestCursorIsMonotonicAndDoesNotReconnect() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 50, initialInstanceId: "boot-1")

        var regressedCalls = 0
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_older", cursor: 12, title: "Older pending")],
            previousCursor: 50,
            latestCursor: nil,
            instanceId: "boot-1",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 50)
        XCTAssertEqual(state.highestCursor, 50)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-1")
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_older"])

        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_newer", cursor: 64, title: "Newer pending")],
            previousCursor: 50,
            latestCursor: nil,
            instanceId: "boot-1",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 64)
        XCTAssertEqual(state.highestCursor, 64)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-1")
    }

    func testMissingInstanceIdWithLowerLatestCursorTriggersRegressionAndClearsDecidedIds() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 50, initialInstanceId: "boot-1")
        state.removeEvent(eventId: "evt_r3")

        var regressedTo: Int64?
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_r3", cursor: 10, title: "Regressed")],
            previousCursor: 50,
            latestCursor: 10,
            instanceId: nil,
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { regressedTo = $0 }
        )

        XCTAssertEqual(regressedTo, 10)
        XCTAssertEqual(resetCursor, 10)
        XCTAssertEqual(state.highestCursor, 10)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-1")
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_r3"])
    }

    func testMissingInstanceIdWithEqualOrHigherLatestCursorDoesNotRegress() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 50, initialInstanceId: "boot-1")

        var regressedCalls = 0
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            previousCursor: 50,
            latestCursor: 50,
            instanceId: nil,
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 50)
        XCTAssertEqual(state.highestCursor, 50)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-1")

        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            previousCursor: 50,
            latestCursor: 65,
            instanceId: nil,
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { _ in regressedCalls += 1 }
        )

        XCTAssertEqual(regressedCalls, 0)
        XCTAssertEqual(resetCursor, 65)
        XCTAssertEqual(state.highestCursor, 65)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-1")
    }

    func testColdStartFirstSnapshotWithLowerLatestCursorTriggersRegression() {
        let state = LiveFeedState()
        state.reset(endpoint: endpoint, epoch: 1, initialCursor: 50, initialInstanceId: nil)
        state.removeEvent(eventId: "evt_boot2")

        var regressedTo: Int64?
        var resetCursor: Int64?
        state.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt_boot2", cursor: 1, title: "After restart")],
            previousCursor: 50,
            latestCursor: 1,
            instanceId: "boot-new",
            now: futureNow,
            onCursorReset: { resetCursor = $0 },
            onCursorRegressed: { regressedTo = $0 }
        )

        XCTAssertEqual(regressedTo, 1)
        XCTAssertEqual(resetCursor, 1)
        XCTAssertEqual(state.highestCursor, 1)
        XCTAssertEqual(state.lastKnownInstanceId, "boot-new")
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt_boot2"])
    }

    @MainActor
    func testAppStatePersistsCursorAndInstanceIdAtomicallyAcrossRestart() async {
        let suiteName = "sentinel.snapshot.persist.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")

        let stub1 = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [makeEvent(id: "evt_42", cursor: 42, title: "Initial")],
                latestCursor: 42,
                instanceId: "boot-persisted-1"
            )
        )
        let app1 = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub1,
            userDefaults: defaults
        )
        _ = await app1.refreshPendingEvents()
        XCTAssertEqual(app1.liveFeedState.highestCursor, 42)
        XCTAssertEqual(app1.liveFeedState.lastKnownInstanceId, "boot-persisted-1")

        // Simulate full app restart with a fresh AppState backed by the same UserDefaults.
        let stub2 = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 42,
                instanceId: "boot-persisted-1"
            )
        )
        let app2 = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub2,
            userDefaults: defaults
        )
        _ = await app2.refreshPendingEvents()
        XCTAssertEqual(app2.liveFeedState.highestCursor, 42)
        XCTAssertEqual(app2.liveFeedState.lastKnownInstanceId, "boot-persisted-1")
        XCTAssertTrue(app2.events.isEmpty)

        // New persisted instanceId with empty snapshot (latestCursor=0) resets cleanly.
        stub2.nextSnapshot = EventsSnapshot(
            events: [],
            latestCursor: 0,
            instanceId: "boot-persisted-2"
        )
        _ = await app2.refreshPendingEvents()
        XCTAssertEqual(app2.liveFeedState.highestCursor, 0)
        XCTAssertEqual(app2.liveFeedState.lastKnownInstanceId, "boot-persisted-2")

        // A third AppState sees the rotated instanceId and cursor 0 persisted.
        let stub3 = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 0,
                instanceId: "boot-persisted-2"
            )
        )
        let app3 = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub3,
            userDefaults: defaults
        )
        _ = await app3.refreshPendingEvents()
        XCTAssertEqual(app3.liveFeedState.highestCursor, 0)
        XCTAssertEqual(app3.liveFeedState.lastKnownInstanceId, "boot-persisted-2")
    }

    @MainActor
    func testAppStateLiveCursorAdvanceIsMonotonicOnDisk() async {
        let suiteName = "sentinel.snapshot.mono.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        let stub = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 42,
                instanceId: "boot-mono"
            )
        )
        let app = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub,
            userDefaults: defaults
        )
        _ = await app.refreshPendingEvents()
        let epoch = app.liveFeedState.activeEpoch

        // Lower and equal live display-update cursors must not regress persisted cursor.
        app.mergeLiveEvents(
            [makeEvent(id: "evt_display_old", cursor: 10)],
            endpoint: endpoint,
            epoch: epoch
        )
        app.mergeLiveEvents(
            [makeEvent(id: "evt_display_eq", cursor: 42)],
            endpoint: endpoint,
            epoch: epoch
        )
        let persistedAfterNonAdvancing = try? JSONDecoder().decode(
            PersistedBlob.self,
            from: defaults.data(forKey: "sentinel.cursor_state") ?? Data()
        )
        XCTAssertEqual(persistedAfterNonAdvancing?.last_cursor, 42)
        XCTAssertEqual(persistedAfterNonAdvancing?.last_instance_id, "boot-mono")

        // Strictly higher live cursor advances disk copy and preserves instance_id.
        app.mergeLiveEvents(
            [makeEvent(id: "evt_higher", cursor: 58)],
            endpoint: endpoint,
            epoch: epoch
        )
        let persistedAfterAdvance = try? JSONDecoder().decode(
            PersistedBlob.self,
            from: defaults.data(forKey: "sentinel.cursor_state") ?? Data()
        )
        XCTAssertEqual(persistedAfterAdvance?.last_cursor, 58)
        XCTAssertEqual(persistedAfterAdvance?.last_instance_id, "boot-mono")
    }

    @MainActor
    func testAppStateIsolatesPersistedCursorStateByEndpoint() async {
        let suiteName = "sentinel.snapshot.isolation.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let endpointA = "https://gate-a.example.test"
        let endpointB = "https://gate-b.example.test"

        defaults.set(endpointA, forKey: "sentinel.endpoint")
        let stubA = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [],
                latestCursor: 42,
                instanceId: "boot-ep-a"
            )
        )
        let appA = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stubA,
            userDefaults: defaults
        )
        _ = await appA.refreshPendingEvents()
        XCTAssertEqual(appA.liveFeedState.highestCursor, 42)
        XCTAssertEqual(appA.liveFeedState.lastKnownInstanceId, "boot-ep-a")

        defaults.set(endpointB, forKey: "sentinel.endpoint")
        let stubB = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(events: [], latestCursor: nil, instanceId: nil)
        )
        let appB = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stubB,
            userDefaults: defaults
        )
        _ = await appB.refreshPendingEvents()
        XCTAssertEqual(appB.liveFeedState.highestCursor, 0)
        XCTAssertNil(appB.liveFeedState.lastKnownInstanceId)
    }

    @MainActor
    func testAppStateDegradesGracefullyOnMalformedPersistedCursorBlob() async {
        let suiteName = "sentinel.snapshot.malformed.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set(Data("{not-json".utf8), forKey: "sentinel.cursor_state")

        let stub = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(events: [], latestCursor: nil, instanceId: nil)
        )
        let app = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub,
            userDefaults: defaults
        )
        _ = await app.refreshPendingEvents()
        XCTAssertEqual(app.liveFeedState.highestCursor, 0)
        XCTAssertNil(app.liveFeedState.lastKnownInstanceId)

        stub.nextSnapshot = EventsSnapshot(
            events: [],
            latestCursor: 12,
            instanceId: "boot-recovered"
        )
        _ = await app.refreshPendingEvents()

        let stub2 = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(events: [], latestCursor: nil, instanceId: "boot-recovered")
        )
        let app2 = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub2,
            userDefaults: defaults
        )
        _ = await app2.refreshPendingEvents()
        XCTAssertEqual(app2.liveFeedState.highestCursor, 12)
        XCTAssertEqual(app2.liveFeedState.lastKnownInstanceId, "boot-recovered")
    }

    @MainActor
    func testUnpairClearsPersistedCursorStateAndResetsLiveFeedState() async {
        let suiteName = "sentinel.snapshot.unpair.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        let stub = SnapshotStubGateClient(
            nextSnapshot: EventsSnapshot(
                events: [
                    makeEvent(id: "evt_expired", cursor: 41, title: "Expired before unpair"),
                    makeEvent(id: "evt_decided", cursor: 42, title: "Before unpair")
                ],
                latestCursor: 42,
                instanceId: "boot-unpair"
            )
        )
        let app = AppState(
            passkeySessionStore: SnapshotInMemorySessionStore(),
            gateClient: stub,
            userDefaults: defaults
        )
        _ = await app.refreshPendingEvents()
        app.liveFeedState.removeEvent(eventId: "evt_decided")
        app.discardExpiredEvent(eventId: "evt_expired", showBanner: false)

        XCTAssertNotNil(defaults.data(forKey: "sentinel.cursor_state"))
        XCTAssertEqual(app.liveFeedState.highestCursor, 42)
        XCTAssertEqual(app.liveFeedState.lastKnownInstanceId, "boot-unpair")
        XCTAssertFalse(app.retainedExpiredCards.isEmpty)

        await app.unpairDevice()

        XCTAssertNil(defaults.data(forKey: "sentinel.cursor_state"))
        XCTAssertEqual(app.liveFeedState.highestCursor, 0)
        XCTAssertNil(app.liveFeedState.lastKnownInstanceId)
        XCTAssertTrue(app.events.isEmpty)
        XCTAssertTrue(app.retainedExpiredCards.isEmpty)

        // Same endpoint re-paired in-process must not inherit previous session's decidedIds.
        stub.nextSnapshot = EventsSnapshot(
            events: [makeEvent(id: "evt_decided", cursor: 1, title: "After re-pair")],
            latestCursor: 1,
            instanceId: "boot-unpair"
        )
        _ = await app.refreshPendingEvents()
        XCTAssertEqual(app.events.map(\.id), ["evt_decided"])
        XCTAssertEqual(app.liveFeedState.highestCursor, 1)
    }

    private struct PersistedBlob: Decodable {
        let endpoint: String
        let last_cursor: Int64
        let last_instance_id: String?
    }

    func testGateClientParsesOptionalSnapshotHeadersAndFallsBackWhenMissing() async throws {
        let clientWithHeaders = makeClient { req in
            let url = req.url!
            let resp = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "Content-Type": "application/json",
                    "X-Sentinel-Latest-Cursor": "99",
                    "X-Sentinel-Instance-Id": "deadbeef01234567"
                ]
            )!
            return (resp, Data("[]".utf8))
        }
        let snap = try await clientWithHeaders.fetchPendingEventsSnapshot(
            endpointRaw: endpoint,
            bearerToken: nil,
            locale: nil
        )
        XCTAssertTrue(snap.events.isEmpty)
        XCTAssertEqual(snap.latestCursor, 99)
        XCTAssertEqual(snap.instanceId, "deadbeef01234567")

        let legacyClient = makeClient { req in
            let url = req.url!
            let resp = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: ["Content-Type": "application/json"]
            )!
            return (resp, Data("[]".utf8))
        }
        let legacySnap = try await legacyClient.fetchPendingEventsSnapshot(
            endpointRaw: endpoint,
            bearerToken: nil,
            locale: nil
        )
        XCTAssertTrue(legacySnap.events.isEmpty)
        XCTAssertNil(legacySnap.latestCursor)
        XCTAssertNil(legacySnap.instanceId)
    }

    func testGateClientIgnoresMalformedSnapshotHeaders() async throws {
        let badCursors = ["abc", "-5", "+5", "99999999999999999999999", "  "]
        for bad in badCursors {
            let client = makeClient { req in
                let url = req.url!
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: 200,
                    httpVersion: "HTTP/1.1",
                    headerFields: [
                        "Content-Type": "application/json",
                        "X-Sentinel-Latest-Cursor": bad,
                        "X-Sentinel-Instance-Id": "valid-boot-1"
                    ]
                )!
                return (resp, Data("[]".utf8))
            }
            let snap = try await client.fetchPendingEventsSnapshot(
                endpointRaw: endpoint,
                bearerToken: nil,
                locale: nil
            )
            XCTAssertNil(snap.latestCursor, "Expected nil latestCursor for input '\(bad)'")
            XCTAssertEqual(snap.instanceId, "valid-boot-1")
        }

        let blankInstanceClient = makeClient { req in
            let url = req.url!
            let resp = HTTPURLResponse(
                url: url,
                statusCode: 200,
                httpVersion: "HTTP/1.1",
                headerFields: [
                    "Content-Type": "application/json",
                    "X-Sentinel-Latest-Cursor": "77",
                    "X-Sentinel-Instance-Id": "   "
                ]
            )!
            return (resp, Data("[]".utf8))
        }
        let blankSnap = try await blankInstanceClient.fetchPendingEventsSnapshot(
            endpointRaw: endpoint,
            bearerToken: nil,
            locale: nil
        )
        XCTAssertEqual(blankSnap.latestCursor, 77)
        XCTAssertNil(blankSnap.instanceId)
    }
}
