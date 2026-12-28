import Network
import UserNotifications
import XCTest
@testable import Sentinel

private final class FakeWebSocketHandle: EventFeedWebSocketHandle {
    var resumed = false
    var cancelled = false
    var cancelCloseCode: URLSessionWebSocketTask.CloseCode?
    var pingCount = 0
    var pendingReceive: ((Result<URLSessionWebSocketTask.Message, Error>) -> Void)?

    func resume() { resumed = true }

    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void) {
        pingCount += 1
        pongReceiveHandler(nil)
    }

    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void) {
        pendingReceive = completionHandler
    }

    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        cancelled = true
        cancelCloseCode = closeCode
    }
}

private final class FakeFeedTransport: EventFeedTransport {
    struct OpenedSocket {
        let request: URLRequest
        let listener: EventFeedSocketListener
        let handle: FakeWebSocketHandle
    }

    private(set) var opened: [OpenedSocket] = []

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle {
        let handle = FakeWebSocketHandle()
        opened.append(OpenedSocket(request: request, listener: listener, handle: handle))
        return handle
    }
}

private final class StubGateClient: GateDiscoveryAndDecisionClientProtocol {
    var pendingEvents: [GateEvent] = []
    var lastBearerToken: String?

    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        WellKnownConfig(
            protocolVersion: "1",
            rpId: "gate.example.com",
            rpName: "Sentinel Test",
            serverPublicKeyB64: nil,
            supportedModes: ["apns", "websocket"],
            defaultTheme: "style-b",
            authExtensions: []
        )
    }

    var onFetchPending: (() async -> [GateEvent])?

    func fetchPendingEvents(endpointRaw: String, bearerToken: String?, locale: String? = nil) async throws -> [GateEvent] {
        lastBearerToken = bearerToken
        if let onFetchPending {
            return await onFetchPending()
        }
        return pendingEvents
    }

    func submitDecision(_ request: SignedDecisionRequest, endpointRaw: String) async throws -> DecisionOutcomeResponse {
        DecisionOutcomeResponse(
            decisionId: request.decisionId,
            eventId: request.eventId,
            decision: request.decision,
            status: request.decision == .approve ? .approved : .denied,
            idempotentReplay: false,
            ownerPresenceVerified: request.ownerPresenceVerified,
            resolvedAt: "2026-12-26T00:00:00Z"
        )
    }
}

private final class InMemoryPasskeySessionStore: PasskeySessionStoring {
    var storedSession: PasskeySession?
    var storedCredentialId: String?

    func saveSession(_ session: PasskeySession) throws { storedSession = session }
    func loadSession() -> PasskeySession? { storedSession }
    func clearSession() { storedSession = nil }
    func saveCredentialId(_ credentialId: String) throws { storedCredentialId = credentialId }
    func loadCredentialId() -> String? { storedCredentialId }
    func clearCredentialId() { storedCredentialId = nil }
}

private final class StubKeyStore: DeviceKeyStoring {
    let keyInfo: DeviceKeyInfo

    init(keyID: String = "key-test-01") {
        self.keyInfo = DeviceKeyInfo(
            keyID: keyID,
            publicKeyX963Base64: "BAECAwQ=",
            keySource: .simulatorSoftwareKey
        )
    }

    func peekExistingKeyInfo() -> DeviceKeyInfo? { keyInfo }
    func loadExistingKeyInfo() throws -> DeviceKeyInfo { keyInfo }
    func enrollNewKey() throws -> DeviceKeyInfo { keyInfo }
    func sign(preimage: Data) throws -> Data { Data([0x30, 0x06]) }
    func deleteKey() throws {}
}

final class WebSocketParityTests: XCTestCase {
    private let sampleEndpoint = "https://gate.example.com"

    private func makeEvent(
        id: String,
        cursor: Int64 = 0,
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

    // MARK: - 1. Dedicated WebSocket URLSession

    func testWebSocketSessionDecoupledFromRestTimeouts() {
        let restSession = SentinelTransport.makeEphemeralSession()
        let wsConfig = SentinelTransport.makeWebSocketConfiguration()
        let wsSession = SentinelTransport.makeWebSocketSession()

        // REST stays at short 15s / 20s timeouts.
        XCTAssertEqual(restSession.configuration.timeoutIntervalForRequest, 15)
        XCTAssertEqual(restSession.configuration.timeoutIntervalForResource, 20)

        // WS session is ephemeral, cookie-free, and exceeds server 30s ping / 90s idle timeout.
        XCTAssertFalse(wsConfig.httpShouldSetCookies)
        XCTAssertEqual(wsConfig.httpCookieAcceptPolicy, .never)
        XCTAssertEqual(wsConfig.requestCachePolicy, .reloadIgnoringLocalCacheData)
        XCTAssertGreaterThan(wsConfig.timeoutIntervalForRequest, 90)
        XCTAssertGreaterThan(wsConfig.timeoutIntervalForResource, wsConfig.timeoutIntervalForRequest)
        XCTAssertEqual(wsSession.configuration.timeoutIntervalForRequest, SentinelTransport.webSocketRequestTimeout)
        XCTAssertEqual(wsSession.configuration.timeoutIntervalForResource, SentinelTransport.webSocketResourceTimeout)

        // Client ping interval stays shorter than server WS_PING_INTERVAL (30s).
        XCTAssertGreaterThan(SentinelTransport.webSocketPingInterval, 0)
        XCTAssertLessThan(SentinelTransport.webSocketPingInterval, 30)
    }

    // MARK: - 2. GateEvent cursor & status decoding

    func testGateEventDecodesCursorAndStatus() throws {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let json = """
        {
          "id": "evt-42",
          "cursor": 99,
          "caller": "agent-a",
          "target": "svc-b",
          "action": "deploy",
          "title": "Deploy service",
          "reason": "Routine release",
          "payload_ref": "ref://42",
          "scan": { "hits": {}, "escalated": false },
          "risk": "none",
          "expiry": "2026-12-26T12:00:00Z",
          "status": "approved"
        }
        """.data(using: .utf8)!

        let event = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(event.id, "evt-42")
        XCTAssertEqual(event.cursor, 99)
        XCTAssertEqual(event.status, .approved)
        XCTAssertEqual(event.bodyRef, "ref://42")

        // Round-trip encode/decode preserves cursor and status.
        let encoded = try JSONEncoder().encode(event)
        let roundTrip = try JSONDecoder().decode(GateEvent.self, from: encoded)
        XCTAssertEqual(roundTrip.cursor, 99)
        XCTAssertEqual(roundTrip.status, .approved)
    }

    func testGateEventDefaultsCursorAndStatusForLegacyPayloads() throws {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let json = """
        {
          "id": "evt-legacy",
          "caller": "agent-a",
          "target": "svc-b",
          "action": "read",
          "title": "Legacy event",
          "reason": "Missing cursor/status",
          "scan": { "hits": {}, "escalated": false },
          "risk": "orange",
          "expiry": "2026-12-26T12:00:00.500Z"
        }
        """.data(using: .utf8)!

        let event = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(event.id, "evt-legacy")
        XCTAssertEqual(event.cursor, 0)
        XCTAssertEqual(event.status, .pending)
        XCTAssertEqual(event.risk, .orange)
    }

    // MARK: - 3. EventFeedSocket behavior

    func testBuildStreamRequestAttachesBearerAndCursor() throws {
        let withToken = try EventFeedSocket.buildStreamRequest(
            baseUrl: "https://gate.example.com/",
            since: 12,
            bearerToken: "tok_abc123"
        )
        XCTAssertEqual(withToken.url?.scheme, "wss")
        XCTAssertEqual(withToken.url?.path, "/api/v1/events/stream")
        XCTAssertEqual(withToken.url?.query, "since=12")
        XCTAssertEqual(withToken.value(forHTTPHeaderField: "Authorization"), "Bearer tok_abc123")

        let withoutToken = try EventFeedSocket.buildStreamRequest(
            baseUrl: "https://gate.example.com",
            since: -5,
            bearerToken: "   "
        )
        XCTAssertEqual(withoutToken.url?.query, "since=0")
        XCTAssertNil(withoutToken.value(forHTTPHeaderField: "Authorization"))

        let withLocale = try EventFeedSocket.buildStreamRequest(
            baseUrl: "https://gate.example.com",
            since: 7,
            bearerToken: nil,
            locale: "en"
        )
        XCTAssertEqual(withLocale.url?.query, "since=7&locale=en")
    }

    func testSocketCursorAdvancesOnlyAfterUpdateCursorAndResyncsOnReconnect() {
        let transport = FakeFeedTransport()
        var received: [GateEvent] = []
        var resyncCursors: [Int64] = []
        var disconnectDetails: [String] = []
        var scheduled: [() -> Void] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 5,
            pingInterval: 0,
            onEvent: { received.append($0) },
            onResyncRequested: { resyncCursors.append($0) },
            onDisconnectDetail: { disconnectDetails.append($0) },
            reconnectDelay: { _ in 0 },
            scheduleWork: { _, work in
                scheduled.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        let first = transport.opened[0]

        // Initial open does not trigger duplicate resync.
        first.listener.onOpen(nil)
        XCTAssertTrue(resyncCursors.isEmpty)

        // Incoming event does NOT advance cursor automatically before updateCursor().
        let frame = """
        {"id":"evt-10","cursor":10,"caller":"a","target":"b","action":"run","title":"T","reason":"R","scan":{"hits":{},"escalated":false},"risk":"none","expiry":"2026-12-26T12:00:00Z","status":"pending"}
        """
        first.listener.onMessage(frame)
        XCTAssertEqual(received.count, 1)
        XCTAssertEqual(received[0].cursor, 10)
        XCTAssertEqual(socket.lastCursor, 5)

        // Delivery path accepts event -> cursor advances.
        socket.updateCursor(10)
        XCTAssertEqual(socket.lastCursor, 10)

        // Server resync frame triggers resync request.
        first.listener.onMessage(#"{"type":"resync","reason":"lagged"}"#)
        XCTAssertEqual(resyncCursors, [10])

        // Close surfaces structured detail and schedules reconnect.
        first.listener.onClosed(1006, "abnormal")
        XCTAssertEqual(disconnectDetails, ["closed 1006: abnormal"])
        XCTAssertEqual(scheduled.count, 1)

        // Execute scheduled reconnect.
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        let second = transport.opened[1]
        XCTAssertEqual(second.request.url?.query, "since=10")

        // Stale callbacks from first socket are ignored.
        first.listener.onMessage(frame)
        first.listener.onClosed(1001, "stale")
        XCTAssertEqual(received.count, 1)
        XCTAssertEqual(disconnectDetails.count, 1)

        // Reconnect open triggers resync.
        second.listener.onOpen(nil)
        XCTAssertEqual(resyncCursors, [10, 10])

        // Reset cursor and reconnect opens immediately with new since=.
        socket.resetCursorAndReconnect(2)
        XCTAssertEqual(socket.lastCursor, 2)
        XCTAssertEqual(transport.opened.count, 3)
        XCTAssertEqual(transport.opened[2].request.url?.query, "since=2")

        // Malformed frame triggers warning + resync.
        transport.opened[2].listener.onMessage("{not-json")
        XCTAssertEqual(resyncCursors, [10, 10, 2])
    }

    func testSocketFailureIncludesHTTPStatusDetail() {
        let transport = FakeFeedTransport()
        var details: [String] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onDisconnectDetail: { details.append($0) },
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )

        socket.connect()
        transport.opened[0].listener.onFailure(URLError(.userAuthenticationRequired), 401)
        XCTAssertEqual(details.count, 1)
        XCTAssertTrue(details[0].hasPrefix("HTTP 401"), "Expected HTTP 401 prefix, got: \(details[0])")
    }

    // MARK: - 4. LiveFeedState snapshot reconcile

    func testReconcilePrunesGhostsPreservesDecidedAndPostSnapshotLiveEvents() {
        let state = LiveFeedState()
        state.reset(endpoint: sampleEndpoint, epoch: 1, initialCursor: 0)

        // Seed existing pending cards via live WS.
        let ghost = makeEvent(id: "evt-ghost", cursor: 10)
        let kept = makeEvent(id: "evt-kept", cursor: 11)
        let decided = makeEvent(id: "evt-decided", cursor: 12)
        XCTAssertTrue(state.mergeEventsIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [ghost, kept, decided]
        ))

        // Locally decide evt-decided before snapshot finishes.
        state.removeEvent(eventId: "evt-decided")

        // Start in-flight snapshot.
        let startSeq = state.markSnapshotStart()

        // While snapshot is in flight, a new undecided live event arrives.
        let liveAfter = makeEvent(id: "evt-live-new", cursor: 20)
        XCTAssertTrue(state.mergeEventsIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [liveAfter]
        ))

        // Snapshot returns kept + decided (stale) + an already-approved event; ghost is absent.
        var cursorResetTo: Int64?
        var regressedTo: Int64?
        let snapshot = [
            kept,
            decided,
            makeEvent(id: "evt-approved", cursor: 15, status: .approved)
        ]
        XCTAssertTrue(state.reconcileSnapshotIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: snapshot,
            snapshotStartSeq: startSeq,
            previousCursor: 12,
            onCursorReset: { cursorResetTo = $0 },
            onCursorRegressed: { regressedTo = $0 }
        ))

        // Ghost pruned, decided NOT resurrected, approved excluded, post-snapshot live preserved.
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt-kept", "evt-live-new"])
        // Cursor does NOT roll below preserved live event (20).
        XCTAssertEqual(cursorResetTo, 20)
        XCTAssertEqual(state.highestCursor, 20)
        XCTAssertNil(regressedTo)
    }

    func testReconcileDetectsDaemonCursorReset() {
        let state = LiveFeedState()
        state.reset(endpoint: sampleEndpoint, epoch: 1, initialCursor: 50)

        var cursorResetTo: Int64?
        var regressedTo: Int64?
        let postRestartSnapshot = [makeEvent(id: "evt-new-1", cursor: 1)]

        XCTAssertTrue(state.reconcileSnapshotIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: postRestartSnapshot,
            snapshotStartSeq: state.markSnapshotStart(),
            previousCursor: 50,
            onCursorReset: { cursorResetTo = $0 },
            onCursorRegressed: { regressedTo = $0 }
        ))

        XCTAssertEqual(state.currentEvents.map(\.id), ["evt-new-1"])
        XCTAssertEqual(cursorResetTo, 1)
        XCTAssertEqual(regressedTo, 1)
        XCTAssertEqual(state.highestCursor, 1)
    }

    // MARK: - 5. AppState bearer & foreground lifecycle

    @MainActor
    func testAppStateForegroundLifecycleAndBearerPropagation() {
        let suiteName = "sentinel.ws.parity.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_bearer_xyz",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let stubGate = StubGateClient()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        appState.handleScenePhaseChanged(.active)
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertEqual(
            transport.opened[0].request.value(forHTTPHeaderField: "Authorization"),
            "Bearer sess_bearer_xyz"
        )
        XCTAssertNotNil(appState.eventSocket)

        appState.handleScenePhaseChanged(.background)
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertNil(appState.eventSocket)
        XCTAssertFalse(appState.wsConnected)

        // Foreground again reconnects.
        appState.handleScenePhaseChanged(.active)
        XCTAssertEqual(transport.opened.count, 2)

        // Session expiry disconnects WS cleanly.
        appState.handleFeedSessionExpired()
        XCTAssertTrue(transport.opened[1].handle.cancelled)
        XCTAssertNil(appState.eventSocket)
    }

    // MARK: - Round 2 Review Fixes

    func testSessionExpiredCloseAndHTTP401StopReconnectAndInvokeCallback() {
        // Case A: server close with reason "session_expired"
        let transportA = FakeFeedTransport()
        var expiredCountA = 0
        var scheduledA = 0
        let socketA = EventFeedSocket(
            feedTransport: transportA,
            baseUrl: sampleEndpoint,
            bearerToken: "expired_tok",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onSessionExpired: { expiredCountA += 1 },
            scheduleWork: { _, _ in
                scheduledA += 1
                return DispatchWorkItem {}
            }
        )
        socketA.connect()
        transportA.opened[0].listener.onClosed(1008, "session_expired")
        XCTAssertEqual(expiredCountA, 1)
        XCTAssertEqual(scheduledA, 0, "session_expired close must NOT schedule reconnect")

        // Case B: HTTP 401 failure on upgrade
        let transportB = FakeFeedTransport()
        var expiredCountB = 0
        var scheduledB = 0
        let socketB = EventFeedSocket(
            feedTransport: transportB,
            baseUrl: sampleEndpoint,
            bearerToken: "expired_tok",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onSessionExpired: { expiredCountB += 1 },
            scheduleWork: { _, _ in
                scheduledB += 1
                return DispatchWorkItem {}
            }
        )
        socketB.connect()
        transportB.opened[0].listener.onFailure(URLError(.userAuthenticationRequired), 401)
        XCTAssertEqual(expiredCountB, 1)
        XCTAssertEqual(scheduledB, 0, "HTTP 401 must NOT schedule reconnect")
    }

    func testInterleavedResetCursorAndReconnectPreventsStaleGenerationEvent() {
        let transport = FakeFeedTransport()
        let state = LiveFeedState()
        state.reset(endpoint: sampleEndpoint, epoch: 1, initialCursor: 50)

        let allowOldMessage = DispatchSemaphore(value: 0)
        let staleDone = DispatchSemaphore(value: 0)
        var deliveredCursors: [Int64] = []

        var socketRef: EventFeedSocket?
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 50,
            pingInterval: 0,
            onEvent: { evt in
                deliveredCursors.append(evt.cursor)
                state.mergeEventsIfActive(
                    endpoint: self.sampleEndpoint,
                    epoch: 1,
                    isDemoMode: false,
                    incoming: [evt],
                    onCursorAdvanced: { socketRef?.updateCursor($0) }
                )
            },
            onResyncRequested: { _ in },
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )
        socketRef = socket

        socket.connect()
        let oldSocket = transport.opened[0]
        let staleFrame = #"{"id":"evt-stale","cursor":99,"caller":"a","target":"b","action":"run","title":"T","reason":"R","scan":{"hits":{},"escalated":false},"risk":"none","expiry":"2026-12-26T12:00:00Z","status":"pending"}"#

        DispatchQueue.global(qos: .userInitiated).async {
            allowOldMessage.wait()
            oldSocket.listener.onMessage(staleFrame)
            staleDone.signal()
        }

        // Reset cursor on main thread before old socket delivers its frame.
        socket.resetCursorAndReconnect(1)
        allowOldMessage.signal()
        XCTAssertEqual(staleDone.wait(timeout: .now() + 2), .success)

        // Old socket event must NOT have been delivered or pulled cursor back to 99.
        XCTAssertTrue(deliveredCursors.isEmpty)
        XCTAssertEqual(socket.lastCursor, 1)
        XCTAssertTrue(state.currentEvents.isEmpty)
    }

    func testGateEventUnknownStatusAndRiskFallbackSafely() throws {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let jsonStr = #"{"id":"evt-future","cursor":77,"caller":"agent-a","target":"svc-b","action":"deploy","title":"Future enum values","reason":"Forward compatibility check","scan":{"hits":{},"escalated":false},"risk":"ultra_critical_future","expiry":"2026-12-26T12:00:00Z","status":"quarantined_future"}"#
        let json = jsonStr.data(using: .utf8)!

        let event = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(event.id, "evt-future")
        XCTAssertEqual(event.cursor, 77)
        XCTAssertEqual(event.status, .pending)
        XCTAssertEqual(event.risk, .red)
    }

    @MainActor
    func testAppStateEndpointSwitchDisconnectsOldSocket() {
        let suiteName = "sentinel.ws.ep.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let transport = FakeFeedTransport()
        let appState = AppState(
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)

        // Switching endpoint must cancel the old socket and open a new one for the new endpoint.
        appState.endpoint = "https://gate-two.example.com"
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertEqual(transport.opened[1].request.url?.host, "gate-two.example.com")
    }

    func testEpochInvalidationRejectsStaleSnapshot() {
        let state = LiveFeedState()
        state.reset(endpoint: sampleEndpoint, epoch: 2, initialCursor: 10)
        let current = makeEvent(id: "evt-curr", cursor: 10)
        XCTAssertTrue(state.mergeEventsIfActive(
            endpoint: sampleEndpoint,
            epoch: 2,
            isDemoMode: false,
            incoming: [current]
        ))

        var resetCalled = false
        let accepted = state.reconcileSnapshotIfActive(
            endpoint: sampleEndpoint,
            epoch: 1, // stale epoch
            isDemoMode: false,
            snapshot: [makeEvent(id: "evt-stale", cursor: 99)],
            onCursorReset: { _ in resetCalled = true }
        )
        XCTAssertFalse(accepted)
        XCTAssertFalse(resetCalled)
        XCTAssertEqual(state.currentEvents.map(\.id), ["evt-curr"])
        XCTAssertEqual(state.highestCursor, 10)
    }

    func testLiveFeedDecidedEventRedeliveryDoesNotResurrect() {
        let state = LiveFeedState()
        state.reset(endpoint: sampleEndpoint, epoch: 1, initialCursor: 0)

        let evt = makeEvent(id: "evt-decided", cursor: 15)
        XCTAssertTrue(state.mergeEventsIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [evt]
        ))
        state.removeEvent(eventId: "evt-decided")
        XCTAssertTrue(state.currentEvents.isEmpty)

        // Redeliver same decided event with a higher cursor over live WS.
        var advancedTo: [Int64] = []
        let redelivered = makeEvent(id: "evt-decided", cursor: 18)
        XCTAssertTrue(state.mergeEventsIfActive(
            endpoint: sampleEndpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [redelivered],
            onCursorAdvanced: { advancedTo.append($0) }
        ))

        // Must NOT resurrect, while cursor still advances so the feed does not replay forever.
        XCTAssertTrue(state.currentEvents.isEmpty)
        XCTAssertEqual(advancedTo, [18])
        XCTAssertEqual(state.highestCursor, 18)
    }

    @MainActor
    func testAppStateDelayedSnapshotRacePreservesPostSnapshotLiveEvent() async {
        let suiteName = "sentinel.ws.race.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let stubGate = StubGateClient()
        let snapshotStarted = expectation(description: "snapshotStarted")
        var resumeSnapshot: CheckedContinuation<[GateEvent], Never>?

        stubGate.onFetchPending = {
            snapshotStarted.fulfill()
            return await withCheckedContinuation { cont in
                resumeSnapshot = cont
            }
        }

        let transport = FakeFeedTransport()
        let appState = AppState(
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // Start refreshPendingEvents() and wait until fetchPendingEvents is in flight.
        let refreshTask = Task { await appState.refreshPendingEvents() }
        await fulfillment(of: [snapshotStarted], timeout: 2.0)

        // While snapshot is in flight, a new live WS event arrives.
        let epoch = appState.liveFeedState.activeEpoch
        appState.mergeLiveEvents(
            [makeEvent(id: "evt-live-mid-flight", cursor: 25)],
            endpoint: sampleEndpoint,
            epoch: epoch
        )

        // Complete the stale snapshot containing only an older card.
        resumeSnapshot?.resume(returning: [makeEvent(id: "evt-snap", cursor: 10)])
        _ = await refreshTask.value

        XCTAssertEqual(
            Set(appState.events.map(\.id)),
            Set(["evt-snap", "evt-live-mid-flight"])
        )
        XCTAssertEqual(appState.liveFeedState.highestCursor, 25)
    }

    // MARK: - Round 2 Delta Fixes

    func testOnEventSynchronouslyCallingUpdateCursorDoesNotDeadlock() {
        let transport = FakeFeedTransport()
        let completed = expectation(description: "sync callback did not deadlock")
        var receivedIds: [String] = []
        var socketRef: EventFeedSocket?

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 0,
            pingInterval: 0,
            onEvent: { evt in
                receivedIds.append(evt.id)
                // Re-enters EventFeedSocket.lock synchronously; plain NSLock would deadlock here.
                socketRef?.updateCursor(evt.cursor)
                completed.fulfill()
            },
            onResyncRequested: { _ in },
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )
        socketRef = socket

        socket.connect()
        let frame = #"{"id":"evt-reentrant","cursor":42,"caller":"a","target":"b","action":"run","title":"T","reason":"R","scan":{"hits":{},"escalated":false},"risk":"none","expiry":"2026-12-26T12:00:00Z","status":"pending"}"#
        DispatchQueue.global(qos: .userInitiated).async {
            transport.opened[0].listener.onMessage(frame)
        }

        wait(for: [completed], timeout: 2.0)
        XCTAssertEqual(receivedIds, ["evt-reentrant"])
        XCTAssertEqual(socket.lastCursor, 42)
    }

    @MainActor
    func testStaleSocketSessionExpiredDoesNotClearActiveSession() async {
        let suiteName = "sentinel.ws.staleexp.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_active_new",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let oldSocket = transport.opened[0]

        // Switch endpoint -> old socket is disconnected and replaced by a new socket.
        appState.endpoint = "https://gate-new.example.com"
        XCTAssertEqual(transport.opened.count, 2)
        let activeSocket = appState.eventSocket
        XCTAssertNotNil(activeSocket)

        // Delayed session_expired from the old socket must NOT wipe the active session or socket.
        oldSocket.listener.onClosed(1008, "session_expired")
        await Task.yield()
        await Task.yield()

        XCTAssertNotNil(appState.passkeySession)
        XCTAssertEqual(appState.passkeySession?.sessionToken, "sess_active_new")
        XCTAssertTrue(appState.eventSocket === activeSocket)
        XCTAssertFalse(transport.opened[1].handle.cancelled)
    }

    func testBoundedReconnectStopsAndCallsOnReconnectExhausted() {
        let transport = FakeFeedTransport()
        var scheduled: [() -> Void] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 2,
            lowFrequencyRetryInterval: nil,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { _ in 0 },
            scheduleWork: { _, work in
                scheduled.append(work)
                return DispatchWorkItem {}
            }
        )
        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // Failure 1 -> schedules retry 1
        transport.opened[0].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)

        // Failure 2 -> schedules retry 2
        transport.opened[1].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 3)

        // Failure 3 -> exhausted, no further retries scheduled
        transport.opened[2].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertTrue(scheduled.isEmpty)

        socket.disconnect()
    }

    @MainActor
    func testDisconnectEventFeedClearsDisconnectDetailAndExhaustedState() async {
        let suiteName = "sentinel.ws.disconnectclear.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_test_clear",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)

        transport.opened[0].listener.onFailure(URLError(.timedOut), 502)
        await Task.yield()
        await Task.yield()
        XCTAssertNotNil(appState.wsDisconnectDetail)

        appState.disconnectEventFeed()
        XCTAssertNil(appState.wsDisconnectDetail)
        XCTAssertFalse(appState.wsConnected)
        XCTAssertFalse(appState.wsConnecting)
        XCTAssertFalse(appState.wsReconnectExhausted)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)
        XCTAssertNil(appState.connectionStatusPresentation.lastErrorText)
    }

    @MainActor
    func testAPNsSyncRecordScopesLastConnectedAtAndBlocksStaleGreen() async {
        let suiteName = "sentinel.apns.scope.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("https://gate-a.example.test", forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.apns.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate-a.example.test", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let mockAPNs = MockAPNsService()
        _ = await mockAPNs.registerForRemoteNotifications()
        await mockAPNs.syncToken(endpointRaw: "https://gate-a.example.test", deviceId: "dev-test-01")

        let transport = FakeFeedTransport()
        let appState = AppState(
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            apnsService: mockAPNs,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        // Before foreground WS connects, APNs mode must NOT show misleading green
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)

        // Once foreground WS connects for gate-a -> green and truthful non-Never timestamp
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 { await Task.yield() }

        let connected = appState.connectionStatusPresentation
        XCTAssertEqual(connected.tone, .green)
        XCTAssertNotEqual(connected.lastConnectedText, "Never")

        // Switch endpoint to gate-b -> must NOT show stale green or gate-a timestamp
        appState.endpoint = "https://gate-b.example.test"
        let switched = appState.connectionStatusPresentation
        XCTAssertNotEqual(switched.tone, .green)
        XCTAssertEqual(switched.lastConnectedText, "Never")
        appState.disconnectEventFeed()
    }

    func testReconnectSuccessResetsRetryBudget() {
        let transport = FakeFeedTransport()
        var scheduled: [() -> Void] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 2,
            lowFrequencyRetryInterval: nil,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { _ in 0 },
            scheduleWork: { delay, work in
                if delay == 0 {
                    scheduled.append(work)
                }
                return DispatchWorkItem {}
            }
        )
        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // Consume retry 1 of 2
        transport.opened[0].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(scheduled.count, 1)
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)

        // Succeed on open -> retry budget must reset to full 2 retries
        transport.opened[1].listener.onOpen(nil)
        XCTAssertEqual(exhaustedCount, 0)

        // Now 2 more retries must still be scheduled before exhausting on the 3rd failure
        transport.opened[1].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 3)

        transport.opened[2].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)
        scheduled.removeFirst()()
        XCTAssertEqual(transport.opened.count, 4)

        transport.opened[3].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertTrue(scheduled.isEmpty)

        socket.disconnect()
    }

    func testMalformedURLRequestBuildExhaustsAndFiresCallback() {
        let transport = FakeFeedTransport()
        var scheduled: [() -> Void] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "ftp://invalid.example.test",
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 2,
            lowFrequencyRetryInterval: nil,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { _ in 0 },
            scheduleWork: { _, work in
                scheduled.append(work)
                return DispatchWorkItem {}
            }
        )
        socket.connect()
        XCTAssertEqual(transport.opened.count, 0)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)

        scheduled.removeFirst()()
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.count, 1)

        scheduled.removeFirst()()
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertTrue(scheduled.isEmpty)

        socket.disconnect()
    }

    @MainActor
    func testConnectEventFeedIfNeededRecoversAfterExhaustion() async {
        let suiteName = "sentinel.ws.recover.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_recover_test",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let firstSocket = appState.eventSocket

        // Simulate exhausted state on active socket
        appState.wsReconnectExhausted = true
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)

        // Recovery call must recreate the socket instead of early-returning
        appState.connectEventFeedIfNeeded()
        XCTAssertFalse(appState.wsReconnectExhausted)
        XCTAssertTrue(appState.wsConnecting)
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertFalse(appState.eventSocket === firstSocket)

        appState.disconnectEventFeed()
    }

    @MainActor
    func testEndpointSwitchTriggersAPNsSyncAndTransitionsToGreenWithTimestamp() async {
        let suiteName = "sentinel.apns.switch.ok.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("https://gate-a.example.test", forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.apns.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate-a.example.test", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let mockAPNs = MockAPNsService()
        _ = await mockAPNs.registerForRemoteNotifications()
        await mockAPNs.syncToken(endpointRaw: "https://gate-a.example.test", deviceId: "dev-test-01")

        let transport = FakeFeedTransport()
        let appState = AppState(
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            apnsService: mockAPNs,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 { await Task.yield() }
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)

        // Switch endpoint -> must trigger BOTH foreground WS reconnect AND syncAPNsTokenIfAvailable() for gate-b
        appState.endpoint = "https://gate-b.example.test"
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        for _ in 0..<20 {
            if mockAPNs.syncedTokens.contains(where: { $0.endpoint == "https://gate-b.example.test" }) {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        // Drain MainActor post-await state updates
        for _ in 0..<5 {
            await Task.yield()
        }

        XCTAssertTrue(mockAPNs.syncedTokens.contains(where: {
            $0.endpoint == "https://gate-b.example.test" && $0.deviceId == "dev-test-01"
        }))
        let after = appState.connectionStatusPresentation
        XCTAssertEqual(after.tone, .green)
        XCTAssertNotEqual(after.lastConnectedText, "Never")
        appState.disconnectEventFeed()
    }

    @MainActor
    func testEndpointSwitchTriggersAPNsSyncFailureTransitionsToRedWithError() async {
        final class FailingAPNsTokenClient: APNsTokenClientProtocol {
            let failingEndpoint: String
            var uploadCalls: [String] = []

            init(failingEndpoint: String) {
                self.failingEndpoint = failingEndpoint
            }

            func uploadToken(
                _ tokenHex: String,
                environment: APNsEnvironment,
                endpointRaw: String,
                deviceId: String
            ) async throws {
                uploadCalls.append(endpointRaw)
                if endpointRaw == failingEndpoint {
                    throw NSError(
                        domain: "APNsTest",
                        code: 502,
                        userInfo: [NSLocalizedDescriptionKey: "HTTP 502 Bad Gateway"]
                    )
                }
            }

            func unregisterToken(endpointRaw: String, deviceId: String) async throws {}
        }

        final class NoopAuth: NotificationCenterAuthorizing {
            func requestAuthorization(options: UNAuthorizationOptions) async -> Bool { true }
        }
        final class NoopReg: RemoteNotificationRegistering {
            func registerForRemoteNotifications() {}
        }

        let suiteName = "sentinel.apns.switch.fail.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set("https://gate-a.example.test", forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.apns.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate-a.example.test", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let client = FailingAPNsTokenClient(failingEndpoint: "https://gate-b.example.test")
        let service = APNsService(
            authorizer: NoopAuth(),
            registrar: NoopReg(),
            tokenClient: client,
            environment: .sandbox
        )
        service.didRegisterForRemoteNotifications(deviceToken: Data([0xaa, 0xbb, 0xcc]))

        let appState = AppState(
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            apnsService: service,
            userDefaults: defaults
        )

        // Initially registered, not synced, not in-flight -> honest red with precise message
        let initial = appState.connectionStatusPresentation
        XCTAssertEqual(initial.tone, .red)
        XCTAssertEqual(initial.lastErrorText, "APNs token not synced for active endpoint")

        // Switch endpoint -> triggers sync which fails with HTTP 502 Bad Gateway
        appState.endpoint = "https://gate-b.example.test"
        for _ in 0..<20 {
            if client.uploadCalls.contains("https://gate-b.example.test") {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        for _ in 0..<5 {
            await Task.yield()
        }

        XCTAssertTrue(client.uploadCalls.contains("https://gate-b.example.test"))
        let failed = appState.connectionStatusPresentation
        XCTAssertEqual(failed.tone, .red)
        XCTAssertEqual(failed.lastErrorText, "HTTP 502 Bad Gateway")
        XCTAssertEqual(failed.lastConnectedText, "Never")
    }

    // MARK: - Network Path Monitor & Post-Exhaustion Low-Frequency Retry (#335)

    private final class FakeNetworkPathMonitor: NetworkPathMonitoring {
        private(set) var startCount = 0
        private(set) var cancelCount = 0
        private(set) var isStarted = false
        private var satisfiedHandler: (() -> Void)?
        private var unsatisfiedHandler: (() -> Void)?

        func start(
            onPathSatisfied: @escaping () -> Void,
            onPathUnsatisfied: @escaping () -> Void
        ) {
            startCount += 1
            isStarted = true
            satisfiedHandler = onPathSatisfied
            unsatisfiedHandler = onPathUnsatisfied
        }

        func cancel() {
            cancelCount += 1
            isStarted = false
            satisfiedHandler = nil
            unsatisfiedHandler = nil
        }

        func emitSatisfied() {
            satisfiedHandler?()
        }

        func emitUnsatisfied() {
            unsatisfiedHandler?()
        }
    }

    func testLowFrequencyRetryContinuesAfterExhaustionAndStopsOnConnect() {
        XCTAssertGreaterThanOrEqual(EventFeedSocket.defaultLowFrequencyRetryInterval, 30)
        XCTAssertLessThanOrEqual(EventFeedSocket.defaultLowFrequencyRetryInterval, 60)

        let transport = FakeFeedTransport()
        var scheduled: [(delay: TimeInterval, item: DispatchWorkItem, work: () -> Void)] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 2,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { attempt in TimeInterval(1 << attempt) },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append((delay: delay, item: item, work: work))
                return item
            }
        )
        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // Exhaust the 2 exponential backoff retries (1s, 2s)
        transport.opened[0].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.last?.delay, 1)
        scheduled.removeFirst().work()

        transport.opened[1].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduled.last?.delay, 2)
        scheduled.removeFirst().work()

        // Third failure exhausts backoff, triggers onReconnectExhausted, AND schedules low-frequency retry
        transport.opened[2].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, EventFeedSocket.defaultLowFrequencyRetryInterval)

        // Low-frequency retry fails -> keeps scheduling low-frequency retry (never stalls permanently)
        scheduled.removeFirst().work()
        XCTAssertEqual(transport.opened.count, 4)
        transport.opened[3].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 2)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, EventFeedSocket.defaultLowFrequencyRetryInterval)

        // Next low-frequency retry connects -> no further retry is scheduled
        scheduled.removeFirst().work()
        XCTAssertEqual(transport.opened.count, 5)
        transport.opened[4].listener.onOpen(nil)
        XCTAssertTrue(scheduled.isEmpty)

        socket.disconnect()
    }

    func testLowFrequencyRetryStopsOnDisconnect() {
        let transport = FakeFeedTransport()
        var scheduled: [(delay: TimeInterval, item: DispatchWorkItem, work: () -> Void)] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 0,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { _ in 0 },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append((delay: delay, item: item, work: work))
                return item
            }
        )
        socket.connect()
        transport.opened[0].listener.onFailure(URLError(.notConnectedToInternet), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertEqual(scheduled.count, 1)

        // Disconnect (e.g., app backgrounded / unpair) cancels the pending low-frequency retry
        let pendingRetry = scheduled.removeFirst()
        socket.disconnect()
        XCTAssertTrue(pendingRetry.item.isCancelled)

        // Even if the cancelled closure were invoked directly, no new socket opens
        pendingRetry.work()
        XCTAssertEqual(transport.opened.count, 1)
    }

    @MainActor
    func testNetworkPathSatisfiedAfterExhaustionResetsBudgetAndReconnects() async {
        let suiteName = "sentinel.ws.pathmonitor.exhausted.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_path_recover",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let gateClient = StubGateClient()
        var resyncCalls = 0
        gateClient.onFetchPending = {
            resyncCalls += 1
            return []
        }
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: gateClient,
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertEqual(pathMonitor.startCount, 1)
        XCTAssertTrue(pathMonitor.isStarted)
        let firstSocket = appState.eventSocket

        // First socket connects so Last connected / session history are established
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertTrue(appState.wsHasConnectedInSession)
        let initialLastConnectedAt = appState.wsLastConnectedAt
        XCTAssertNotNil(initialLastConnectedAt)

        // Simulate disconnect past backoff window (exhausted)
        transport.opened[0].listener.onFailure(URLError(.networkConnectionLost), nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        appState.wsReconnectExhausted = true
        let exhaustedPresentation = appState.connectionStatusPresentation
        XCTAssertEqual(exhaustedPresentation.tone, .red)
        XCTAssertTrue(
            exhaustedPresentation.lastErrorText?.contains("Retrying automatically…") == true,
            "Exhausted detail should surface retrying state, got: \(String(describing: exhaustedPresentation.lastErrorText))"
        )

        // Network path transitions to .satisfied -> budget-reset path preserves history and reconnects immediately
        pathMonitor.emitSatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertFalse(appState.wsReconnectExhausted)
        XCTAssertTrue(appState.wsConnecting)
        XCTAssertTrue(appState.wsHasConnectedInSession)
        XCTAssertEqual(appState.wsLastConnectedAt, initialLastConnectedAt)
        XCTAssertEqual(appState.connectionStatusPresentation.statusLabel, "Reconnecting…")
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertTrue(appState.eventSocket === firstSocket, "Path recovery should reuse socket via resetReconnectBudgetAndReconnect")
        XCTAssertEqual(pathMonitor.startCount, 1, "Path recovery must not duplicate NWPathMonitor")

        // New socket opens cleanly -> connected & triggers snapshot resync
        transport.opened[1].listener.onOpen(nil)
        for _ in 0..<10 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertFalse(appState.wsReconnectExhausted)
        XCTAssertGreaterThanOrEqual(resyncCalls, 1, "Path-triggered recovery must run snapshot resync on open")

        // Background cancels the monitor cleanly
        appState.handleScenePhaseChanged(.background)
        XCTAssertFalse(pathMonitor.isStarted)
        XCTAssertEqual(pathMonitor.cancelCount, 1)

        // Foreground restarts monitor once
        appState.handleScenePhaseChanged(.active)
        XCTAssertTrue(pathMonitor.isStarted)
        XCTAssertEqual(pathMonitor.startCount, 2)

        appState.disconnectEventFeed()
        XCTAssertFalse(pathMonitor.isStarted)
    }

    @MainActor
    func testNetworkPathSatisfiedWhileMidBackoffResetsBudgetAndReconnectsImmediately() async {
        let suiteName = "sentinel.ws.pathmonitor.backoff.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_path_mid_backoff",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)

        // Fail once (mid-backoff, not yet exhausted)
        transport.opened[0].listener.onFailure(URLError(.networkConnectionLost), nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertFalse(appState.wsConnected)
        XCTAssertFalse(appState.wsReconnectExhausted)

        // Path recovers -> resets backoff and immediately opens a new socket without waiting
        pathMonitor.emitSatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertTrue(appState.wsConnecting)

        appState.disconnectEventFeed()
    }

    @MainActor
    func testStaleNetworkPathCallbackAfterCancelDoesNotRecreateSocket() async {
        let suiteName = "sentinel.ws.pathmonitor.stale.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_stale_cb",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertTrue(pathMonitor.isStarted)

        appState.wsReconnectExhausted = true

        // Emit callback (queues async Task on MainActor) and cancel BEFORE yielding
        pathMonitor.emitSatisfied()
        appState.handleScenePhaseChanged(.background)
        XCTAssertFalse(pathMonitor.isStarted)
        XCTAssertNil(appState.eventSocket)

        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertEqual(transport.opened.count, 1, "Stale callback after cancellation must not open a new socket")
        XCTAssertNil(appState.eventSocket)
        XCTAssertFalse(pathMonitor.isStarted, "Monitor must stay stopped after stale callback drains")

        appState.disconnectEventFeed()
    }

    @MainActor
    func testSessionExpiredAndCredentialLostBlockConnectAndPathRecovery() async {
        let suiteName = "sentinel.ws.pathmonitor.passkey.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_will_expire",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertTrue(pathMonitor.isStarted)

        // Session expired -> stops feed & monitor; background->foreground and path callback must no-op
        appState.handleFeedSessionExpired()
        XCTAssertEqual(appState.passkeyState, .expired)
        XCTAssertFalse(pathMonitor.isStarted)
        XCTAssertNil(appState.eventSocket)

        appState.handleScenePhaseChanged(.background)
        appState.handleScenePhaseChanged(.active)
        appState.connectEventFeedIfNeeded()
        appState.handleNetworkPathSatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertEqual(transport.opened.count, 1, "Expired session must not reconnect on foreground or path recovery")
        XCTAssertFalse(pathMonitor.isStarted)
        XCTAssertNil(appState.eventSocket)

        // Credential lost -> also blocked on both entry points
        appState.handlePasskeyCredentialLost("unknown_credential")
        XCTAssertEqual(appState.passkeyState, .credentialLost("unknown_credential"))

        appState.connectEventFeedIfNeeded()
        appState.handleNetworkPathSatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertEqual(transport.opened.count, 1, "Lost credential must not reconnect on connect or path recovery")
        XCTAssertFalse(pathMonitor.isStarted)
        XCTAssertNil(appState.eventSocket)
    }

    func testLiveNetworkPathMonitorTransitionPredicateMatrix() {
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: nil, current: .satisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: nil, current: .unsatisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: nil, current: .requiresConnection))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .satisfied, current: .satisfied))
        XCTAssertTrue(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .unsatisfied, current: .satisfied))
        XCTAssertTrue(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .requiresConnection, current: .satisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .satisfied, current: .unsatisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .satisfied, current: .requiresConnection))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathSatisfied(previous: .unsatisfied, current: .unsatisfied))

        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: nil, current: .satisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: nil, current: .unsatisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: nil, current: .requiresConnection))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .satisfied, current: .satisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .unsatisfied, current: .satisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .requiresConnection, current: .satisfied))
        XCTAssertTrue(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .satisfied, current: .unsatisfied))
        XCTAssertTrue(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .satisfied, current: .requiresConnection))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .unsatisfied, current: .unsatisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .unsatisfied, current: .requiresConnection))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .requiresConnection, current: .unsatisfied))
        XCTAssertFalse(LiveNetworkPathMonitor.shouldNotifyPathUnsatisfied(previous: .requiresConnection, current: .requiresConnection))
    }

    @MainActor
    func testNetworkPathUnsatisfiedMarksDisconnectedAndRetiresSocket() async {
        let suiteName = "sentinel.ws.pathloss.disconnect.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_path_loss",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)

        // Establish a live connected WebSocket (green dot).
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)
        let connectedAt = appState.wsLastConnectedAt
        XCTAssertNotNil(connectedAt)

        // Path loss (e.g., airplane mode) without any socket error flips status to red immediately.
        pathMonitor.emitUnsatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertFalse(appState.wsConnected)
        XCTAssertFalse(appState.wsConnecting)
        XCTAssertNotNil(appState.eventSocket, "EventFeedSocket must remain retained so the 45s fallback stays armed")
        XCTAssertTrue(transport.opened[0].handle.cancelled, "Old socket handle must be retired on path loss")
        XCTAssertTrue(pathMonitor.isStarted, "Path monitor must remain active to detect recovery")
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)
        XCTAssertEqual(appState.connectionStatusPresentation.statusLabel, "Disconnected")
        XCTAssertEqual(appState.wsDisconnectDetail, "Network unavailable")
        XCTAssertEqual(appState.wsLastConnectedAt, connectedAt)
        XCTAssertTrue(appState.wsHasConnectedInSession)

        // Late callbacks from the retired socket must not restore green state.
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertFalse(appState.wsConnected)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)

        appState.disconnectEventFeed()
    }

    @MainActor
    func testStaleNetworkPathUnsatisfiedCallbackAfterCancelIsIgnored() async {
        let suiteName = "sentinel.ws.pathloss.stale.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_stale_loss",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)

        // Emit unsatisfied callback (queues Task on MainActor), then cycle background -> active BEFORE yielding.
        pathMonitor.emitUnsatisfied()
        appState.handleScenePhaseChanged(.background)
        appState.handleScenePhaseChanged(.active)
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }

        // Stale unsatisfied callback from generation 1 must not disconnect generation 2's live socket.
        XCTAssertTrue(appState.wsConnected)
        XCTAssertNotNil(appState.eventSocket)
        XCTAssertFalse(transport.opened[1].handle.cancelled)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)

        appState.disconnectEventFeed()
    }

    @MainActor
    func testNetworkPathLossFollowedByRecoveryReconnectsAndResyncsWithoutDuplicates() async {
        let suiteName = "sentinel.ws.pathloss.recover.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_loss_recover",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let gateClient = StubGateClient()
        var resyncCalls = 0
        gateClient.onFetchPending = {
            resyncCalls += 1
            return []
        }
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: gateClient,
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)

        // Airplane mode ON -> immediate red disconnected & old handle retired, socket retained for 45s fallback.
        let initialSocket = appState.eventSocket
        pathMonitor.emitUnsatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertFalse(appState.wsConnected)
        XCTAssertTrue(appState.eventSocket === initialSocket)
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)

        // Airplane mode OFF -> reuses socket to open exactly one replacement handle without duplicating the monitor.
        pathMonitor.emitSatisfied()
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertEqual(pathMonitor.startCount, 1)
        XCTAssertTrue(appState.eventSocket === initialSocket)
        XCTAssertTrue(appState.wsConnecting)
        XCTAssertEqual(appState.connectionStatusPresentation.statusLabel, "Reconnecting…")

        // Replacement socket opens -> green connected & triggers snapshot resync.
        transport.opened[1].listener.onOpen(nil)
        for _ in 0..<10 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)
        XCTAssertNil(appState.wsDisconnectDetail)
        XCTAssertGreaterThanOrEqual(resyncCalls, 1, "Recovery after path loss must resync pending events")

        appState.disconnectEventFeed()
    }

    func testSuspendForNetworkLossPreservesLowFrequencyFallbackAndResyncsOnOpen() {
        let transport = FakeFeedTransport()
        var scheduled: [(delay: TimeInterval, item: DispatchWorkItem, work: () -> Void)] = []
        var resyncCursors: [Int64] = []
        var connectedStates: [Bool] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 7,
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { resyncCursors.append($0) },
            onStateChange: { connectedStates.append($0) },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append((delay: delay, item: item, work: work))
                return item
            }
        )

        socket.connect()
        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(connectedStates, [true])
        XCTAssertTrue(resyncCursors.isEmpty)

        // Path loss retires handle immediately and arms the 45s low-frequency fallback.
        socket.suspendForNetworkLoss()
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, EventFeedSocket.defaultLowFrequencyRetryInterval)
        XCTAssertFalse(scheduled[0].item.isCancelled)

        // Late open from the retired handle is ignored.
        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(connectedStates, [true])

        // If NWPathMonitor missed the satisfied transition, the 45s fallback still recovers & resyncs.
        scheduled.removeFirst().work()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        XCTAssertEqual(connectedStates, [true, true])
        XCTAssertEqual(resyncCursors, [7])

        // A second path loss followed by explicit recovery cancels the pending fallback cleanly.
        socket.suspendForNetworkLoss()
        XCTAssertTrue(transport.opened[1].handle.cancelled)
        XCTAssertEqual(scheduled.count, 1)
        let pendingFallback = scheduled.removeFirst()
        XCTAssertEqual(pendingFallback.delay, EventFeedSocket.defaultLowFrequencyRetryInterval)

        socket.resetReconnectBudgetAndReconnect()
        XCTAssertTrue(pendingFallback.item.isCancelled)
        XCTAssertEqual(transport.opened.count, 3)

        socket.disconnect()
    }

    @MainActor
    func testOutOfOrderNetworkPathUnsatisfiedCannotTearDownNewerSatisfiedFeed() async {
        let suiteName = "sentinel.ws.pathloss.order.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_order",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)

        // Newer satisfied (seq 2) completes first while already connected; older unsatisfied (seq 1) arrives late.
        appState.handleNetworkPathSatisfied(eventSequence: 2)
        appState.handleNetworkPathUnsatisfied(eventSequence: 1)

        XCTAssertTrue(appState.wsConnected, "Stale out-of-order unsatisfied event must not tear down newer satisfied feed")
        XCTAssertFalse(transport.opened[0].handle.cancelled)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)
        XCTAssertNil(appState.wsDisconnectDetail)
        XCTAssertEqual(transport.opened.count, 1)

        // A genuinely newer unsatisfied event (seq 3) DOES still disconnect immediately.
        appState.handleNetworkPathUnsatisfied(eventSequence: 3)
        XCTAssertFalse(appState.wsConnected)
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .red)

        appState.disconnectEventFeed()
    }

    @MainActor
    func testNetworkPathRapidFlappingConvergesConnectedWithoutDuplicates() async {
        let suiteName = "sentinel.ws.pathloss.flap.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_flap",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let pathMonitor = FakeNetworkPathMonitor()
        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: StubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport },
            networkPathMonitor: pathMonitor
        )
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        let originalSocket = appState.eventSocket
        transport.opened[0].listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)

        // Rapid flap: satisfied -> unsatisfied -> satisfied -> unsatisfied -> satisfied
        pathMonitor.emitUnsatisfied()
        pathMonitor.emitSatisfied()
        pathMonitor.emitUnsatisfied()
        pathMonitor.emitSatisfied()
        for _ in 0..<10 {
            await Task.yield()
        }

        // Only the latest opened handle may remain active; all superseded handles must be cancelled.
        XCTAssertTrue(appState.eventSocket === originalSocket, "Flapping must reuse the single EventFeedSocket instance")
        XCTAssertEqual(pathMonitor.startCount, 1, "Flapping must not duplicate NWPathMonitor")
        XCTAssertGreaterThanOrEqual(transport.opened.count, 2)
        for idx in 0..<(transport.opened.count - 1) {
            XCTAssertTrue(
                transport.opened[idx].handle.cancelled,
                "Superseded socket handle \(idx) must be cancelled to prevent concurrent duplicates"
            )
        }
        XCTAssertFalse(transport.opened.last!.handle.cancelled)

        // Latest handle opens -> converges cleanly to connected (green).
        transport.opened.last!.listener.onOpen(nil)
        for _ in 0..<5 {
            await Task.yield()
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertFalse(appState.wsConnecting)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)
        XCTAssertNil(appState.wsDisconnectDetail)

        // Inject a stale out-of-order unsatisfied event (sequence 1) after final satisfied -> must be ignored.
        appState.handleNetworkPathUnsatisfied(eventSequence: 1)
        XCTAssertTrue(appState.wsConnected)
        XCTAssertFalse(transport.opened.last!.handle.cancelled)
        XCTAssertEqual(appState.connectionStatusPresentation.tone, .green)

        appState.disconnectEventFeed()
    }

    func testLowFrequencyRetryStopsOn401AfterExhaustion() {
        let transport = FakeFeedTransport()
        var scheduled: [(delay: TimeInterval, item: DispatchWorkItem, work: () -> Void)] = []
        var exhaustedCount = 0
        var sessionExpiredCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onSessionExpired: { sessionExpiredCount += 1 },
            maxReconnectAttempts: 1,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { attempt in TimeInterval(1 << attempt) },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append((delay: delay, item: item, work: work))
                return item
            }
        )
        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // Attempt 1 fails -> backoff 1s
        transport.opened[0].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, 1)
        scheduled.removeFirst().work()

        // Exhausted -> low-frequency retry scheduled
        transport.opened[1].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, EventFeedSocket.defaultLowFrequencyRetryInterval)

        // Fire low-frequency retry, server responds with HTTP 401
        scheduled.removeFirst().work()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onFailure(URLError(.userAuthenticationRequired), 401)
        XCTAssertEqual(sessionExpiredCount, 1)
        XCTAssertTrue(scheduled.isEmpty, "401 after exhaustion must not schedule another retry")

        // Reset after 401 must be a no-op because socket is stopped
        socket.resetReconnectBudgetAndReconnect()
        XCTAssertEqual(transport.opened.count, 3)
    }

    func testResetReconnectBudgetAndReconnectCancelsPendingTimerAndResetsCounter() {
        let transport = FakeFeedTransport()
        var scheduled: [(delay: TimeInterval, item: DispatchWorkItem, work: () -> Void)] = []
        var exhaustedCount = 0
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate-a.example.test",
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 2,
            onReconnectExhausted: { exhaustedCount += 1 },
            reconnectDelay: { attempt in TimeInterval(1 << attempt) },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append((delay: delay, item: item, work: work))
                return item
            }
        )
        socket.connect()
        transport.opened[0].listener.onFailure(URLError(.cannotConnectToHost), nil)
        scheduled.removeFirst().work()
        transport.opened[1].listener.onFailure(URLError(.cannotConnectToHost), nil)
        scheduled.removeFirst().work()

        // Exhausted: low-frequency timer is now pending
        transport.opened[2].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertEqual(scheduled.count, 1)
        let pendingLowFreq = scheduled.removeFirst()
        XCTAssertEqual(pendingLowFreq.delay, EventFeedSocket.defaultLowFrequencyRetryInterval)
        XCTAssertFalse(pendingLowFreq.item.isCancelled)

        // Reset cancels the old timer and opens immediately
        socket.resetReconnectBudgetAndReconnect()
        XCTAssertTrue(pendingLowFreq.item.isCancelled, "resetReconnectBudgetAndReconnect must cancel pending timer")
        XCTAssertEqual(transport.opened.count, 4)

        // Executing the stale work item must not open a duplicate socket
        pendingLowFreq.work()
        XCTAssertEqual(transport.opened.count, 4)

        // Failing the newly opened socket must restart backoff from 1s (attempt counter reset to 0)
        transport.opened[3].listener.onFailure(URLError(.cannotConnectToHost), nil)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, 1, "Attempt counter must reset to 0 so delay starts at 1s")

        socket.disconnect()
    }

    // MARK: - WS ?since= pending-cursor fix (#420 / #391 / #394 / #395)

    func testEffectiveWsSinceCursorClampsBelowPendingEvents() {
        // Exact #420 sequence: REST catch-up fetches pending card 42 and advances lastCursor to 42.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(
                lastCursor: 42,
                pendingEvents: [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
            ),
            41
        )

        // Multiple pending cards -> clamp below the lowest positive pending cursor.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(
                lastCursor: 60,
                pendingEvents: [
                    makeEvent(id: "evt-52", cursor: 52, status: .pending),
                    makeEvent(id: "evt-45", cursor: 45, status: .pending),
                    makeEvent(id: "evt-60", cursor: 60, status: .pending),
                ]
            ),
            44
        )

        // Boundary: minPendingCursor == 1 -> since == 0.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(
                lastCursor: 1,
                pendingEvents: [makeEvent(id: "evt-1", cursor: 1, status: .pending)]
            ),
            0
        )

        // Empty pending -> preserve lastCursor unchanged (#395 AC3).
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(lastCursor: 99, pendingEvents: []),
            99
        )

        // Non-pending or zero-cursor entries do not pull since backward.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(
                lastCursor: 99,
                pendingEvents: [
                    makeEvent(id: "evt-10", cursor: 10, status: .approved),
                    makeEvent(id: "evt-11", cursor: 11, status: .expired),
                    makeEvent(id: "evt-zero", cursor: 0, status: .pending),
                ]
            ),
            99
        )

        // If lastCursor is already below minPendingCursor - 1, keep lastCursor.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(
                lastCursor: 10,
                pendingEvents: [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
            ),
            10
        )

        // Negative lastCursor clamps to 0.
        XCTAssertEqual(
            AppState.effectiveWsSinceCursor(lastCursor: -5, pendingEvents: []),
            0
        )
    }

    @MainActor
    func testConnectEventFeedAfterRestCatchUpSendsCursorBelowPendingCard() async {
        let suiteName = "sentinel.ws.since.pending.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_bearer_420",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let stubGate = StubGateClient()
        stubGate.pendingEvents = [makeEvent(id: "evt-42", cursor: 42, status: .pending)]

        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // Step 1: Initial REST catch-up fetches pending card 42 and advances highestCursor to 42.
        await appState.refreshPendingEvents()
        XCTAssertEqual(appState.events.map(\.id), ["evt-42"])

        // Step 2: Connecting EventFeedSocket must send ?since=41 (not 42).
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let components = URLComponents(url: transport.opened[0].request.url!, resolvingAgainstBaseURL: false)
        let sinceValue = components?.queryItems?.first(where: { $0.name == "since" })?.value
        XCTAssertEqual(sinceValue, "41")
        XCTAssertEqual(appState.eventSocket?.lastCursor, 41)

        // Step 3: Live terminal transition clears card 42 and un-clamps WS cursor to 43.
        appState.mergeLiveEvents(
            [makeEvent(id: "evt-42", cursor: 43, status: .approved)],
            endpoint: sampleEndpoint,
            epoch: appState.liveFeedState.activeEpoch
        )
        XCTAssertTrue(appState.events.isEmpty)
        XCTAssertEqual(appState.eventSocket?.lastCursor, 43)

        appState.disconnectEventFeed()
    }

    func testOfflineReconnectSnapshotEmptyClearsStalePendingCard() {
        let feed = LiveFeedState()
        let endpoint = "https://gate.example.com"
        feed.reset(endpoint: endpoint, epoch: 1, initialCursor: 0)

        // Device holds pending card 42 before going offline.
        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-42"])

        // On reconnect, REST catch-up snapshot returns [] (resolved while offline).
        let startSeq = feed.markSnapshotStart()
        var resetCursor: Int64?
        let accepted = feed.reconcileSnapshotIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: [],
            snapshotStartSeq: startSeq,
            previousCursor: feed.highestCursor,
            latestCursor: 43,
            onCursorReset: { resetCursor = $0 }
        )
        XCTAssertTrue(accepted)
        XCTAssertTrue(feed.currentEvents.isEmpty, "Stale pending card must be cleared by empty reconnect snapshot")
        XCTAssertEqual(resetCursor, 43)

        // Late non-pending transition for card 42 must not resurrect it.
        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-42", cursor: 44, status: .approved)]
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)
    }

    func testHandshake403StopsReconnectLoopAndCallsOnPairingRejected() {
        let transport = FakeFeedTransport()
        var scheduledCount = 0
        var stateChanges: [Bool] = []
        var rejected: [(Int, String)] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 7,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onStateChange: { stateChanges.append($0) },
            onPairingRejected: { code, detail in rejected.append((code, detail)) },
            reconnectDelay: { _ in 0 },
            scheduleWork: { _, _ in
                scheduledCount += 1
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        let err = NSError(
            domain: NSURLErrorDomain,
            code: NSURLErrorBadServerResponse,
            userInfo: [NSLocalizedDescriptionKey: "handshake rejected"]
        )
        transport.opened[0].listener.onFailure(err, 403)

        XCTAssertEqual(scheduledCount, 0)
        XCTAssertEqual(stateChanges, [false])
        XCTAssertEqual(rejected.count, 1)
        XCTAssertEqual(rejected[0].0, 403)
        XCTAssertTrue(rejected[0].1.contains("HTTP 403"))
        XCTAssertEqual(transport.opened.count, 1)

        socket.disconnect()
    }

    @MainActor
    func testAppState403ClearsStalePairingKeepsEndpointAndAllowsOneTapRepair() async {
        final class MockPairingURLProtocol: URLProtocol {
            static var pairedRequests: [String] = []
            static var nextDeviceCounter = 0

            override class func canInit(with request: URLRequest) -> Bool { true }
            override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

            override func startLoading() {
                guard let url = request.url else {
                    client?.urlProtocol(self, didFailWithError: URLError(.badURL))
                    return
                }
                let bodyData: Data = {
                    if let body = request.httpBody { return body }
                    guard let stream = request.httpBodyStream else { return Data() }
                    stream.open()
                    defer { stream.close() }
                    var buffer = [UInt8](repeating: 0, count: 4096)
                    var out = Data()
                    while stream.hasBytesAvailable {
                        let read = stream.read(&buffer, maxLength: buffer.count)
                        if read <= 0 { break }
                        out.append(buffer, count: read)
                    }
                    return out
                }()

                let statusCode: Int
                let payload: [String: Any]
                if url.path.hasSuffix("/api/v1/pairing/options") {
                    statusCode = 200
                    payload = [
                        "rp_id": "gate.example.com",
                        "rp_name": "Sentinel Test",
                        "challenge": "Y2hhbGxlbmdl",
                        "tailnet_identity": "alice@example.com",
                        "expires_at": "2026-12-31T00:00:00Z"
                    ]
                } else if url.path.hasSuffix("/api/v1/pairing/complete") {
                    let reqObj = (try? JSONSerialization.jsonObject(with: bodyData) as? [String: Any]) ?? [:]
                    let deviceId = (reqObj["device_id"] as? String) ?? "dev-unknown"
                    let keyId = (reqObj["key_id"] as? String) ?? "key-unknown"
                    let pubKey = (reqObj["public_key_x963_b64"] as? String) ?? ""
                    Self.pairedRequests.append("\(url.scheme!)://\(url.host!)|\(keyId)")
                    statusCode = 201
                    payload = [
                        "device_id": deviceId,
                        "tailnet_identity": "alice@example.com",
                        "key_id": keyId,
                        "public_key_x963_b64": pubKey,
                        "enrolled_at": "2026-12-27T00:00:00Z",
                        "revoked": false
                    ]
                } else {
                    statusCode = 404
                    payload = ["error": ["code": "not_found", "message": "not found"]]
                }

                let respData = try! JSONSerialization.data(withJSONObject: payload)
                let resp = HTTPURLResponse(
                    url: url,
                    statusCode: statusCode,
                    httpVersion: "HTTP/1.1",
                    headerFields: ["Content-Type": "application/json"]
                )!
                client?.urlProtocol(self, didReceive: resp, cacheStoragePolicy: .notAllowed)
                client?.urlProtocol(self, didLoad: respData)
                client?.urlProtocolDidFinishLoading(self)
            }

            override func stopLoading() {}
        }

        final class NoopAPNsService: APNsServiceProtocol {
            var currentTokenHex: String? = nil
            var registrationState: APNsRegistrationState = .idle
            var tokenSyncState: APNsTokenSyncState = .idle
            var lastUnregisterError: String? = nil
            var onOpenEvent: ((String) -> Void)?
            var onSilentPushWakeup: (() async -> UIBackgroundFetchResult)?
            var onRegistrationStateChanged: ((APNsRegistrationState) -> Void)?
            func registerForRemoteNotifications() async -> String? { nil }
            func didRegisterForRemoteNotifications(deviceToken: Data) {}
            func didFailToRegisterForRemoteNotifications(error: Error) {}
            func handleNotificationTap(payload: APNsWakePayload) {}
            func handleRemoteNotification(userInfo: [AnyHashable: Any], fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void) {
                completionHandler(.noData)
            }
            func syncToken(endpointRaw: String, deviceId: String) async {}
            func unregisterToken(endpointRaw: String, deviceId: String) async throws {}
        }

        MockPairingURLProtocol.pairedRequests = []
        let config = URLSessionConfiguration.ephemeral
        config.protocolClasses = [MockPairingURLProtocol.self]
        let mockSession = URLSession(configuration: config)

        let suiteName = "sentinel.ws.403.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }
        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set(ConnectionMode.websocket.rawValue, forKey: "sentinel.connection_mode")

        // Use the REAL PairingClient + SoftwareDeviceKeyStore so `keyAlreadyEnrolled` is exercised.
        let realKeyStore = SoftwareDeviceKeyStore()
        var seq = 0
        let realPairingClient = PairingClient(
            session: mockSession,
            keyStore: realKeyStore,
            deviceIdGenerator: {
                seq += 1
                return "dev-real-\(seq)"
            }
        )
        let transport = FakeFeedTransport()
        let appState = AppState(
            pairingClient: realPairingClient,
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: realKeyStore,
            gateClient: StubGateClient(),
            apnsService: NoopAPNsService(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // 1. Initial pairing succeeds with real PairingClient + SoftwareDeviceKeyStore.
        await appState.pairDevice()
        let firstDeviceId = appState.activePairedDeviceId
        XCTAssertNotNil(firstDeviceId)
        let firstKeyId = realKeyStore.peekExistingKeyInfo()?.keyID
        XCTAssertNotNil(firstKeyId)
        XCTAssertEqual(MockPairingURLProtocol.pairedRequests.count, 1)

        // 2. Connect WS and simulate server HTTP 403 rejection.
        appState.isAuthenticated = true
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let err = NSError(
            domain: NSURLErrorDomain,
            code: NSURLErrorBadServerResponse,
            userInfo: [NSLocalizedDescriptionKey: "Forbidden"]
        )
        transport.opened[0].listener.onFailure(err, 403)
        await Task.yield()
        await Task.yield()

        // Stale pairing cleared; endpoint AND local device key preserved (non-destructive).
        XCTAssertNil(appState.activePairedDeviceId)
        XCTAssertEqual(appState.pairingState, .unpaired)
        XCTAssertEqual(realKeyStore.peekExistingKeyInfo()?.keyID, firstKeyId)
        XCTAssertFalse(appState.isAuthenticated)
        XCTAssertEqual(appState.endpoint, sampleEndpoint)
        XCTAssertTrue(appState.hasSavedEndpoint)
        XCTAssertNil(appState.eventSocket)

        // Restarting the app before tapping "重新配對" must stay in .unpaired repair state,
        // not misclassify the preserved key as an orphan cleanup key.
        let relaunchedState = AppState(
            pairingClient: realPairingClient,
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: realKeyStore,
            gateClient: StubGateClient(),
            apnsService: NoopAPNsService(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        XCTAssertEqual(relaunchedState.pairingState, .unpaired)
        XCTAssertFalse(relaunchedState.needsLocalCleanup)
        XCTAssertEqual(realKeyStore.peekExistingKeyInfo()?.keyID, firstKeyId)

        // 3. One-tap re-pair with the REAL PairingClient reuses the existing key without keyAlreadyEnrolled.
        await relaunchedState.pairDevice()
        XCTAssertEqual(MockPairingURLProtocol.pairedRequests.count, 2)
        XCTAssertTrue(MockPairingURLProtocol.pairedRequests[1].hasPrefix("\(sampleEndpoint)|"))
        XCTAssertNotNil(relaunchedState.activePairedDeviceId)
        XCTAssertNotEqual(relaunchedState.activePairedDeviceId, firstDeviceId)
        let secondKeyId = realKeyStore.peekExistingKeyInfo()?.keyID
        XCTAssertEqual(secondKeyId, firstKeyId)
    }

    // MARK: - #433 Always-on Foreground WS in APNs Mode & ensureCursorCoversPending

    @MainActor
    func testDefaultAPNsModeOpensForegroundWSAndReceivesAutopilotApproval() async throws {
        let suiteName = "sentinel.apns.fgws.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        // Do NOT set sentinel.connection_mode -> defaults to .apns
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let passkeyStore = InMemoryPasskeySessionStore()
        passkeyStore.storedCredentialId = "cred-01"
        passkeyStore.storedSession = PasskeySession(
            sessionToken: "sess_apns_fg_ws",
            expiresAt: ISO8601DateFormatter().string(from: Date().addingTimeInterval(3600)),
            ttlSecs: 3600,
            deviceId: "dev-test-01",
            rpId: "gate.example.com"
        )

        let transport = FakeFeedTransport()
        let stubGate = StubGateClient()
        stubGate.pendingEvents = [makeEvent(id: "evt-green-1", cursor: 42, status: .pending)]

        let appState = AppState(
            passkeySessionStore: passkeyStore,
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        XCTAssertEqual(appState.connectionMode, .apns)

        // Bootstrap in default .apns mode MUST open foreground WS (no longer skipped!)
        appState.bootstrapForegroundFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)

        // Wait for async refreshPendingEvents() to populate pending card 42
        for _ in 0..<20 {
            if appState.events.map(\.id) == ["evt-green-1"] {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState.events.map(\.id), ["evt-green-1"])

        // Switching mode websocket -> apns must NOT tear down the foreground WS
        appState.connectionMode = .websocket
        appState.connectionMode = .apns
        XCTAssertNotNil(appState.eventSocket)

        // Server Autopilot auto-approves evt-green-1 and broadcasts status="approved" with same cursor=42 and omitted payload
        let autopilotApprovedJSON = """
        {
          "id": "evt-green-1",
          "cursor": 42,
          "caller": "agent-1",
          "target": "repo/test",
          "action": "read_file",
          "title": "Read file",
          "reason": "Autopilot green test",
          "payload_ref": "sha256:abc",
          "scan": { "hits": {}, "escalated": false },
          "risk": "none",
          "expiry": "2099-01-01T00:00:00Z",
          "status": "approved"
        }
        """
        transport.opened.last!.listener.onMessage(autopilotApprovedJSON)

        for _ in 0..<20 {
            if appState.events.isEmpty {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(appState.events.isEmpty, "Autopilot Approved WS frame must remove pending card in default .apns mode")
        appState.disconnectEventFeed()
    }

    func testEnsureCursorCoversPendingReconnectsOnlyWhenNeeded() {
        let transport = FakeFeedTransport()
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: sampleEndpoint,
            initialCursor: 42,
            onEvent: { _ in },
            onResyncRequested: { _ in }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertEqual(socket.lastOpenedSinceCursor, 42)
        transport.opened[0].listener.onOpen(nil)

        // Pending card 42 is NOT covered by ?since=42 (minPendingCursor 42 <= lastOpenedSinceCursor 42) -> must reconnect at ?since=41
        let pending42 = [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
        let reconnected = socket.ensureCursorCoversPending(latestCursor: 42, pendingEvents: pending42)
        XCTAssertTrue(reconnected)
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertEqual(socket.lastOpenedSinceCursor, 41)
        XCTAssertEqual(socket.lastCursor, 41)
        let components = URLComponents(url: transport.opened[1].request.url!, resolvingAgainstBaseURL: false)
        XCTAssertEqual(components?.queryItems?.first(where: { $0.name == "since" })?.value, "41")

        // Calling again with same pending card 42: already covered (lastOpenedSinceCursor 41 < 42) -> must NOT reconnect
        let reconnectedAgain = socket.ensureCursorCoversPending(latestCursor: 42, pendingEvents: pending42)
        XCTAssertFalse(reconnectedAgain)
        XCTAssertEqual(transport.opened.count, 2)

        // Calling with empty pending events -> updates cursor to 45 without reconnecting
        let reconnectedEmpty = socket.ensureCursorCoversPending(latestCursor: 45, pendingEvents: [])
        XCTAssertFalse(reconnectedEmpty)
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertEqual(socket.lastCursor, 45)

        socket.disconnect()
    }

    @MainActor
    func testRefreshPendingEventsReconnectsActiveSocketWhenOpenedAtOrAbovePendingCursor() async {
        let suiteName = "sentinel.ws.cover.pending.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(sampleEndpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-test-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-test-01", forKey: "sentinel.paired_key_id")

        let transport = FakeFeedTransport()
        let stubGate = StubGateClient()
        stubGate.pendingEvents = [makeEvent(id: "evt-42", cursor: 42, status: .pending)]

        let appState = AppState(
            passkeySessionStore: InMemoryPasskeySessionStore(),
            keyStore: StubKeyStore(keyID: "key-test-01"),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // Seed persisted cursor 42 (e.g. cold start after background wake persisted lastCursor = 42, currentEvents is empty)
        appState.liveFeedState.reset(endpoint: sampleEndpoint, epoch: appState.liveFeedState.activeEpoch, initialCursor: 42)

        // Step 1: Foreground WS opens before REST snapshot returns -> opens with ?since=42
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let firstSince = URLComponents(url: transport.opened[0].request.url!, resolvingAgainstBaseURL: false)?
            .queryItems?.first(where: { $0.name == "since" })?.value
        XCTAssertEqual(firstSince, "42")

        // Step 2: REST snapshot returns pending card 42 -> must immediately reconnect active socket at ?since=41
        await appState.refreshPendingEvents()
        XCTAssertEqual(appState.events.map(\.id), ["evt-42"])
        XCTAssertEqual(transport.opened.count, 2)
        let secondSince = URLComponents(url: transport.opened[1].request.url!, resolvingAgainstBaseURL: false)?
            .queryItems?.first(where: { $0.name == "since" })?.value
        XCTAssertEqual(secondSince, "41")

        // Step 3: Second REST snapshot with same card 42 -> already covered, no extra reconnect
        await appState.refreshPendingEvents()
        XCTAssertEqual(transport.opened.count, 2)

        appState.disconnectEventFeed()
    }
}
