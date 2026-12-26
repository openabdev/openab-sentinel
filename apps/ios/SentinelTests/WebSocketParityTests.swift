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

    func fetchPendingEvents(endpointRaw: String, bearerToken: String?) async throws -> [GateEvent] {
        lastBearerToken = bearerToken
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
}
