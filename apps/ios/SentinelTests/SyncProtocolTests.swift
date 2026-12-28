import XCTest
@testable import Sentinel

private final class SyncRecordingWebSocketHandle: EventFeedWebSocketHandle {
    var resumed = false
    var cancelled = false
    var lastCancelCloseCode: URLSessionWebSocketTask.CloseCode?
    var maximumMessageSize: Int = 0
    var sentStrings: [String] = []
    var nextSendError: Error?
    var deferNextSendCompletion = false
    var pendingSendCompletions: [(Error?) -> Void] = []
    var pingCount = 0
    var pendingReceive: ((Result<URLSessionWebSocketTask.Message, Error>) -> Void)?

    func resume() { resumed = true }

    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void) {
        if case .string(let text) = message {
            sentStrings.append(text)
        }
        if deferNextSendCompletion {
            deferNextSendCompletion = false
            pendingSendCompletions.append(completionHandler)
            return
        }
        let error = nextSendError
        nextSendError = nil
        completionHandler(error)
    }

    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void) {
        pingCount += 1
        pongReceiveHandler(nil)
    }

    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void) {
        pendingReceive = completionHandler
    }

    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        cancelled = true
        lastCancelCloseCode = closeCode
    }
}

private final class SyncRecordingTransport: EventFeedTransport {
    struct OpenedSocket {
        let request: URLRequest
        let listener: EventFeedSocketListener
        let handle: SyncRecordingWebSocketHandle
        let openedWithMaxMessageSize: Int?
    }

    private(set) var opened: [OpenedSocket] = []

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle {
        let handle = SyncRecordingWebSocketHandle()
        opened.append(OpenedSocket(request: request, listener: listener, handle: handle, openedWithMaxMessageSize: nil))
        return handle
    }

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener,
        maximumMessageSize: Int
    ) -> EventFeedWebSocketHandle {
        let handle = SyncRecordingWebSocketHandle()
        handle.maximumMessageSize = maximumMessageSize
        opened.append(OpenedSocket(request: request, listener: listener, handle: handle, openedWithMaxMessageSize: maximumMessageSize))
        return handle
    }
}

private final class SyncStubGateClient: GateDiscoveryAndDecisionClientProtocol {
    var snapshotResponse = EventsSnapshot(events: [], latestCursor: nil, instanceId: nil)
    private(set) var fetchCount = 0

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

    func fetchPendingEvents(endpointRaw: String, bearerToken: String?, locale: String? = nil) async throws -> [GateEvent] {
        fetchCount += 1
        return snapshotResponse.events
    }

    func fetchPendingEventsSnapshot(endpointRaw: String, bearerToken: String?, locale: String? = nil) async throws -> EventsSnapshot {
        fetchCount += 1
        return snapshotResponse
    }

    func submitDecision(_ request: SignedDecisionRequest, endpointRaw: String) async throws -> DecisionOutcomeResponse {
        DecisionOutcomeResponse(
            decisionId: request.decisionId,
            eventId: request.eventId,
            decision: request.decision,
            status: request.decision == .approve ? .approved : .denied,
            idempotentReplay: false,
            ownerPresenceVerified: request.ownerPresenceVerified,
            resolvedAt: "2026-12-28T00:00:00Z"
        )
    }
}

private final class SyncInMemoryPasskeySessionStore: PasskeySessionStoring {
    var storedSession: PasskeySession?
    var storedCredentialId: String?
    func saveSession(_ session: PasskeySession) throws { storedSession = session }
    func loadSession() -> PasskeySession? { storedSession }
    func clearSession() { storedSession = nil }
    func saveCredentialId(_ credentialId: String) throws { storedCredentialId = credentialId }
    func loadCredentialId() -> String? { storedCredentialId }
    func clearCredentialId() { storedCredentialId = nil }
}

private final class SyncStubKeyStore: DeviceKeyStoring {
    let keyInfo = DeviceKeyInfo(
        keyID: "key-sync-01",
        publicKeyX963Base64: "BAECAwQ=",
        keySource: .simulatorSoftwareKey
    )
    func peekExistingKeyInfo() -> DeviceKeyInfo? { keyInfo }
    func loadExistingKeyInfo() throws -> DeviceKeyInfo { keyInfo }
    func enrollNewKey() throws -> DeviceKeyInfo { keyInfo }
    func sign(preimage: Data) throws -> Data { Data([0x30, 0x06]) }
    func deleteKey() throws {}
}

final class SyncProtocolTests: XCTestCase {
    private let endpoint = "https://gate.example.com"
    private let now = Date(timeIntervalSince1970: 1_750_000_000)

    private func makeEvent(
        id: String,
        cursor: Int64 = 1,
        status: EventStatus = .pending,
        title: String = "Test Action",
        source: EventSource = .live,
        expiryOffset: TimeInterval = 300
    ) -> GateEvent {
        GateEvent(
            id: id,
            cursor: cursor,
            caller: "agent-a",
            target: "svc-b",
            action: "exec",
            title: title,
            reason: "reason",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(),
            risk: .none,
            expiry: now.addingTimeInterval(expiryOffset),
            status: status,
            source: source
        )
    }

    private func makeEventJSON(
        id: String,
        seq: UInt64,
        status: String = "pending"
    ) -> String {
        let expiry = "2099-01-01T00:00:00Z"
        return """
        {"id":"\(id)","cursor":\(seq),"caller":"agent-a","target":"svc-b","action":"exec","title":"Action \(id)","reason":"reason","body_ref":null,"scan":{"hits":{},"escalated":false},"risk":"none","expiry":"\(expiry)","status":"\(status)"}
        """
    }

    func testClientSyncMessageHelloAndAckEncodingMatchesPR426WireContract() throws {
        let encoder = JSONEncoder()

        let helloInitial = try encoder.encode(ClientSyncMessage.hello(epoch: nil, lastSeenSeq: 0))
        let helloInitialObj = try JSONSerialization.jsonObject(with: helloInitial) as? [String: Any]
        XCTAssertEqual(helloInitialObj?["type"] as? String, "hello")
        XCTAssertTrue(helloInitialObj?["epoch"] is NSNull)
        XCTAssertEqual(helloInitialObj?["last_seen_seq"] as? UInt64, 0)

        let helloResume = try encoder.encode(ClientSyncMessage.hello(epoch: "ep-1", lastSeenSeq: 42))
        let helloResumeObj = try JSONSerialization.jsonObject(with: helloResume) as? [String: Any]
        XCTAssertEqual(helloResumeObj?["type"] as? String, "hello")
        XCTAssertEqual(helloResumeObj?["epoch"] as? String, "ep-1")
        XCTAssertEqual(helloResumeObj?["last_seen_seq"] as? UInt64, 42)

        let ackData = try encoder.encode(ClientSyncMessage.ack(seq: 42))
        let ackObj = try JSONSerialization.jsonObject(with: ackData) as? [String: Any]
        XCTAssertEqual(ackObj?["type"] as? String, "ack")
        XCTAssertEqual(ackObj?["seq"] as? UInt64, 42)
    }

    func testServerSyncMessageDecodingMatchesPR426WireContract() throws {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let evJson = makeEventJSON(id: "evt-1", seq: 10, status: "pending")

        let snapshotJson = """
        {"type":"snapshot","epoch":"ep-abc","snapshot_seq":10,"oldest_retained_seq":1,"reason":"initial","pending":[\(evJson)]}
        """
        let snapshotMsg = try decoder.decode(ServerSyncMessage.self, from: Data(snapshotJson.utf8))
        guard case .snapshot(let snap) = snapshotMsg else {
            return XCTFail("Expected snapshot")
        }
        XCTAssertEqual(snap.epoch, "ep-abc")
        XCTAssertEqual(snap.snapshotSeq, 10)
        XCTAssertEqual(snap.oldestRetainedSeq, 1)
        XCTAssertEqual(snap.reason, .initial)
        XCTAssertEqual(snap.pending.map(\.id), ["evt-1"])

        let eventJson = """
        {"type":"event","epoch":"ep-abc","seq":11,"event_id":"evt-1","kind":"transition","payload":\(makeEventJSON(id: "evt-1", seq: 11, status: "approved"))}
        """
        let eventMsg = try decoder.decode(ServerSyncMessage.self, from: Data(eventJson.utf8))
        guard case .event(let env) = eventMsg else {
            return XCTFail("Expected event")
        }
        XCTAssertEqual(env.epoch, "ep-abc")
        XCTAssertEqual(env.seq, 11)
        XCTAssertEqual(env.eventId, "evt-1")
        XCTAssertEqual(env.kind, .transition)
        XCTAssertEqual(env.payload.status, .approved)

        let replayJson = """
        {"type":"replay_complete","epoch":"ep-abc","latest_seq":11}
        """
        let replayMsg = try decoder.decode(ServerSyncMessage.self, from: Data(replayJson.utf8))
        XCTAssertEqual(replayMsg, .replayComplete(epoch: "ep-abc", latestSeq: 11))

        let gapJson = """
        {"type":"gap","epoch":"ep-abc","expected_seq":12,"received_seq":15}
        """
        let gapMsg = try decoder.decode(ServerSyncMessage.self, from: Data(gapJson.utf8))
        XCTAssertEqual(gapMsg, .gap(epoch: "ep-abc", expectedSeq: 12, receivedSeq: 15))
    }

    func testWebSocketOpenSendsHelloHandshakeOnSyncProtocol() throws {
        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-42", initialLastSeenSeq: 7)
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        let components = URLComponents(url: transport.opened[0].request.url!, resolvingAgainstBaseURL: false)
        XCTAssertEqual(components?.path, "/api/v1/events/stream")
        XCTAssertEqual(components?.queryItems?.first(where: { $0.name == "protocol" })?.value, "sync")
        XCTAssertNil(components?.queryItems?.first(where: { $0.name == "since" }))

        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(transport.opened[0].handle.sentStrings.count, 1)
        let helloObj = try JSONSerialization.jsonObject(
            with: Data(transport.opened[0].handle.sentStrings[0].utf8)
        ) as? [String: Any]
        XCTAssertEqual(helloObj?["type"] as? String, "hello")
        XCTAssertEqual(helloObj?["epoch"] as? String, "ep-42")
        XCTAssertEqual(helloObj?["last_seen_seq"] as? UInt64, 7)

        // Forced snapshot reconnect schedules backoff and sends Hello { epoch: null, last_seen_seq: 0 }
        socket.requestSyncResync(forceSnapshot: true)
        XCTAssertEqual(transport.opened.count, 1, "Must not reconnect synchronously at 0ms")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        let forcedObj = try JSONSerialization.jsonObject(
            with: Data(transport.opened[1].handle.sentStrings[0].utf8)
        ) as? [String: Any]
        XCTAssertEqual(forcedObj?["type"] as? String, "hello")
        XCTAssertTrue(forcedObj?["epoch"] is NSNull)
        XCTAssertEqual(forcedObj?["last_seen_seq"] as? UInt64, 0)

        socket.disconnect()
    }

    func testAtomicSnapshotReplaceClearsStalePendingAndPreservesLocalSimulated() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // Seed stale live event and a local simulated event
        feed.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            incoming: [
                makeEvent(id: "stale-live", cursor: 3, source: .live),
                makeEvent(id: "sim-1", cursor: 0, source: .localSimulated),
            ],
            now: now
        )
        XCTAssertEqual(Set(feed.currentEvents.map(\.id)), Set(["stale-live", "sim-1"]))

        var acked: [UInt64] = []
        var persisted: [(String, UInt64)] = []
        let snapshot = SyncSnapshot(
            epoch: "ep-1",
            snapshotSeq: 10,
            oldestRetainedSeq: 1,
            reason: .initial,
            pending: [makeEvent(id: "fresh-live", cursor: 10, source: .live)]
        )
        let result = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: snapshot,
            now: now,
            onCursorPersisted: { ep, seq in persisted.append((ep, seq)) },
            onAck: { acked.append($0) }
        )

        XCTAssertEqual(result, .snapshotApplied(epoch: "ep-1", snapshotSeq: 10))
        XCTAssertEqual(Set(feed.currentEvents.map(\.id)), Set(["fresh-live", "sim-1"]))
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertEqual(acked, [10])
        XCTAssertEqual(persisted.first?.0, "ep-1")
        XCTAssertEqual(persisted.first?.1, 10)
    }

    func testDuplicateEventIgnoredIdempotently() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        var acked: [UInt64] = []
        let dup = SyncEventEnvelope(
            epoch: "ep-1",
            seq: 10,
            eventId: "evt-dup",
            kind: .created,
            payload: makeEvent(id: "evt-dup", cursor: 10, status: .pending)
        )
        let result = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: dup,
            now: now,
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(result, .duplicateIgnored(seq: 10))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertTrue(acked.isEmpty)
    }

    func testTerminalEventForUnseenIdIsCleanNoOpAndAdvancesSeq() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        var acked: [UInt64] = []
        let env = SyncEventEnvelope(
            epoch: "ep-1",
            seq: 11,
            eventId: "never-seen",
            kind: .transition,
            payload: makeEvent(id: "never-seen", cursor: 11, status: .approved)
        )
        let result = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: env,
            now: now,
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(result, .eventApplied(seq: 11, eventId: "never-seen", status: .approved))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.lastSeenSeq, 11)
        XCTAssertEqual(acked, [11])
    }

    func testSequenceGapTriggersResyncAndNeverSilentlySkips() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        var acked: [UInt64] = []
        let gapEnv = SyncEventEnvelope(
            epoch: "ep-1",
            seq: 13,
            eventId: "evt-13",
            kind: .created,
            payload: makeEvent(id: "evt-13", cursor: 13, status: .pending)
        )
        let result = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: gapEnv,
            now: now,
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(
            result,
            .resyncRequired(reason: .sequenceGap(expected: 11, received: 13), forceSnapshot: false)
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertTrue(acked.isEmpty)
    }

    func testEpochMismatchTriggersForcedSnapshotResync() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-old", initialLastSeenSeq: 10)

        let env = SyncEventEnvelope(
            epoch: "ep-new",
            seq: 11,
            eventId: "evt-11",
            kind: .created,
            payload: makeEvent(id: "evt-11", cursor: 11, status: .pending)
        )
        let result = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: env,
            now: now
        )
        XCTAssertEqual(
            result,
            .resyncRequired(reason: .epochMismatch(expected: "ep-old", received: "ep-new"), forceSnapshot: true)
        )
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertEqual(feed.syncEpoch, "ep-old")
    }

    func testGapFrameTriggersForcedSnapshotResync() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        let result = feed.applySyncMessage(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            message: .gap(epoch: "ep-1", expectedSeq: 11, receivedSeq: 15),
            now: now
        )
        XCTAssertEqual(
            result,
            .resyncRequired(reason: .serverGap(epoch: "ep-1", expected: 11, received: 15), forceSnapshot: true)
        )
    }

    func testStateMachineSnapshotNThenTransitionNPlus1RemovesCard() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // Snapshot at seq N = 42 with pending card evt-420
        let snapResult = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-420",
                snapshotSeq: 42,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-420", cursor: 42, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(snapResult, .snapshotApplied(epoch: "ep-420", snapshotSeq: 42))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-420"])

        // Transition arrives at seq N + 1 = 43 -> card removed cleanly
        let evResult = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-420",
                seq: 43,
                eventId: "evt-420",
                kind: .transition,
                payload: makeEvent(id: "evt-420", cursor: 43, status: .approved)
            ),
            now: now
        )
        XCTAssertEqual(evResult, .eventApplied(seq: 43, eventId: "evt-420", status: .approved))
        XCTAssertTrue(feed.currentEvents.isEmpty)
        XCTAssertEqual(feed.lastSeenSeq, 43)
    }

    func testRestSyncHeaderParsing() {
        XCTAssertEqual(GateDiscoveryAndDecisionClient.parseSyncEpochHeader("  ep-123  "), "ep-123")
        XCTAssertNil(GateDiscoveryAndDecisionClient.parseSyncEpochHeader("   "))
        XCTAssertNil(GateDiscoveryAndDecisionClient.parseSyncEpochHeader(nil))

        XCTAssertEqual(GateDiscoveryAndDecisionClient.parseSyncSeqHeader("42"), 42)
        XCTAssertEqual(GateDiscoveryAndDecisionClient.parseSyncSeqHeader("0"), 0)
        XCTAssertNil(GateDiscoveryAndDecisionClient.parseSyncSeqHeader("-1"))
        XCTAssertNil(GateDiscoveryAndDecisionClient.parseSyncSeqHeader("abc"))

        XCTAssertEqual(GateDiscoveryAndDecisionClient.parseOldestRetainedSeqHeader("7"), 7)
        XCTAssertNil(GateDiscoveryAndDecisionClient.parseOldestRetainedSeqHeader(""))
    }

    // MARK: - Round 2 Blocker Regression Tests

    /// Item 1 (B4-F1 + B11-F3): Resurrection guard aligned with Android.
    func testResurrectionGuardSuppressesLocallyDecidedAndExpiredCards() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // Establish epoch via snapshot containing evt-decided and evt-expired
        let snap1 = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [
                    makeEvent(id: "evt-decided", cursor: 9, status: .pending),
                    makeEvent(id: "evt-expired", cursor: 10, status: .pending)
                ]
            ),
            now: now
        )
        XCTAssertEqual(snap1, .snapshotApplied(epoch: "ep-1", snapshotSeq: 10))

        // Locally decide evt-decided and locally expire evt-expired
        feed.removeEvent(eventId: "evt-decided")
        _ = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 11,
                eventId: "evt-expired",
                kind: .transition,
                payload: makeEvent(id: "evt-expired", cursor: 11, status: .expired)
            ),
            now: now
        )
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Same-epoch pending Event must NOT resurrect locally decided or expired cards
        let evDecided = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 12,
                eventId: "evt-decided",
                kind: .updated,
                payload: makeEvent(id: "evt-decided", cursor: 12, status: .pending)
            ),
            now: now
        )
        XCTAssertEqual(evDecided, .eventApplied(seq: 12, eventId: "evt-decided", status: .pending))
        XCTAssertTrue(feed.currentEvents.isEmpty, "Locally decided card must not resurrect on .pending event")

        let evExpired = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 13,
                eventId: "evt-expired",
                kind: .updated,
                payload: makeEvent(id: "evt-expired", cursor: 13, status: .pending)
            ),
            now: now
        )
        XCTAssertEqual(evExpired, .eventApplied(seq: 13, eventId: "evt-expired", status: .pending))
        XCTAssertTrue(feed.currentEvents.isEmpty, "Locally expired card must not resurrect on .pending event")

        // Same-epoch Snapshot at seq >= lastSeenSeq must also suppress decided and expired cards
        let snap2 = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 14,
                oldestRetainedSeq: 1,
                reason: .requested,
                pending: [
                    makeEvent(id: "evt-decided", cursor: 12, status: .pending),
                    makeEvent(id: "evt-expired", cursor: 13, status: .pending),
                    makeEvent(id: "evt-fresh", cursor: 14, status: .pending)
                ]
            ),
            now: now
        )
        XCTAssertEqual(snap2, .snapshotApplied(epoch: "ep-1", snapshotSeq: 14))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-fresh"])
    }

    /// Item 2 (B10-F1): Sync mode rejects legacy GateEvent frames and legacy "resync" frames.
    func testSyncModeRejectsLegacyGateEventAndResyncFrames() {
        let transport = SyncRecordingTransport()
        var legacyEvents: [GateEvent] = []
        var syncMessages: [ServerSyncMessage] = []
        var legacyResyncCount = 0
        var warnings: [String] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            onEvent: { legacyEvents.append($0) },
            onEventWithGeneration: { evt, _ in legacyEvents.append(evt) },
            onSyncMessage: { msg, _ in syncMessages.append(msg) },
            onResyncRequested: { _ in legacyResyncCount += 1 },
            onProtocolWarning: { warnings.append($0) }
        )

        socket.connect()
        transport.opened[0].listener.onOpen(nil)

        // Raw GateEvent without "type" must NOT fall through to legacy decoding
        transport.opened[0].listener.onMessage(makeEventJSON(id: "evt-legacy", seq: 1, status: "pending"))
        // Legacy {"type":"resync"} must NOT trigger legacy REST refresh
        transport.opened[0].listener.onMessage(#"{"type":"resync"}"#)
        // Unknown type must be rejected
        transport.opened[0].listener.onMessage(#"{"type":"unknown_control","foo":"bar"}"#)

        XCTAssertTrue(legacyEvents.isEmpty, "Sync mode must never fall through to legacy GateEvent")
        XCTAssertTrue(syncMessages.isEmpty, "Non-sync frames must not dispatch to onSyncMessage")
        XCTAssertEqual(legacyResyncCount, 0, "Sync mode must never trigger legacy REST resync")
        XCTAssertEqual(warnings.count, 3, "Each rejected frame must emit a protocol warning")
        socket.disconnect()
    }

    /// Item 3 (B11-F1): AppState surfaces sync resync reason and count in diagnostic state.
    @MainActor
    func testAppStateSurfacesResyncReasonInDiagnosticState() async {
        let suiteName = "sentinel.sync.diag.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-diag-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        appState.connectEventFeedIfNeeded()
        transport.opened[0].listener.onOpen(nil)

        // Establish epoch at seq 5
        let snapJSON = #"{"type":"snapshot","epoch":"ep-diag","snapshot_seq":5,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        transport.opened[0].listener.onMessage(snapJSON)

        // Feed a sequence gap (seq 9 instead of 6)
        let gapEventJSON = #"{"type":"event","epoch":"ep-diag","seq":9,"event_id":"evt-9","kind":"created","payload":\#(makeEventJSON(id: "evt-9", seq: 9, status: "pending"))}"#
        transport.opened[0].listener.onMessage(gapEventJSON)

        for _ in 0..<40 {
            if appState.syncResyncCount > 0 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }

        XCTAssertEqual(appState.syncResyncCount, 1)
        XCTAssertEqual(appState.lastSyncResync?.reason, .sequenceGap(expected: 6, received: 9))
        XCTAssertEqual(appState.lastSyncResync?.forceSnapshot, false)
        XCTAssertEqual(appState.lastSyncResync?.count, 1)
        appState.disconnectEventFeed()
    }

    /// Item 4 (B11-F2): replay_complete with latest_seq > last_seen_seq triggers forced snapshot resync.
    func testReplayCompleteWithLatestSeqGreaterThanLastSeenSeqTriggersResync() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        let res = feed.applySyncReplayComplete(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-1",
            latestSeq: 15
        )
        XCTAssertEqual(res, .resyncRequired(reason: .sequenceGap(expected: 10, received: 15), forceSnapshot: true))
        XCTAssertEqual(feed.lastSeenSeq, 10, "Must never silently fast-forward lastSeenSeq")
        XCTAssertFalse(feed.syncCaughtUp)

        // When latestSeq <= lastSeenSeq, replay_complete succeeds normally
        let ok = feed.applySyncReplayComplete(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-1",
            latestSeq: 10
        )
        XCTAssertEqual(ok, .replayComplete(epoch: "ep-1", latestSeq: 10))
        XCTAssertTrue(feed.syncCaughtUp)
    }

    /// Item 5a (B5-F2): Same-epoch snapshot regression (snapshot_seq < last_seen_seq) is rejected.
    func testSameEpochSnapshotRegressionIsRejectedWithoutRewindingCursor() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 20,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-20", cursor: 20, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(feed.lastSeenSeq, 20)

        var ackCalled = false
        var persistCalled = false
        let regressed = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 15,
                oldestRetainedSeq: 1,
                reason: .requested,
                pending: []
            ),
            now: now,
            onCursorPersisted: { _, _ in persistCalled = true },
            onAck: { _ in ackCalled = true }
        )
        XCTAssertEqual(
            regressed,
            .resyncRequired(
                reason: .snapshotRegression(epoch: "ep-1", currentSeq: 20, snapshotSeq: 15),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.lastSeenSeq, 20, "Must not rewind lastSeenSeq")
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-20"], "Must not clobber newer pending cards")
        XCTAssertFalse(ackCalled)
        XCTAssertFalse(persistCalled)
    }

    /// Item 5b (B10-F3): Only Snapshot may establish syncEpoch when syncEpoch == nil.
    func testEventAndReplayCompleteCannotEstablishUnsetSyncEpoch() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)
        XCTAssertNil(feed.syncEpoch)

        let evRes = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-hijack",
                seq: 1,
                eventId: "evt-1",
                kind: .created,
                payload: makeEvent(id: "evt-1", cursor: 1, status: .pending)
            ),
            now: now
        )
        XCTAssertEqual(
            evRes,
            .resyncRequired(
                reason: .unestablishedEpoch(frameType: "event", receivedEpoch: "ep-hijack"),
                forceSnapshot: true
            )
        )
        XCTAssertNil(feed.syncEpoch)
        XCTAssertEqual(feed.lastSeenSeq, 0)

        let rcRes = feed.applySyncReplayComplete(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-hijack",
            latestSeq: UInt64.max
        )
        XCTAssertEqual(
            rcRes,
            .resyncRequired(
                reason: .unestablishedEpoch(frameType: "replay_complete", receivedEpoch: "ep-hijack"),
                forceSnapshot: true
            )
        )
        XCTAssertNil(feed.syncEpoch)
        XCTAssertEqual(feed.lastSeenSeq, 0)
    }

    /// Item 6 (B5-F1): Epoch change clears expiredEventIds + retainedExpiredCards; same-epoch deduplicates.
    func testEpochChangeClearsExpiredStateAndSameEpochSnapshotDeduplicatesOverlap() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-old",
                snapshotSeq: 5,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-exp", cursor: 5, status: .pending)]
            ),
            now: now
        )
        _ = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-old",
                seq: 6,
                eventId: "evt-exp",
                kind: .transition,
                payload: makeEvent(id: "evt-exp", cursor: 6, status: .expired)
            ),
            now: now
        )
        XCTAssertTrue(feed.isKnownExpired(eventId: "evt-exp"))
        XCTAssertEqual(feed.retainedExpiredCards.map(\.event.id), ["evt-exp"])

        // Same-epoch snapshot containing evt-exp must not create overlap between currentEvents and retainedExpiredCards
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-old",
                snapshotSeq: 7,
                oldestRetainedSeq: 1,
                reason: .requested,
                pending: [makeEvent(id: "evt-exp", cursor: 7, status: .pending)]
            ),
            now: now
        )
        let activeIds = Set(feed.currentEvents.map(\.id))
        let retainedIds = Set(feed.retainedExpiredCards.map(\.event.id))
        XCTAssertTrue(activeIds.isDisjoint(with: retainedIds))

        // New-epoch snapshot MUST clear expiredEventIds and retainedExpiredCards together
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-new",
                snapshotSeq: 1,
                oldestRetainedSeq: 1,
                reason: .epochMismatch,
                pending: [makeEvent(id: "evt-exp", cursor: 1, status: .pending)]
            ),
            now: now
        )
        XCTAssertFalse(feed.isKnownExpired(eventId: "evt-exp"))
        XCTAssertTrue(feed.retainedExpiredCards.isEmpty)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-exp"])
    }

    /// Item 7 (B11-F4): Envelope event_id != payload.id is rejected at ingress with forced resync.
    func testEventEnvelopeAndPayloadIdMismatchRejectedWithResync() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-A", cursor: 10, status: .pending)]
            ),
            now: now
        )

        var acked = false
        let res = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 11,
                eventId: "evt-A",
                kind: .updated,
                payload: makeEvent(id: "evt-B", cursor: 11, status: .pending)
            ),
            now: now,
            onAck: { _ in acked = true }
        )

        XCTAssertEqual(
            res,
            .resyncRequired(
                reason: .eventIdMismatch(envelopeId: "evt-A", payloadId: "evt-B", seq: 11),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-A"], "Card A must not be deleted and Card B must not be inserted")
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertFalse(acked)
    }

    /// Item 8 (B10-F2): requestSyncResync uses exponential backoff, trips circuit breaker, and resets on progress.
    func testRequestSyncResyncAppliesExponentialBackoffAndCircuitBreaker() {
        let transport = SyncRecordingTransport()
        var recordedDelays: [TimeInterval] = []
        var scheduledWorks: [() -> Void] = []
        var exhaustedCount = 0

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 1)
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxSyncResyncAttempts: 3,
            lowFrequencyRetryInterval: nil,
            onReconnectExhausted: { exhaustedCount += 1 },
            scheduleWork: { delay, work in
                recordedDelays.append(delay)
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // 3 consecutive resyncs -> exponential backoff delays [1.0, 2.0, 4.0], never 0ms
        for expectedOpens in 2...4 {
            socket.requestSyncResync(forceSnapshot: true)
            XCTAssertEqual(transport.opened.count, expectedOpens - 1, "Must wait for backoff timer")
            scheduledWorks.removeFirst()()
            XCTAssertEqual(transport.opened.count, expectedOpens)
        }
        XCTAssertEqual(recordedDelays, [1.0, 2.0, 4.0])
        XCTAssertEqual(exhaustedCount, 0)

        // 4th consecutive resync without progress trips circuit breaker
        socket.requestSyncResync(forceSnapshot: true)
        XCTAssertEqual(exhaustedCount, 1)
        XCTAssertTrue(scheduledWorks.isEmpty, "Circuit breaker must not schedule rapid reconnect")

        // Recording sync progress resets backoff counter
        socket.recordSyncProgress()
        XCTAssertEqual(socket.syncResyncAttempts, 0)
        socket.requestSyncResync(forceSnapshot: false)
        XCTAssertEqual(recordedDelays.last, 1.0)
        socket.disconnect()
    }

    /// #441 AC1 + rapid-reconnect race: EventFeedSocket reads LiveFeedState.syncCursorSnapshot
    /// synchronously via helloProvider (no shadow cursor). Rapid reconnect immediately after a
    /// committed transition must NEVER send a stale Hello, and forceSnapshot must not mutate
    /// LiveFeedState's committed cursor early.
    func testSingleOwnerRapidReconnectNeverSendsStaleHelloAndForceSnapshotPreservesCommittedCursor() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)
        XCTAssertEqual(feed.syncCursorSnapshot, .initial)

        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        // 1. Initial connect before any epoch is established -> Hello(nil, 0)
        socket.connect()
        transport.opened[0].listener.onOpen(nil)
        let hello0 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(hello0["epoch"] is NSNull)
        XCTAssertEqual(hello0["last_seen_seq"] as? UInt64, 0)

        // 2. LiveFeedState commits Snapshot(ep-1, seq=10) + Event(ep-1, seq=11) with NO socket cursor push
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-10", cursor: 10, status: .pending)]
            ),
            now: now
        )
        _ = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 11,
                eventId: "evt-11",
                kind: .created,
                payload: makeEvent(id: "evt-11", cursor: 11, status: .pending)
            ),
            now: now
        )
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-1", lastSeenSeq: 11))

        // 3. Rapid drop + immediate reconnect must read committed (ep-1, 11) synchronously (never stale)
        transport.opened[0].listener.onClosed(1006, "abnormal")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)

        let hello1 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello1["epoch"] as? String, "ep-1")
        XCTAssertEqual(hello1["last_seen_seq"] as? UInt64, 11)

        // 4. requestSyncResync(forceSnapshot: true) sends Hello(nil, 0) on next open
        //    WITHOUT mutating LiveFeedState's committed cursor early.
        socket.requestSyncResync(forceSnapshot: true)
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 11)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-1", lastSeenSeq: 11))

        scheduledWorks.removeFirst()()
        transport.opened[2].listener.onOpen(nil)
        let helloForced = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[2].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(helloForced["epoch"] is NSNull)
        XCTAssertEqual(helloForced["last_seen_seq"] as? UInt64, 0)

        // 5. Drop BEFORE authoritative Snapshot commits keeps forced-snapshot intent armed (B11-F2 / B5-F1)
        transport.opened[2].listener.onClosed(1006, "drop")
        scheduledWorks.removeFirst()()
        transport.opened[3].listener.onOpen(nil)
        let helloStillForced = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[3].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(helloStillForced["epoch"] is NSNull)
        XCTAssertEqual(helloStillForced["last_seen_seq"] as? UInt64, 0)

        // 6. Once authoritative Snapshot commits (confirmSnapshotReceived), subsequent reconnect uses LiveFeedState's committed cursor
        socket.confirmSnapshotReceived()
        transport.opened[3].listener.onClosed(1006, "drop-after-snapshot")
        scheduledWorks.removeFirst()()
        transport.opened[4].listener.onOpen(nil)
        let helloAfterSnapshot = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[4].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(helloAfterSnapshot["epoch"] as? String, "ep-1")
        XCTAssertEqual(helloAfterSnapshot["last_seen_seq"] as? UInt64, 11)

        socket.disconnect()
    }

    /// #441 AC2 + AC4: Single-writer REST snapshot convergence through LiveFeedState.
    /// Proves stale REST no-op, equal-seq REST no-op, fresher REST atomic REPLACE (preserving
    /// LOCAL_SIMULATED), epoch-change tombstone clear, and headerless REST rejection while synced.
    func testApplyRestSnapshotConvergesStaleFresherEpochChangeAndHeaderlessFallback() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // Pre-sync headerless server fallback works when syncEpoch == nil
        let legacyRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: nil,
            syncSeq: nil,
            snapshot: [makeEvent(id: "evt-legacy", cursor: 5, status: .pending)],
            latestCursor: 5,
            instanceId: "inst-legacy",
            now: now
        )
        XCTAssertEqual(legacyRes, .applied(syncEpoch: nil, lastSeenSeq: nil))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-legacy"])
        XCTAssertNil(feed.syncEpoch)

        // Establish sync epoch via WS Snapshot(ep-1, seq=10) + Event(ep-1, seq=11)
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-10", cursor: 10, status: .pending)]
            ),
            now: now
        )
        _ = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 11,
                eventId: "evt-11",
                kind: .created,
                payload: makeEvent(id: "evt-11", cursor: 11, status: .pending)
            ),
            now: now
        )

        // AC4a: Late REST snapshot (seq=9) after WS Event(seq=11) -> stale no-op
        var persistCalls = 0
        let staleRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-1",
            syncSeq: 9,
            snapshot: [makeEvent(id: "evt-old", cursor: 9, status: .pending)],
            now: now,
            onCursorPersisted: { _, _ in persistCalls += 1 }
        )
        XCTAssertEqual(staleRes, .staleIgnored(currentEpoch: "ep-1", currentSeq: 11, receivedSeq: 9))
        XCTAssertEqual(feed.lastSeenSeq, 11)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-10", "evt-11"])
        XCTAssertEqual(persistCalls, 0)

        // Equal seq (seq=11) is also an idempotent no-op
        let equalRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-1",
            syncSeq: 11,
            snapshot: [],
            now: now,
            onCursorPersisted: { _, _ in persistCalls += 1 }
        )
        XCTAssertEqual(equalRes, .staleIgnored(currentEpoch: "ep-1", currentSeq: 11, receivedSeq: 11))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-10", "evt-11"])
        XCTAssertEqual(persistCalls, 0)

        // Headerless REST must NEVER overwrite an established sync epoch
        let headerlessRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: nil,
            syncSeq: nil,
            snapshot: [makeEvent(id: "evt-rogue", cursor: 99, status: .pending)],
            now: now,
            onCursorPersisted: { _, _ in persistCalls += 1 }
        )
        XCTAssertEqual(headerlessRes, .ignoredHeaderlessWhileSynced(currentEpoch: "ep-1", currentSeq: 11))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-10", "evt-11"])
        XCTAssertEqual(persistCalls, 0)

        // Mark evt-decided locally decided so we can verify same-epoch suppression and epoch-change clear
        feed.removeEvent(eventId: "evt-decided")

        // AC4b: Fresher REST snapshot (seq=15) -> atomic REPLACE + advances cursor + publishes snapshot
        var persistedCursor: (String, UInt64)?
        let fresherRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-1",
            syncSeq: 15,
            snapshot: [
                makeEvent(id: "evt-decided", cursor: 14, status: .pending),
                makeEvent(id: "evt-15", cursor: 15, status: .pending)
            ],
            now: now,
            onCursorPersisted: { ep, seq in persistedCursor = (ep, seq) }
        )
        XCTAssertEqual(fresherRes, .applied(syncEpoch: "ep-1", lastSeenSeq: 15))
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 15)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-1", lastSeenSeq: 15))
        XCTAssertEqual(persistedCursor?.0, "ep-1")
        XCTAssertEqual(persistedCursor?.1, 15)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-15"], "Same-epoch REST snapshot must still respect decidedIds")

        // AC4c: REST snapshot with new syncEpoch -> atomic REPLACE + clears decidedIds
        let newEpochRes = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-2",
            syncSeq: 3,
            snapshot: [makeEvent(id: "evt-decided", cursor: 3, status: .pending)],
            now: now,
            onCursorPersisted: { ep, seq in persistedCursor = (ep, seq) }
        )
        XCTAssertEqual(newEpochRes, .applied(syncEpoch: "ep-2", lastSeenSeq: 3))
        XCTAssertEqual(feed.syncEpoch, "ep-2")
        XCTAssertEqual(feed.lastSeenSeq, 3)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-2", lastSeenSeq: 3))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-decided"], "New epoch must clear decidedIds")
        XCTAssertEqual(persistedCursor?.0, "ep-2")
        XCTAssertEqual(persistedCursor?.1, 3)
    }

    /// #441 AC2 + AC4 end-to-end: AppState.refreshPendingEvents converges through LiveFeedState
    /// without the interim isSyncActive block guard, and WS reconnect Hello always reflects the
    /// latest committed (syncEpoch, lastSeenSeq) whether advanced by WS or REST.
    @MainActor
    func testAppStateRefreshPendingEventsConvergesWithActiveSyncWSAndAdvancesReconnectHello() async throws {
        let suiteName = "sentinel.sync.441.e2e.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-441", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let transport = SyncRecordingTransport()
        let stubGate = SyncStubGateClient()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // 1. Connect WS and advance to (ep-1, seq=11) via WS Snapshot + Event
        appState.connectEventFeedIfNeeded()
        transport.opened[0].listener.onOpen(nil)
        let snapJSON = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":10,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-10", seq: 10, status: "pending"))]}"#
        let ev11JSON = #"{"type":"event","epoch":"ep-1","seq":11,"event_id":"evt-11","kind":"created","payload":\#(makeEventJSON(id: "evt-11", seq: 11, status: "pending"))}"#
        transport.opened[0].listener.onMessage(snapJSON)
        transport.opened[0].listener.onMessage(ev11JSON)

        for _ in 0..<40 {
            if appState.wsConnected && appState.liveFeedState.lastSeenSeq == 11 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(appState.wsConnected)
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 11)
        XCTAssertEqual(appState.events.map(\.id), ["evt-10", "evt-11"])

        // 2. While WS is connected, stale REST response (ep-1, seq=9) is a safe no-op
        stubGate.snapshotResponse = EventsSnapshot(
            events: [makeEvent(id: "evt-stale-9", cursor: 9, status: .pending, expiryOffset: 60 * 60 * 24 * 365 * 50)],
            latestCursor: 9,
            instanceId: "inst-1",
            syncEpoch: "ep-1",
            syncSeq: 9,
            oldestRetainedSeq: 1
        )
        let staleRest = await appState.refreshPendingEvents()
        XCTAssertEqual(staleRest, .noData)
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 11)
        XCTAssertEqual(appState.events.map(\.id), ["evt-10", "evt-11"])

        // 3. Disconnect WS; fresher REST response (ep-1, seq=15) replaces cards & advances cursor
        appState.disconnectEventFeed()
        stubGate.snapshotResponse = EventsSnapshot(
            events: [makeEvent(id: "evt-rest-15", cursor: 15, status: .pending, expiryOffset: 60 * 60 * 24 * 365 * 50)],
            latestCursor: 15,
            instanceId: "inst-1",
            syncEpoch: "ep-1",
            syncSeq: 15,
            oldestRetainedSeq: 1
        )
        let fresherRest = await appState.refreshPendingEvents()
        XCTAssertEqual(fresherRest, .newData)
        XCTAssertEqual(appState.liveFeedState.syncEpoch, "ep-1")
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 15)
        XCTAssertEqual(appState.events.map(\.id), ["evt-rest-15"])

        // 4. Reconnect WS -> Hello MUST carry last_seen_seq=15 from LiveFeedState's single authority
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        let reconnectHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(reconnectHello["type"] as? String, "hello")
        XCTAssertEqual(reconnectHello["epoch"] as? String, "ep-1")
        XCTAssertEqual(reconnectHello["last_seen_seq"] as? UInt64, 15)
        appState.disconnectEventFeed()
    }

    /// #428 B4-F1 parity: unknown and superseded wire statuses decode fail-closed (never .pending).
    func testUnknownAndSupersededEventStatusDecodeFailClosed() throws {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let unknownEvt = try decoder.decode(GateEvent.self, from: Data(makeEventJSON(id: "evt-u", seq: 1, status: "future_terminal").utf8))
        XCTAssertEqual(unknownEvt.status, .unknown)
        let supersededEvt = try decoder.decode(GateEvent.self, from: Data(makeEventJSON(id: "evt-s", seq: 2, status: "superseded").utf8))
        XCTAssertEqual(supersededEvt.status, .superseded)

        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-u", cursor: 10, status: .pending)]
            ),
            now: now
        )
        let res = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-1",
                seq: 11,
                eventId: "evt-u",
                kind: .transition,
                payload: unknownEvt
            ),
            now: now
        )
        XCTAssertEqual(res, .eventApplied(seq: 11, eventId: "evt-u", status: .unknown))
        XCTAssertTrue(feed.currentEvents.isEmpty, "Unknown status must remove pending card fail-closed")
    }

    /// Item 9 (AC6 / B2) + #456 Option A: True #420 cold-start boundary / junction test.
    /// Persists PersistedCursorState to UserDefaults via session 1 -> reconstructs a brand-new AppState
    /// from disk -> verifies cold-start Hello forces authoritative Snapshot (epoch: null, last_seen_seq: 0)
    /// while preserving persisted (ep-420, 42) -> authoritative Snapshot restores evt-420 -> feeds N+1 transition -> asserts card removal + Ack(N+1).
    @MainActor
    func testColdStartIssue420BoundaryPersistedCursorReconstructsAppStateHelloAndRemovesCardOnNPlus1() async throws {
        let suiteName = "sentinel.sync.issue420.junction.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-420", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        // Session 1: receives Snapshot at seq N = 42 with pending card evt-420 -> persists (ep-420, 42) to UserDefaults
        let transport1 = SyncRecordingTransport()
        let appState1 = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport1 }
        )
        appState1.connectEventFeedIfNeeded()
        transport1.opened[0].listener.onOpen(nil)
        let snapJSON = #"{"type":"snapshot","epoch":"ep-420","snapshot_seq":42,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-420", seq: 42, status: "pending"))]}"#
        transport1.opened[0].listener.onMessage(snapJSON)

        for _ in 0..<40 {
            if appState1.liveFeedState.lastSeenSeq == 42 && appState1.events.map(\.id) == ["evt-420"] {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState1.events.map(\.id), ["evt-420"])
        XCTAssertEqual(appState1.liveFeedState.syncEpoch, "ep-420")
        XCTAssertEqual(appState1.liveFeedState.lastSeenSeq, 42)
        appState1.disconnectEventFeed()

        // Verify PersistedCursorState was actually persisted to UserDefaults on disk
        let persistedData = try XCTUnwrap(defaults.data(forKey: "sentinel.cursor_state"))
        let persistedObj = try XCTUnwrap(try JSONSerialization.jsonObject(with: persistedData) as? [String: Any])
        XCTAssertEqual(persistedObj["sync_epoch"] as? String, "ep-420")
        XCTAssertEqual(persistedObj["last_seen_seq"] as? UInt64, 42)

        // Session 2 (cold launch): reconstruct brand-new AppState from the same UserDefaults
        let transport2 = SyncRecordingTransport()
        let appState2 = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport2 }
        )
        appState2.connectEventFeedIfNeeded()
        XCTAssertEqual(transport2.opened.count, 1)
        transport2.opened[0].listener.onOpen(nil)

        // Option A (#456): Cold start with persisted (ep-420, 42) and empty deck forces an authoritative Snapshot
        XCTAssertEqual(appState2.liveFeedState.syncEpoch, "ep-420")
        XCTAssertEqual(appState2.liveFeedState.lastSeenSeq, 42)
        XCTAssertTrue(appState2.liveFeedState.needsColdStartSnapshot)
        XCTAssertEqual(transport2.opened[0].handle.sentStrings.count, 1)
        let helloObj = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport2.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(helloObj["type"] as? String, "hello")
        XCTAssertTrue(helloObj["epoch"] is NSNull, "Cold-start Hello with non-zero persisted cursor and empty deck must force Snapshot")
        XCTAssertEqual(helloObj["last_seen_seq"] as? UInt64, 0)

        // Authoritative Snapshot at N=42 restores still-pending card evt-420 and clears cold-start snapshot flag
        let sameSeqSnap = #"{"type":"snapshot","epoch":"ep-420","snapshot_seq":42,"oldest_retained_seq":1,"reason":"requested","pending":[\#(makeEventJSON(id: "evt-420", seq: 42, status: "pending"))]}"#
        transport2.opened[0].listener.onMessage(sameSeqSnap)
        for _ in 0..<40 {
            if appState2.events.map(\.id) == ["evt-420"] && !appState2.liveFeedState.needsColdStartSnapshot { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState2.events.map(\.id), ["evt-420"])
        XCTAssertFalse(appState2.liveFeedState.needsColdStartSnapshot)

        // Feed N+1 (seq 43) transition event -> assert card is removed and Ack(43) is sent
        let transitionJSON = #"{"type":"event","epoch":"ep-420","seq":43,"event_id":"evt-420","kind":"transition","payload":\#(makeEventJSON(id: "evt-420", seq: 43, status: "approved"))}"#
        transport2.opened[0].listener.onMessage(transitionJSON)

        for _ in 0..<40 {
            if appState2.events.isEmpty && appState2.liveFeedState.lastSeenSeq == 43 {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertTrue(appState2.events.isEmpty, "N+1 transition must remove pending card evt-420 after cold-start Hello handoff")
        XCTAssertEqual(appState2.liveFeedState.lastSeenSeq, 43)

        let ackFound = transport2.opened[0].handle.sentStrings.contains { text in
            guard let obj = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else { return false }
            return (obj["type"] as? String) == "ack" && (obj["seq"] as? UInt64) == 43
        }
        XCTAssertTrue(ackFound, "Client must send Ack { seq: 43 } after applying N+1 transition")
        appState2.disconnectEventFeed()
    }

    /// B11-F1 regression: after `ep-old -> ep-new`, a delayed REST snapshot carrying the retired
    /// `ep-old` epoch MUST be ignored (no cursor regression, no tombstone clearing, no card resurrection),
    /// while an authoritative WS `Snapshot` can still recover a legitimate server rollback/restore.
    /// Also verifies `expectedSyncEpochGeneration` fences in-flight REST epoch transitions raced
    /// against a newer committed epoch.
    func testApplyRestSnapshotRejectsRetiredEpochAfterNewerEpochCommit() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // 1. Commit ep-old at seq=100
        let snapOld = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-old",
                snapshotSeq: 100,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-old-1", cursor: 100, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(snapOld, .snapshotApplied(epoch: "ep-old", snapshotSeq: 100))

        // 2. Rotate to ep-new at seq=20
        let snapNew = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-new",
                snapshotSeq: 20,
                oldestRetainedSeq: 1,
                reason: .epochMismatch,
                pending: [
                    makeEvent(id: "evt-new-pending", cursor: 20, status: .pending),
                    makeEvent(id: "evt-new-decided", cursor: 19, status: .pending),
                    makeEvent(id: "evt-new-expired", cursor: 18, status: .pending)
                ]
            ),
            now: now
        )
        XCTAssertEqual(snapNew, .snapshotApplied(epoch: "ep-new", snapshotSeq: 20))

        // Mark one card decided and one card expired in ep-new so tombstones are populated
        feed.removeEvent(eventId: "evt-new-decided")
        _ = feed.applySyncEvent(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            envelope: SyncEventEnvelope(
                epoch: "ep-new",
                seq: 21,
                eventId: "evt-new-expired",
                kind: .transition,
                payload: makeEvent(id: "evt-new-expired", cursor: 21, status: .expired)
            ),
            now: now
        )
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-new-pending"])
        XCTAssertTrue(feed.isKnownExpired(eventId: "evt-new-expired"))
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-new", lastSeenSeq: 21))

        // 3. Delayed REST response from retired ep-old (seq=150) MUST be rejected as staleIgnored
        var persistedCalls = 0
        let restRetired = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-old",
            syncSeq: 150,
            snapshot: [
                makeEvent(id: "evt-new-decided", cursor: 150, status: .pending),
                makeEvent(id: "evt-old-resurrected", cursor: 149, status: .pending)
            ],
            now: now,
            onCursorPersisted: { _, _ in persistedCalls += 1 }
        )
        XCTAssertEqual(
            restRetired,
            .staleIgnored(currentEpoch: "ep-new", currentSeq: 21, receivedSeq: 150),
            "Delayed REST snapshot carrying retired epoch ep-old must be ignored"
        )
        XCTAssertEqual(persistedCalls, 0)
        XCTAssertEqual(feed.syncEpoch, "ep-new")
        XCTAssertEqual(feed.lastSeenSeq, 21)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-new", lastSeenSeq: 21))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-new-pending"])
        XCTAssertTrue(feed.isKnownExpired(eventId: "evt-new-expired"), "Tombstones must NOT be cleared")

        // Verify decided tombstone in ep-new is still intact (same-epoch fresher snapshot still suppresses evt-new-decided)
        let sameEpochCheck = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-new",
            syncSeq: 22,
            snapshot: [
                makeEvent(id: "evt-new-pending", cursor: 22, status: .pending),
                makeEvent(id: "evt-new-decided", cursor: 19, status: .pending)
            ],
            now: now
        )
        XCTAssertEqual(sameEpochCheck, .applied(syncEpoch: "ep-new", lastSeenSeq: 22))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-new-pending"], "Decided card must NOT be resurrected")

        // 4. In-flight REST request generation fencing: a request started before the latest epoch commit
        //    carrying an unseen/older epoch MUST be rejected as staleIgnored.
        let staleGen = feed.syncEpochGeneration &- 1
        let racedRest = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-unseen-raced",
            syncSeq: 99,
            expectedSyncEpochGeneration: staleGen,
            snapshot: [makeEvent(id: "evt-raced", cursor: 99, status: .pending)],
            now: now
        )
        XCTAssertEqual(
            racedRest,
            .staleIgnored(currentEpoch: "ep-new", currentSeq: 22, receivedSeq: 99),
            "In-flight REST epoch transition raced against a newer committed epoch must be ignored"
        )
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-new", lastSeenSeq: 22))

        // 5. Authoritative WS Snapshot MUST still allow a legitimate server rollback/restore to ep-old
        let wsRollback = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-old",
                snapshotSeq: 5,
                oldestRetainedSeq: 1,
                reason: .epochMismatch,
                pending: [makeEvent(id: "evt-restored", cursor: 5, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(wsRollback, .snapshotApplied(epoch: "ep-old", snapshotSeq: 5))
        XCTAssertEqual(feed.syncEpoch, "ep-old")
        XCTAssertEqual(feed.lastSeenSeq, 5)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-old", lastSeenSeq: 5))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-restored"])

        // Now ep-new is retired, so a late REST snapshot for ep-new is rejected
        let lateEpNewRest = feed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-new",
            syncSeq: 25,
            snapshot: [makeEvent(id: "evt-late-new", cursor: 25, status: .pending)],
            now: now
        )
        XCTAssertEqual(
            lateEpNewRest,
            .staleIgnored(currentEpoch: "ep-old", currentSeq: 5, receivedSeq: 25)
        )
    }

    /// B11-F2 / B5-F1 regression: forced-snapshot intent (`_forceSnapshotNextOpen`) MUST survive
    /// a failed `Hello` send AND a disconnect before an authoritative `Snapshot` commits, and
    /// MUST clear only once `confirmSnapshotReceived()` confirms the authoritative `Snapshot`.
    func testForcedSnapshotIntentSurvivesFailedHelloSend() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 11)

        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        // Initial connect + arm forced snapshot resync
        socket.connect()
        socket.requestSyncResync(forceSnapshot: true)
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)

        // 1. First forced Hello send fails with transport error
        transport.opened[1].handle.nextSendError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ECONNRESET),
            userInfo: [NSLocalizedDescriptionKey: "Hello write failed"]
        )
        transport.opened[1].listener.onOpen(nil)
        let helloFailedAttempt = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(helloFailedAttempt["epoch"] is NSNull)
        XCTAssertEqual(helloFailedAttempt["last_seen_seq"] as? UInt64, 0)

        // 2. Socket closes and reconnects -> next open MUST STILL send Hello(epoch: nil, last_seen_seq: 0)
        transport.opened[1].listener.onClosed(1006, "write error")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onOpen(nil)

        let helloRetryAfterSendFailure = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[2].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(
            helloRetryAfterSendFailure["epoch"] is NSNull,
            "Forced-snapshot intent must survive failed Hello send"
        )
        XCTAssertEqual(helloRetryAfterSendFailure["last_seen_seq"] as? UInt64, 0)

        // 3. Socket drops again BEFORE any authoritative Snapshot commits -> next open STILL forces snapshot
        transport.opened[2].listener.onClosed(1006, "dropped before snapshot")
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 4)
        transport.opened[3].listener.onOpen(nil)

        let helloRetryBeforeSnapshot = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[3].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(
            helloRetryBeforeSnapshot["epoch"] is NSNull,
            "Forced-snapshot intent must remain armed until authoritative Snapshot commits"
        )
        XCTAssertEqual(helloRetryBeforeSnapshot["last_seen_seq"] as? UInt64, 0)

        // 4. Authoritative Snapshot commits -> confirmSnapshotReceived() clears forced-snapshot intent
        socket.confirmSnapshotReceived()
        transport.opened[3].listener.onClosed(1006, "normal drop after snapshot")
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 5)
        transport.opened[4].listener.onOpen(nil)

        let helloAfterSnapshotCommit = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[4].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(helloAfterSnapshotCommit["epoch"] as? String, "ep-1")
        XCTAssertEqual(helloAfterSnapshotCommit["last_seen_seq"] as? UInt64, 11)

        socket.disconnect()
    }

    /// #456 Option A regression (1): Cold start with persisted (epoch, seq > 0) and empty deck
    /// sends forced-snapshot Hello -> authoritative Snapshot restores still-pending card at seq <= lastSeenSeq
    /// and omits already-resolved card (#420 zero resurrection) -> subsequent warm reconnect sends normal delta Hello.
    @MainActor
    func testColdStartRehydrationRestoresPendingOmitsResolvedAndWarmReconnectUsesDelta() async throws {
        let suiteName = "sentinel.sync.issue456.rehydrate.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-456", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        // Session 1: receives Snapshot(ep-456, 42) with two pending cards -> persists (ep-456, 42)
        let transport1 = SyncRecordingTransport()
        let appState1 = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport1 }
        )
        appState1.connectEventFeedIfNeeded()
        transport1.opened[0].listener.onOpen(nil)
        let initialSnap = #"{"type":"snapshot","epoch":"ep-456","snapshot_seq":42,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-still-pending", seq: 40, status: "pending")),\#(makeEventJSON(id: "evt-resolved-offline", seq: 41, status: "pending"))]}"#
        transport1.opened[0].listener.onMessage(initialSnap)

        for _ in 0..<40 {
            if appState1.liveFeedState.lastSeenSeq == 42 && appState1.events.count == 2 {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(Set(appState1.events.map(\.id)), ["evt-still-pending", "evt-resolved-offline"])
        appState1.disconnectEventFeed()

        // Session 2 (cold launch): empty in-memory deck + persisted (ep-456, 42)
        let transport2 = SyncRecordingTransport()
        let appState2 = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport2 }
        )
        appState2.connectEventFeedIfNeeded()
        XCTAssertEqual(transport2.opened.count, 1)
        transport2.opened[0].listener.onOpen(nil)

        // 1. Initial cold-start Hello MUST force snapshot (epoch: null, last_seen_seq: 0)
        let coldHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport2.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(coldHello["type"] as? String, "hello")
        XCTAssertTrue(coldHello["epoch"] is NSNull)
        XCTAssertEqual(coldHello["last_seen_seq"] as? UInt64, 0)
        XCTAssertTrue(appState2.liveFeedState.needsColdStartSnapshot)

        // 2. Server replies with authoritative Snapshot at seq 43:
        //    evt-still-pending (seq 40 <= lastSeenSeq 42) is included; evt-resolved-offline is omitted.
        let rehydrateSnap = #"{"type":"snapshot","epoch":"ep-456","snapshot_seq":43,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-still-pending", seq: 40, status: "pending"))]}"#
        transport2.opened[0].listener.onMessage(rehydrateSnap)

        for _ in 0..<40 {
            if appState2.events.map(\.id) == ["evt-still-pending"] && appState2.liveFeedState.lastSeenSeq == 43 {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState2.events.map(\.id), ["evt-still-pending"], "Still-pending card at seq <= lastSeenSeq must be restored")
        XCTAssertFalse(appState2.events.contains(where: { $0.id == "evt-resolved-offline" }), "Resolved card must remain absent (#420)")
        XCTAssertFalse(appState2.liveFeedState.needsColdStartSnapshot)

        // 3. Subsequent warm reconnect (disconnect + reconnect on same AppState) MUST send normal delta Hello(ep-456, 43)
        appState2.disconnectEventFeed()
        appState2.connectEventFeedIfNeeded()
        XCTAssertEqual(transport2.opened.count, 2)
        transport2.opened[1].listener.onOpen(nil)

        let warmHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport2.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(warmHello["type"] as? String, "hello")
        XCTAssertEqual(warmHello["epoch"] as? String, "ep-456")
        XCTAssertEqual(warmHello["last_seen_seq"] as? UInt64, 43)

        appState2.disconnectEventFeed()
    }

    /// #456 Option A regression (2): Cold start with fresh install (no persisted cursor) or
    /// persisted last_seen_seq == 0 preserves normal initial Hello behavior (does NOT arm forced snapshot).
    @MainActor
    func testColdStartWithZeroPersistedSeqPreservesNormalInitialHello() async throws {
        // Case A: Fresh install (no persisted cursor)
        let freshSuite = "sentinel.sync.issue456.fresh.\(UUID().uuidString)"
        let freshDefaults = UserDefaults(suiteName: freshSuite)!
        defer { freshDefaults.removePersistentDomain(forName: freshSuite) }

        freshDefaults.set(endpoint, forKey: "sentinel.endpoint")
        freshDefaults.set("dev-fresh", forKey: "sentinel.paired_device_id")
        freshDefaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        freshDefaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let freshTransport = SyncRecordingTransport()
        let freshAppState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: freshDefaults,
            wsTransportFactory: { freshTransport }
        )
        freshAppState.connectEventFeedIfNeeded()
        XCTAssertFalse(freshAppState.liveFeedState.needsColdStartSnapshot)
        freshTransport.opened[0].listener.onOpen(nil)

        let freshHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(freshTransport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(freshHello["type"] as? String, "hello")
        XCTAssertTrue(freshHello["epoch"] is NSNull)
        XCTAssertEqual(freshHello["last_seen_seq"] as? UInt64, 0)
        freshAppState.disconnectEventFeed()

        // Case B: Persisted cursor with sync_epoch present but last_seen_seq == 0
        let zeroSuite = "sentinel.sync.issue456.zeroseq.\(UUID().uuidString)"
        let zeroDefaults = UserDefaults(suiteName: zeroSuite)!
        defer { zeroDefaults.removePersistentDomain(forName: zeroSuite) }

        zeroDefaults.set(endpoint, forKey: "sentinel.endpoint")
        zeroDefaults.set("dev-zero", forKey: "sentinel.paired_device_id")
        zeroDefaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        zeroDefaults.set("key-sync-01", forKey: "sentinel.paired_key_id")
        let persistedZeroJSON: [String: Any] = [
            "endpoint": endpoint,
            "last_cursor": 0,
            "sync_epoch": "ep-zero",
            "last_seen_seq": 0
        ]
        zeroDefaults.set(try JSONSerialization.data(withJSONObject: persistedZeroJSON), forKey: "sentinel.cursor_state")

        let zeroTransport = SyncRecordingTransport()
        let zeroAppState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: zeroDefaults,
            wsTransportFactory: { zeroTransport }
        )
        zeroAppState.connectEventFeedIfNeeded()
        XCTAssertFalse(zeroAppState.liveFeedState.needsColdStartSnapshot)
        zeroTransport.opened[0].listener.onOpen(nil)

        let zeroHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(zeroTransport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(zeroHello["type"] as? String, "hello")
        XCTAssertEqual(zeroHello["epoch"] as? String, "ep-zero", "Persisted seq == 0 must preserve normal initial Hello without forcing snapshot")
        XCTAssertEqual(zeroHello["last_seen_seq"] as? UInt64, 0)
        zeroAppState.disconnectEventFeed()
    }

    /// #456 Option A regression (3): Cold-start forced-snapshot intent MUST survive a failed initial
    /// Hello send and a disconnect before the first authoritative Snapshot commits, clearing only
    /// once confirmSnapshotReceived() confirms the authoritative Snapshot.
    func testColdStartForcedSnapshotSurvivesFailedHelloSendAndDisconnectBeforeSnapshot() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-456-retry", initialLastSeenSeq: 17)
        XCTAssertTrue(feed.needsColdStartSnapshot)
        XCTAssertTrue(feed.currentEvents.isEmpty)

        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialForceSnapshot: feed.needsColdStartSnapshot && feed.currentEvents.isEmpty,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)

        // 1. Initial cold-start Hello send fails with transport error
        transport.opened[0].handle.nextSendError = NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ECONNRESET),
            userInfo: [NSLocalizedDescriptionKey: "Cold-start Hello write failed"]
        )
        transport.opened[0].listener.onOpen(nil)
        let firstHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(firstHello["epoch"] is NSNull)
        XCTAssertEqual(firstHello["last_seen_seq"] as? UInt64, 0)

        // 2. Socket closes and reconnects -> next Hello MUST STILL force snapshot
        transport.opened[0].listener.onClosed(1006, "write error")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)

        let retryHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(retryHello["epoch"] is NSNull, "Cold-start forced snapshot must survive failed Hello send")
        XCTAssertEqual(retryHello["last_seen_seq"] as? UInt64, 0)

        // 3. Socket disconnects before authoritative Snapshot commits -> next Hello STILL forces snapshot
        transport.opened[1].listener.onClosed(1006, "dropped before snapshot")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onOpen(nil)

        let retryBeforeSnapHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[2].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(retryBeforeSnapHello["epoch"] is NSNull, "Cold-start forced snapshot must survive disconnect before Snapshot")
        XCTAssertEqual(retryBeforeSnapHello["last_seen_seq"] as? UInt64, 0)

        // 4. Authoritative Snapshot commits -> clears both LiveFeedState and EventFeedSocket forced-snapshot state
        let applyResult = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-456-retry",
                snapshotSeq: 17,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-retry", cursor: 17, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(applyResult, .snapshotApplied(epoch: "ep-456-retry", snapshotSeq: 17))
        XCTAssertFalse(feed.needsColdStartSnapshot)
        socket.confirmSnapshotReceived()

        // 5. Subsequent warm reconnect sends normal delta Hello(ep-456-retry, 17)
        transport.opened[2].listener.onClosed(1006, "warm reconnect after snapshot")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 4)
        transport.opened[3].listener.onOpen(nil)

        let warmDeltaHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[3].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(warmDeltaHello["epoch"] as? String, "ep-456-retry")
        XCTAssertEqual(warmDeltaHello["last_seen_seq"] as? UInt64, 17)

        socket.disconnect()
    }

    /// B11-F1 regression: When the initial forced `Hello(epoch: nil, last_seen_seq: 0)` send
    /// completes with an error while the socket stays open and pings succeed (WITHOUT manually
    /// injecting `onClosed` or `onFailure`), `EventFeedSocket` MUST cancel/retire the handle,
    /// transition connection state to disconnected, and schedule a reconnect that sends forced
    /// `Hello(epoch: nil, last_seen_seq: 0)`.
    func testHelloSendFailureRetiresSocketAndSchedulesReconnectWithoutCloseCallback() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-b11-f1", initialLastSeenSeq: 42)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        let transport = SyncRecordingTransport()
        struct ScheduledEntry {
            let delay: TimeInterval
            let item: DispatchWorkItem
            let work: () -> Void
        }
        var scheduled: [ScheduledEntry] = []
        var stateChanges: [Bool] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialForceSnapshot: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 10,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            onStateChange: { connected in stateChanges.append(connected) },
            reconnectDelay: { _ in 1.0 },
            scheduleWork: { delay, work in
                let item = DispatchWorkItem(block: work)
                scheduled.append(ScheduledEntry(delay: delay, item: item, work: work))
                return item
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        let firstHandle = transport.opened[0].handle
        firstHandle.deferNextSendCompletion = true

        // Open socket: schedules ping (10s) and sends forced Hello(epoch: nil, last_seen_seq: 0).
        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(stateChanges, [true])
        XCTAssertEqual(firstHandle.sentStrings.count, 1)
        XCTAssertEqual(firstHandle.pendingSendCompletions.count, 1)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, 10)

        let firstHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(firstHandle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(firstHello["epoch"] is NSNull)
        XCTAssertEqual(firstHello["last_seen_seq"] as? UInt64, 0)

        // Ping succeeds while socket remains open and pre-Hello.
        let pingEntry1 = scheduled.removeFirst()
        pingEntry1.work()
        XCTAssertEqual(firstHandle.pingCount, 1)
        XCTAssertEqual(scheduled.count, 1)
        XCTAssertEqual(scheduled[0].delay, 10)
        let activePingItem = scheduled[0].item

        // Now Hello send fails — NO onClosed or onFailure injected.
        let sendCompletion = firstHandle.pendingSendCompletions.removeFirst()
        sendCompletion(NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ECONNRESET),
            userInfo: [NSLocalizedDescriptionKey: "Hello write failed while pings succeed"]
        ))

        XCTAssertTrue(firstHandle.cancelled, "Failed Hello send must cancel/retire the active socket handle")
        XCTAssertTrue(activePingItem.isCancelled, "Retiring the failed generation must cancel its ping timer")
        XCTAssertEqual(stateChanges, [true, false], "Failed Hello send must transition connection state to disconnected")

        let reconnectEntries = scheduled.filter { $0.delay == 1.0 }
        XCTAssertEqual(reconnectEntries.count, 1, "Failed Hello send must schedule a reconnect without waiting for onClosed")

        // Late onClosed from the retired generation must be ignored (no duplicate reconnect).
        transport.opened[0].listener.onClosed(1006, "late close after retirement")
        XCTAssertEqual(scheduled.filter { $0.delay == 1.0 }.count, 1)

        // Execute scheduled reconnect -> new socket opens and sends forced Hello(epoch: nil, last_seen_seq: 0).
        reconnectEntries[0].work()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)

        let retryHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(retryHello["type"] as? String, "hello")
        XCTAssertTrue(retryHello["epoch"] is NSNull, "Reconnect after failed Hello write must still force snapshot")
        XCTAssertEqual(retryHello["last_seen_seq"] as? UInt64, 0)

        socket.disconnect()
    }

    /// B11-F2 regression: A late `Hello` write-error completion firing AFTER an authoritative
    /// `Snapshot` has already committed via `confirmSnapshotReceived()` MUST NOT resurrect
    /// forced-snapshot intent (`Hello(epoch: nil, last_seen_seq: 0)`) or tear down the synced
    /// generation. The next warm reconnect MUST send delta `Hello(epoch, snapshotSeq)`.
    func testLateHelloWriteErrorAfterSnapshotCommitDoesNotResurrectForcedSnapshot() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-b11-f2", initialLastSeenSeq: 42)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialForceSnapshot: true,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        let handle0 = transport.opened[0].handle
        handle0.deferNextSendCompletion = true

        // 1. Open and capture the forced Hello(epoch: nil, last_seen_seq: 0) send completion.
        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(handle0.pendingSendCompletions.count, 1)
        let capturedCompletion = handle0.pendingSendCompletions.removeFirst()

        let initialHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(handle0.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(initialHello["epoch"] is NSNull)
        XCTAssertEqual(initialHello["last_seen_seq"] as? UInt64, 0)

        // 2. Server received Hello and delivered authoritative Snapshot -> commit + confirmSnapshotReceived().
        let snapResult = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-b11-f2",
                snapshotSeq: 43,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-b11-f2", cursor: 43, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(snapResult, .snapshotApplied(epoch: "ep-b11-f2", snapshotSeq: 43))
        XCTAssertFalse(feed.needsColdStartSnapshot)
        socket.confirmSnapshotReceived()

        // 3. Fire the captured Hello send completion late with an error.
        // B11 R2-F1: Current-generation Hello write errors always retire/reconnect the socket,
        // while `_snapshotCommitRevision` prevents resurrecting forced-snapshot intent (B11-F2).
        capturedCompletion(NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ECONNRESET),
            userInfo: [NSLocalizedDescriptionKey: "Late write completion error"]
        ))
        XCTAssertTrue(handle0.cancelled, "Current-generation Hello write error must retire the failed handle")
        XCTAssertEqual(scheduledWorks.count, 1, "Current-generation Hello write error must schedule reconnect")

        // 4. Reconnect MUST send delta Hello("ep-b11-f2", 43), NOT forced Hello(nil, 0).
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)

        let nextHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(nextHello["type"] as? String, "hello")
        XCTAssertEqual(nextHello["epoch"] as? String, "ep-b11-f2", "Late error must not resurrect forced snapshot")
        XCTAssertEqual(nextHello["last_seen_seq"] as? UInt64, 43)

        socket.disconnect()
    }

    /// B11-F3 regression: Single contract — when `AppState.refreshPendingEvents()` commits an
    /// authoritative sync-header REST snapshot (`syncSeq = 43` over seeded `(ep, 42)`), it clears
    /// BOTH `LiveFeedState.needsColdStartSnapshot` AND `eventSocket.confirmSnapshotReceived()`.
    /// Both a same-socket reconnect and a freshly recreated socket MUST send identical delta
    /// `Hello(epoch: "ep-b11-f3", last_seen_seq: 43)`.
    @MainActor
    func testRestSnapshotCommitClearsForcedIntentForBothExistingAndRecreatedSockets() async throws {
        let suiteName = "sentinel.sync.b11f3.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-b11f3", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        // Session 1: persist (ep-b11-f3, 42) via an authoritative Snapshot, then tear down.
        let seedTransport = SyncRecordingTransport()
        let seedAppState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { seedTransport }
        )
        seedAppState.connectEventFeedIfNeeded()
        seedTransport.opened[0].listener.onOpen(nil)
        seedTransport.opened[0].listener.onMessage(
            #"{"type":"snapshot","epoch":"ep-b11-f3","snapshot_seq":42,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        )
        for _ in 0..<40 {
            if seedAppState.liveFeedState.lastSeenSeq == 42 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(seedAppState.liveFeedState.lastSeenSeq, 42)
        seedAppState.disconnectEventFeed()

        let stubGate = SyncStubGateClient()
        stubGate.snapshotResponse = EventsSnapshot(
            events: [makeEvent(id: "evt-rest-43", cursor: 43, status: .pending)],
            latestCursor: 43,
            instanceId: "inst-f3",
            syncEpoch: "ep-b11-f3",
            syncSeq: 43,
            oldestRetainedSeq: 1
        )
        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        appState.nowProvider = { self.now }

        // Connect WS first so an existing EventFeedSocket is armed with initialForceSnapshot = true.
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)

        // REST snapshot lands first with syncSeq = 43.
        _ = await appState.refreshPendingEvents()
        XCTAssertFalse(appState.liveFeedState.needsColdStartSnapshot)
        XCTAssertEqual(appState.liveFeedState.syncEpoch, "ep-b11-f3")
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 43)
        XCTAssertEqual(appState.events.map(\.id), ["evt-rest-43"])

        // 1. Same-socket reconnect (existing EventFeedSocket instance reconnects after close).
        transport.opened[0].listener.onClosed(1006, "same-socket reconnect after REST snapshot")
        for _ in 0..<40 {
            if transport.opened.count >= 2 { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(transport.opened.count, 2, "Existing socket must schedule and open a reconnect")
        transport.opened[1].listener.onOpen(nil)

        let sameSocketHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(sameSocketHello["type"] as? String, "hello")
        XCTAssertEqual(sameSocketHello["epoch"] as? String, "ep-b11-f3")
        XCTAssertEqual(sameSocketHello["last_seen_seq"] as? UInt64, 43)

        // 2. Freshly recreated socket (disconnectEventFeed + connectEventFeedIfNeeded).
        appState.disconnectEventFeed()
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onOpen(nil)

        let recreatedSocketHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[2].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(recreatedSocketHello["type"] as? String, "hello")
        XCTAssertEqual(recreatedSocketHello["epoch"] as? String, "ep-b11-f3")
        XCTAssertEqual(recreatedSocketHello["last_seen_seq"] as? UInt64, 43)

        appState.disconnectEventFeed()
    }

    /// B4(a) regression: Full AppState-layer 4-stage lifecycle:
    /// 1. Cold start with persisted `(ep-b4, 42)` and empty deck -> Hello #1 is forced `(nil, 0)`
    /// 2. Disconnect before any Snapshot lands -> reconnect with a NEW socket -> Hello #2 is STILL forced `(nil, 0)`
    /// 3. Authoritative Snapshot lands (`snapshot_seq = 43`) -> disconnect & reconnect -> Hello #3 is delta `("ep-b4", 43)`
    /// 4. Live event advances cursor to `44` -> another reconnect -> Hello #4 is delta `("ep-b4", 44)`
    @MainActor
    func testAppStateColdStartFourStageReconnectAndDeltaLifecycle() async throws {
        let suiteName = "sentinel.sync.b4a.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-b4a", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        // Session 1: persist (ep-b4, 42) via an authoritative Snapshot, then tear down.
        let seedTransport = SyncRecordingTransport()
        let seedAppState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { seedTransport }
        )
        seedAppState.connectEventFeedIfNeeded()
        seedTransport.opened[0].listener.onOpen(nil)
        seedTransport.opened[0].listener.onMessage(
            #"{"type":"snapshot","epoch":"ep-b4","snapshot_seq":42,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        )
        for _ in 0..<40 {
            if seedAppState.liveFeedState.lastSeenSeq == 42 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(seedAppState.liveFeedState.lastSeenSeq, 42)
        seedAppState.disconnectEventFeed()

        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )

        // Stage 1: Cold start -> Hello #1 MUST be forced Hello(epoch: nil, last_seen_seq: 0).
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)
        XCTAssertTrue(appState.liveFeedState.currentEvents.isEmpty)
        transport.opened[0].listener.onOpen(nil)

        let hello1 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello1["type"] as? String, "hello")
        XCTAssertTrue(hello1["epoch"] is NSNull)
        XCTAssertEqual(hello1["last_seen_seq"] as? UInt64, 0)

        // Stage 2: Disconnect BEFORE any Snapshot lands -> reconnect with a NEW EventFeedSocket ->
        // Hello #2 MUST STILL be forced Hello(epoch: nil, last_seen_seq: 0).
        appState.disconnectEventFeed()
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 2)
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)
        transport.opened[1].listener.onOpen(nil)

        let hello2 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello2["type"] as? String, "hello")
        XCTAssertTrue(hello2["epoch"] is NSNull, "New socket before Snapshot must still send forced Hello(nil, 0)")
        XCTAssertEqual(hello2["last_seen_seq"] as? UInt64, 0)

        // Authoritative Snapshot lands on socket #2 (snapshot_seq = 43).
        let snapJSON = #"{"type":"snapshot","epoch":"ep-b4","snapshot_seq":43,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-b4-40", seq: 40, status: "pending"))]}"#
        transport.opened[1].listener.onMessage(snapJSON)

        for _ in 0..<40 {
            if appState.liveFeedState.lastSeenSeq == 43 && !appState.liveFeedState.needsColdStartSnapshot {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertFalse(appState.liveFeedState.needsColdStartSnapshot)
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 43)
        XCTAssertEqual(appState.events.map(\.id), ["evt-b4-40"])

        // Stage 3: Disconnect & reconnect -> Hello #3 MUST be delta Hello("ep-b4", 43).
        appState.disconnectEventFeed()
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onOpen(nil)

        let hello3 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[2].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello3["type"] as? String, "hello")
        XCTAssertEqual(hello3["epoch"] as? String, "ep-b4")
        XCTAssertEqual(hello3["last_seen_seq"] as? UInt64, 43)

        // Deliver a live event advancing cursor to 44.
        let event44JSON = #"{"type":"event","epoch":"ep-b4","seq":44,"event_id":"evt-b4-44","kind":"created","payload":\#(makeEventJSON(id: "evt-b4-44", seq: 44, status: "pending"))}"#
        transport.opened[2].listener.onMessage(event44JSON)

        for _ in 0..<40 {
            if appState.liveFeedState.lastSeenSeq == 44 {
                break
            }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 44)

        // Stage 4: Another reconnect -> Hello #4 MUST be delta Hello("ep-b4", 44).
        appState.disconnectEventFeed()
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 4)
        transport.opened[3].listener.onOpen(nil)

        let hello4 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[3].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello4["type"] as? String, "hello")
        XCTAssertEqual(hello4["epoch"] as? String, "ep-b4")
        XCTAssertEqual(hello4["last_seen_seq"] as? UInt64, 44)

        appState.disconnectEventFeed()
    }

    /// B4(b) regression: Direct state-level assertions for both branches of `LiveFeedState.reset(...)`:
    /// - `seq == 0` (or `nil` epoch) disarms `needsColdStartSnapshot` (`false`)
    /// - `seq > 0` with non-nil epoch re-arms `needsColdStartSnapshot` (`true`) with empty deck
    func testLiveFeedStateResetColdStartSnapshotFlagBranches() {
        let feed = LiveFeedState()

        // Arm via non-nil epoch + seq > 0.
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-a", initialLastSeenSeq: 12)
        XCTAssertTrue(feed.needsColdStartSnapshot)
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Branch 1: Armed state + seq == 0 reset -> disarms needsColdStartSnapshot.
        feed.reset(endpoint: endpoint, epoch: 2, initialSyncEpoch: "ep-a", initialLastSeenSeq: 0)
        XCTAssertFalse(feed.needsColdStartSnapshot)
        XCTAssertEqual(feed.lastSeenSeq, 0)
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Nil epoch with non-zero seq coerces lastSeenSeq to 0 -> also disarmed.
        feed.reset(endpoint: endpoint, epoch: 3, initialSyncEpoch: nil, initialLastSeenSeq: 9)
        XCTAssertFalse(feed.needsColdStartSnapshot)
        XCTAssertEqual(feed.lastSeenSeq, 0)
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Populate deck via Snapshot (clears needsColdStartSnapshot, deck non-empty).
        let snapResult = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 3,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-a",
                snapshotSeq: 15,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-deck", cursor: 15, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(snapResult, .snapshotApplied(epoch: "ep-a", snapshotSeq: 15))
        XCTAssertFalse(feed.needsColdStartSnapshot)
        XCTAssertEqual(feed.currentEvents.count, 1)

        // Branch 2: seq > 0 with non-nil epoch -> re-arms needsColdStartSnapshot and empties deck.
        feed.reset(endpoint: endpoint, epoch: 4, initialSyncEpoch: "ep-b", initialLastSeenSeq: 25)
        XCTAssertTrue(feed.needsColdStartSnapshot)
        XCTAssertEqual(feed.syncEpoch, "ep-b")
        XCTAssertEqual(feed.lastSeenSeq, 25)
        XCTAssertTrue(feed.currentEvents.isEmpty)
    }

    /// B11 R2-F1 regression: Composition between concurrent REST `confirmSnapshotReceived()` and
    /// delayed forced-`Hello` write error.
    /// Seed `(ep, 42)` -> forced `Hello(nil, 0)` with deferred send completion -> `refreshPendingEvents()`
    /// applies REST snapshot `(ep, 43)` (bumping `_snapshotCommitRevision` and clearing forced intent) ->
    /// fire deferred completion with error while socket stays open and pings succeed -> handle MUST still
    /// be retired, reconnect MUST be scheduled, and the retry MUST send delta `Hello("ep-b11-r2-f1", 43)`.
    @MainActor
    func testRestSnapshotCommitDuringPendingForcedHelloStillRetiresSocketAndRetriesWithDeltaHello() async throws {
        let suiteName = "sentinel.sync.b11r2f1.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-b11-r2-f1", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        // Seed persisted sync cursor ("ep-b11-r2-f1", 42) via an initial AppState session.
        let seedTransport = SyncRecordingTransport()
        let seedAppState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { seedTransport }
        )
        seedAppState.connectEventFeedIfNeeded()
        seedTransport.opened[0].listener.onOpen(nil)
        seedTransport.opened[0].listener.onMessage(
            #"{"type":"snapshot","epoch":"ep-b11-r2-f1","snapshot_seq":42,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        )
        for _ in 0..<40 {
            if seedAppState.liveFeedState.lastSeenSeq == 42 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(seedAppState.liveFeedState.lastSeenSeq, 42)
        seedAppState.disconnectEventFeed()

        // Cold-start AppState with REST returning snapshot (ep-b11-r2-f1, 43).
        let stubGate = SyncStubGateClient()
        stubGate.snapshotResponse = EventsSnapshot(
            events: [makeEvent(id: "evt-r2f1-43", cursor: 43, status: .pending)],
            latestCursor: 43,
            instanceId: "inst-r2f1",
            syncEpoch: "ep-b11-r2-f1",
            syncSeq: 43,
            oldestRetainedSeq: 1
        )
        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: stubGate,
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.nowProvider = { self.now }

        // 1. Connect WS -> defer forced Hello(nil, 0) send completion.
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        let handle0 = transport.opened[0].handle
        handle0.deferNextSendCompletion = true

        transport.opened[0].listener.onOpen(nil)
        XCTAssertEqual(handle0.sentStrings.count, 1)
        XCTAssertEqual(handle0.pendingSendCompletions.count, 1)
        let firstHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(handle0.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(firstHello["epoch"] is NSNull)
        XCTAssertEqual(firstHello["last_seen_seq"] as? UInt64, 0)

        // 2. Concurrent REST refresh commits snapshot (ep-b11-r2-f1, 43) and calls confirmSnapshotReceived().
        _ = await appState.refreshPendingEvents()
        XCTAssertFalse(appState.liveFeedState.needsColdStartSnapshot)
        XCTAssertEqual(appState.liveFeedState.syncEpoch, "ep-b11-r2-f1")
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 43)
        XCTAssertEqual(appState.events.map(\.id), ["evt-r2f1-43"])

        // 3. Fire the deferred Hello completion with an error while socket stays open & pings succeed
        // (NO onClosed or onFailure injected).
        let deferredCompletion = handle0.pendingSendCompletions.removeFirst()
        deferredCompletion(NSError(
            domain: NSPOSIXErrorDomain,
            code: Int(ECONNRESET),
            userInfo: [NSLocalizedDescriptionKey: "Deferred Hello write failed after REST snapshot"]
        ))

        XCTAssertTrue(
            handle0.cancelled,
            "B11 R2-F1: Failed Hello write MUST retire the pre-Hello WS handle even after REST confirmSnapshotReceived()"
        )

        // 4. Reconnect MUST be scheduled automatically and open socket #2.
        for _ in 0..<60 {
            if transport.opened.count >= 2 { break }
            try? await Task.sleep(nanoseconds: 50_000_000)
        }
        XCTAssertEqual(transport.opened.count, 2, "B11 R2-F1: Reconnect must be scheduled after retiring failed handle")

        // 5. Retry on socket #2 MUST send delta Hello("ep-b11-r2-f1", 43) — preserving B11-F2.
        transport.opened[1].listener.onOpen(nil)
        let retryHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(retryHello["type"] as? String, "hello")
        XCTAssertEqual(retryHello["epoch"] as? String, "ep-b11-r2-f1")
        XCTAssertEqual(retryHello["last_seen_seq"] as? UInt64, 43)

        appState.disconnectEventFeed()
    }

    /// B2-F1 regression: Repeated `Hello` send failures across reconnects MUST advance exponential
    /// backoff (`1s -> 2s -> 4s`) via `consecutiveSyncResyncs` (NOT reset to step 0 on every `handleOpen`)
    /// and trip the sync resync circuit breaker (`onReconnectExhausted`), for both forced and warm Hellos.
    func testRepeatedHelloSendFailuresAdvanceBackoffAndTripCircuitBreaker() throws {
        for initialForceSnapshot in [true, false] {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-b2-f1", initialLastSeenSeq: 10)

            let transport = SyncRecordingTransport()
            var recordedDelays: [TimeInterval] = []
            var scheduledWorks: [() -> Void] = []
            var exhaustedCount = 0

            let socket = EventFeedSocket(
                feedTransport: transport,
                baseUrl: endpoint,
                useSyncProtocol: true,
                initialForceSnapshot: initialForceSnapshot,
                helloProvider: { feed.syncCursorSnapshot.helloMessage },
                pingInterval: 0,
                onEvent: { _ in },
                onResyncRequested: { _ in },
                maxSyncResyncAttempts: 3,
                lowFrequencyRetryInterval: nil,
                onReconnectExhausted: { exhaustedCount += 1 },
                scheduleWork: { delay, work in
                    recordedDelays.append(delay)
                    scheduledWorks.append(work)
                    return DispatchWorkItem {}
                }
            )

            socket.connect()
            XCTAssertEqual(transport.opened.count, 1)

            // Attempts 0, 1, 2 fail on Hello write -> backoff MUST advance [1.0, 2.0, 4.0].
            for attempt in 0..<3 {
                let opened = transport.opened[attempt]
                opened.handle.nextSendError = NSError(
                    domain: NSPOSIXErrorDomain,
                    code: Int(ECONNRESET),
                    userInfo: [NSLocalizedDescriptionKey: "Persistent Hello write failure #\(attempt)"]
                )
                opened.listener.onOpen(nil)
                XCTAssertTrue(opened.handle.cancelled, "Failed Hello write must retire handle on attempt \(attempt)")
                XCTAssertEqual(exhaustedCount, 0)
                XCTAssertEqual(scheduledWorks.count, 1)
                scheduledWorks.removeFirst()()
                XCTAssertEqual(transport.opened.count, attempt + 2)
            }

            XCTAssertEqual(
                recordedDelays,
                [1.0, 2.0, 4.0],
                "Repeated Hello write failures (forceSnapshot=\(initialForceSnapshot)) must advance exponential backoff"
            )
            XCTAssertEqual(exhaustedCount, 0)

            // 4th consecutive Hello write failure without progress trips the circuit breaker.
            let finalOpened = transport.opened[3]
            finalOpened.handle.nextSendError = NSError(
                domain: NSPOSIXErrorDomain,
                code: Int(ECONNRESET),
                userInfo: [NSLocalizedDescriptionKey: "Persistent Hello write failure #3"]
            )
            finalOpened.listener.onOpen(nil)
            XCTAssertTrue(finalOpened.handle.cancelled)
            XCTAssertEqual(
                exhaustedCount,
                1,
                "Repeated Hello write failures (forceSnapshot=\(initialForceSnapshot)) must trip circuit breaker"
            )
            XCTAssertTrue(scheduledWorks.isEmpty, "Tripped circuit breaker must not schedule rapid reconnect")

            socket.disconnect()
        }
    }

    /// B2-F2 regression: `needsColdStartSnapshot` MUST be cleared on ANY accepted sync progress
    /// (`applySyncEvent`, `applySyncReplayComplete`, and `applyRestSnapshot` including nil-epoch legacy REST),
    /// so a warm reconnect after delta progress empties the deck still sends delta `Hello(ep, seq)`.
    @MainActor
    func testAcceptedSyncProgressClearsColdStartFlagSoWarmReconnectAfterDeckEmptiesUsesDeltaHello() async throws {
        // Part A: AppState end-to-end — deck is non-empty at socket creation while needsColdStartSnapshot == true,
        // delta event advances cursor and empties the deck, then recreating the socket MUST send delta Hello.
        let suiteName = "sentinel.sync.b2f2.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-b2-f2", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.nowProvider = { self.now }

        // Put liveFeedState in state: needsColdStartSnapshot == true, cursor = ("ep-b2-f2", 42), deck non-empty.
        appState.liveFeedState.reset(
            endpoint: endpoint,
            epoch: appState.liveFeedState.activeEpoch,
            initialSyncEpoch: "ep-b2-f2",
            initialLastSeenSeq: 42
        )
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)
        let merged = appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: appState.liveFeedState.activeEpoch,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-existing", cursor: 42, status: .pending)],
            now: now
        )
        XCTAssertTrue(merged)
        XCTAssertFalse(appState.liveFeedState.currentEvents.isEmpty)
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)

        // Connect socket -> deck is non-empty so initial Hello is delta ("ep-b2-f2", 42).
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)
        let hello1 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello1["epoch"] as? String, "ep-b2-f2")
        XCTAssertEqual(hello1["last_seen_seq"] as? UInt64, 42)

        // Delta terminal event resolves evt-existing -> advances seq to 43, empties deck, clears needsColdStartSnapshot.
        let terminalJSON = #"{"type":"event","epoch":"ep-b2-f2","seq":43,"event_id":"evt-existing","kind":"transition","payload":\#(makeEventJSON(id: "evt-existing", seq: 43, status: "approved"))}"#
        transport.opened[0].listener.onMessage(terminalJSON)
        for _ in 0..<40 {
            if appState.liveFeedState.lastSeenSeq == 43 { break }
            try? await Task.sleep(nanoseconds: 10_000_000)
        }
        XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 43)
        XCTAssertTrue(appState.liveFeedState.currentEvents.isEmpty, "Deck is now empty after delta resolution")
        XCTAssertFalse(
            appState.liveFeedState.needsColdStartSnapshot,
            "B2-F2: Accepted sync event must clear needsColdStartSnapshot"
        )

        // Recreate socket with empty deck -> MUST send delta Hello("ep-b2-f2", 43), NOT forced Hello(nil, 0).
        appState.disconnectEventFeed()
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        let hello2 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[1].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello2["type"] as? String, "hello")
        XCTAssertEqual(hello2["epoch"] as? String, "ep-b2-f2", "Warm reconnect after delta progress must not force snapshot")
        XCTAssertEqual(hello2["last_seen_seq"] as? UInt64, 43)
        appState.disconnectEventFeed()

        // Part B: Direct LiveFeedState assertions for applySyncReplayComplete and legacy headerless applyRestSnapshot.
        let replayFeed = LiveFeedState()
        replayFeed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-replay", initialLastSeenSeq: 5)
        XCTAssertTrue(replayFeed.needsColdStartSnapshot)
        let replayResult = replayFeed.applySyncReplayComplete(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-replay",
            latestSeq: 5
        )
        XCTAssertEqual(replayResult, .replayComplete(epoch: "ep-replay", latestSeq: 5))
        XCTAssertFalse(replayFeed.needsColdStartSnapshot, "Accepted replay_complete must clear needsColdStartSnapshot")

        let legacyFeed = LiveFeedState()
        legacyFeed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: nil, initialLastSeenSeq: 0)
        let legacyResult = legacyFeed.applyRestSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: nil,
            syncSeq: nil,
            snapshot: [makeEvent(id: "evt-legacy", cursor: 3, status: .pending)],
            now: now
        )
        XCTAssertEqual(legacyResult, .applied(syncEpoch: nil, lastSeenSeq: nil))
        XCTAssertFalse(legacyFeed.needsColdStartSnapshot)
    }

    /// B5-F1 negative test: When `needsColdStartSnapshot == true` AND `currentEvents` is non-empty,
    /// `connectEventFeedIfNeeded()` MUST create the socket with `initialForceSnapshot == false`
    /// and send delta `Hello(epoch, last_seen_seq)` rather than forced `Hello(nil, 0)`.
    @MainActor
    func testConnectEventFeedWithNonEmptyDeckDoesNotForceSnapshotEvenWhenColdStartFlagArmed() throws {
        let suiteName = "sentinel.sync.b5f1.\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defer { defaults.removePersistentDomain(forName: suiteName) }

        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-b5-f1", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.nowProvider = { self.now }

        // Arm needsColdStartSnapshot == true with persisted ("ep-b5-f1", 21) and populate currentEvents.
        appState.liveFeedState.reset(
            endpoint: endpoint,
            epoch: appState.liveFeedState.activeEpoch,
            initialSyncEpoch: "ep-b5-f1",
            initialLastSeenSeq: 21
        )
        let merged = appState.liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: appState.liveFeedState.activeEpoch,
            isDemoMode: false,
            incoming: [makeEvent(id: "evt-b5-nonempty", cursor: 21, status: .pending)],
            now: now
        )
        XCTAssertTrue(merged)
        XCTAssertTrue(appState.liveFeedState.needsColdStartSnapshot)
        XCTAssertFalse(appState.liveFeedState.currentEvents.isEmpty)

        // Connect -> initialForceSnapshot MUST be false -> sends delta Hello("ep-b5-f1", 21).
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)

        let hello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(transport.opened[0].handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(hello["type"] as? String, "hello")
        XCTAssertEqual(
            hello["epoch"] as? String,
            "ep-b5-f1",
            "B5-F1: Non-empty deck must NOT force snapshot even when needsColdStartSnapshot is true"
        )
        XCTAssertEqual(hello["last_seen_seq"] as? UInt64, 21)

        appState.disconnectEventFeed()
    }

    // MARK: - #455 Pre-Decode WebSocket Frame Byte-Size Ceiling

    func testMaxIncomingFrameBytesConstantAndTransportTaskConfiguration() throws {
        XCTAssertEqual(EventFeedSocket.maxIncomingFrameBytes, 8 * 1024 * 1024)

        // Hermetic check (no network I/O, no task.resume()): verify URLSessionWebSocketTransport
        // sets URLSessionWebSocketTask.maximumMessageSize BEFORE resume().
        let config = URLSessionConfiguration.ephemeral
        let session = URLSession(configuration: config)
        defer { session.invalidateAndCancel() }
        let transport = URLSessionWebSocketTransport(session: session)
        let request = URLRequest(url: try XCTUnwrap(URL(string: "wss://gate.example.com/api/v1/events/stream?protocol=sync")))

        let defaultTask = transport.makeWebSocketTask(
            request: request,
            maximumMessageSize: EventFeedSocket.maxIncomingFrameBytes
        )
        XCTAssertEqual(defaultTask.maximumMessageSize, 8 * 1024 * 1024)

        let customTask = transport.makeWebSocketTask(request: request, maximumMessageSize: 256)
        XCTAssertEqual(customTask.maximumMessageSize, 256)

        // Verify EventFeedSocket passes custom limit into openWebSocket(request:listener:maximumMessageSize:)
        // at open time (prior to resume).
        let mockTransport = SyncRecordingTransport()
        let customLimit = 256
        let socket = EventFeedSocket(
            feedTransport: mockTransport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxIncomingFrameBytes: customLimit,
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )
        socket.connect()
        XCTAssertEqual(mockTransport.opened.count, 1)
        XCTAssertEqual(mockTransport.opened[0].openedWithMaxMessageSize, customLimit)
        XCTAssertEqual(mockTransport.opened[0].handle.maximumMessageSize, customLimit)
        socket.disconnect()
    }

    func testTransportSizeExceededFailureAdvancesBackoffAcrossOpensWithout1sStorm() {
        let transport = SyncRecordingTransport()
        var scheduledDelays: [TimeInterval] = []
        var scheduledWorks: [() -> Void] = []
        var transportErrors: [Error] = []
        var receivedMessages: [ServerSyncMessage] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in receivedMessages.append(message) },
            onResyncRequested: { _ in },
            onTransportError: { transportErrors.append($0) },
            scheduleWork: { delay, work in
                scheduledDelays.append(delay)
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        let emsgsizeError = NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE))

        // 1st cycle: connect -> open -> URLSessionWebSocketTask receive fails with EMSGSIZE -> handleFailure.
        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)
        transport.opened[0].handle.pendingReceive?(.failure(emsgsizeError))

        XCTAssertEqual(transportErrors.count, 1)
        XCTAssertEqual(scheduledDelays, [1.0], "First EMSGSIZE failure should schedule 1s backoff")

        // Fire 1st reconnect -> 2nd socket opens -> EMSGSIZE failure again.
        // handleOpen MUST NOT reset reconnectAttempt, so delay must progress to 2.0s.
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 2)
        transport.opened[1].listener.onOpen(nil)
        transport.opened[1].handle.pendingReceive?(.failure(emsgsizeError))

        XCTAssertEqual(transportErrors.count, 2)
        XCTAssertEqual(scheduledDelays, [1.0, 2.0], "Second EMSGSIZE failure must advance backoff to 2s, not reset to 1s")

        // Fire 2nd reconnect -> 3rd socket opens -> authoritative Snapshot applied -> confirmSnapshotReceived resets backoff.
        scheduledWorks.removeFirst()()
        XCTAssertEqual(transport.opened.count, 3)
        transport.opened[2].listener.onOpen(nil)
        let validSnapshot = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":1,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        transport.opened[2].listener.onMessage(validSnapshot)
        XCTAssertEqual(receivedMessages.count, 1)
        socket.confirmSnapshotReceived()

        // Subsequent failure after authoritative progress resets back to 1.0s.
        transport.opened[2].handle.pendingReceive?(.failure(emsgsizeError))
        XCTAssertEqual(scheduledDelays, [1.0, 2.0, 1.0])

        socket.disconnect()
    }

    func testReal8MiBBoundaryFrameAcceptedAndPlusOneRejected() {
        let limit = EventFeedSocket.maxIncomingFrameBytes
        XCTAssertEqual(limit, 8 * 1024 * 1024)

        let base = #"{"type":"snapshot","epoch":"ep-8m","snapshot_seq":1,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        let paddingLen = limit - base.utf8.count
        let exact8MiBFrame = base + String(repeating: " ", count: paddingLen)
        XCTAssertEqual(exact8MiBFrame.utf8.count, limit)

        let transport = SyncRecordingTransport()
        var receivedMessages: [ServerSyncMessage] = []
        var warnings: [String] = []
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in receivedMessages.append(message) },
            onResyncRequested: { _ in },
            onProtocolWarning: { warnings.append($0) },
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )

        socket.connect()
        transport.opened[0].listener.onOpen(nil)

        // Exact 8 MiB frame is accepted.
        transport.opened[0].listener.onMessage(exact8MiBFrame)
        XCTAssertEqual(receivedMessages.count, 1)
        XCTAssertTrue(warnings.isEmpty)

        // 8 MiB + 1 byte frame is rejected pre-decode.
        let oversized8MiBFrame = exact8MiBFrame + " "
        XCTAssertEqual(oversized8MiBFrame.utf8.count, limit + 1)
        transport.opened[0].listener.onMessage(oversized8MiBFrame)
        XCTAssertEqual(receivedMessages.count, 1)
        XCTAssertEqual(warnings.count, 1)
        XCTAssertTrue(warnings[0].contains("Oversized WS frame"))
        XCTAssertEqual(transport.opened[0].handle.lastCancelCloseCode, .messageTooBig)

        socket.disconnect()
    }

    func testPreDecodeFrameLimitAcceptsExactLimitAndRejectsLimitPlusOne() {
        let validSnapshot = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":5,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        let exactLimit = validSnapshot.utf8.count
        let transport = SyncRecordingTransport()
        var receivedMessages: [ServerSyncMessage] = []
        var warnings: [String] = []
        var scheduledWorks: [() -> Void] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in receivedMessages.append(message) },
            onResyncRequested: { _ in },
            onProtocolWarning: { warnings.append($0) },
            maxIncomingFrameBytes: exactLimit,
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )

        socket.connect()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)

        // 1. Frame at exact byte ceiling (== maxIncomingFrameBytes) must be accepted.
        transport.opened[0].listener.onMessage(validSnapshot)
        XCTAssertEqual(receivedMessages.count, 1)
        XCTAssertTrue(warnings.isEmpty)
        XCTAssertFalse(transport.opened[0].handle.cancelled)

        // 2. Frame at maxIncomingFrameBytes + 1 (valid JSON with 1 trailing space) must be rejected pre-decode.
        let oversizedSnapshot = validSnapshot + " "
        XCTAssertEqual(oversizedSnapshot.utf8.count, exactLimit + 1)
        transport.opened[0].listener.onMessage(oversizedSnapshot)

        XCTAssertEqual(receivedMessages.count, 1, "Oversized frame must not be decoded or delivered")
        XCTAssertEqual(warnings.count, 1)
        XCTAssertTrue(warnings[0].contains("Oversized WS frame"), "Expected oversized warning, got: \(warnings[0])")
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(transport.opened[0].handle.lastCancelCloseCode, .messageTooBig)
        XCTAssertEqual(socket.syncResyncAttempts, 1)
        XCTAssertEqual(scheduledWorks.count, 1, "Clean backoff resync must be scheduled")

        socket.disconnect()
    }

    func testPreDecodeFrameLimitRejectsMultiByteUtf8AndOversizedBinaryDataFrames() {
        // Multi-byte UTF-8: "你" is 1 Swift Character but 3 UTF-8 bytes.
        let multiByteSnapshot = #"{"type":"snapshot","epoch":"你好","snapshot_seq":7,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#
        let exactUtf8Bytes = multiByteSnapshot.utf8.count
        XCTAssertGreaterThan(exactUtf8Bytes, multiByteSnapshot.count)

        let transport = SyncRecordingTransport()
        var receivedMessages: [ServerSyncMessage] = []
        var warnings: [String] = []

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in receivedMessages.append(message) },
            onResyncRequested: { _ in },
            onProtocolWarning: { warnings.append($0) },
            maxIncomingFrameBytes: exactUtf8Bytes - 1,
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )

        socket.connect()
        transport.opened[0].listener.onOpen(nil)

        // Text frame whose Character count is below limit but UTF-8 byte count exceeds limit by 1.
        transport.opened[0].listener.onMessage(multiByteSnapshot)
        XCTAssertTrue(receivedMessages.isEmpty, "Multi-byte UTF-8 frame exceeding byte ceiling must be rejected pre-decode")
        XCTAssertEqual(warnings.count, 1)
        XCTAssertTrue(transport.opened[0].handle.cancelled)
        XCTAssertEqual(transport.opened[0].handle.lastCancelCloseCode, .messageTooBig)
        socket.disconnect()

        // Binary (.data) frame exceeding limit must be rejected before UTF-8/JSON decode.
        let binaryTransport = SyncRecordingTransport()
        var binaryMessages: [ServerSyncMessage] = []
        var binaryWarnings: [String] = []
        let binarySocket = EventFeedSocket(
            feedTransport: binaryTransport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: true,
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in binaryMessages.append(message) },
            onResyncRequested: { _ in },
            onProtocolWarning: { binaryWarnings.append($0) },
            maxIncomingFrameBytes: 32,
            scheduleWork: { _, _ in DispatchWorkItem {} }
        )

        binarySocket.connect()
        let oversizedBinary = Data(repeating: 0x7b, count: 33)
        binaryTransport.opened[0].handle.pendingReceive?(.success(.data(oversizedBinary)))

        XCTAssertTrue(binaryMessages.isEmpty)
        XCTAssertEqual(binaryWarnings.count, 1)
        XCTAssertTrue(binaryWarnings[0].contains("Oversized WS frame"))
        XCTAssertTrue(binaryTransport.opened[0].handle.cancelled)
        XCTAssertEqual(binaryTransport.opened[0].handle.lastCancelCloseCode, .messageTooBig)
        binarySocket.disconnect()
    }

    func testLegacyHealthyLongLivedIdleConnectionResetsBackoffBudgetOnNormalDrop() {
        var now: TimeInterval = 100.0
        let transport = SyncRecordingTransport()
        var scheduledDelays: [TimeInterval] = []
        var scheduledWorks: [() -> Void] = []
        var exhaustedCount = 0

        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: "https://gate.example.com",
            useSyncProtocol: false,
            pingInterval: 0,
            onEvent: { _ in },
            onResyncRequested: { _ in },
            maxReconnectAttempts: 3,
            onReconnectExhausted: { exhaustedCount += 1 },
            scheduleWork: { delay, work in
                scheduledDelays.append(delay)
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            },
            healthyConnectionDuration: 30.0,
            monotonicClock: { now }
        )

        // 1st open drops immediately (< 30s) -> attempt advances, schedules 1.0s.
        socket.connect()
        transport.opened[0].listener.onOpen(nil)
        now += 0.5
        transport.opened[0].listener.onFailure(
            NSError(domain: NSURLErrorDomain, code: NSURLErrorNetworkConnectionLost),
            nil
        )
        XCTAssertEqual(scheduledDelays, [1.0])

        // 5 consecutive healthy idle cycles (open 1 hour with zero frames, then normal close/drop):
        // backoff MUST reset each time -> always 1.0s, never exhausting the 3-attempt budget.
        for idx in 0..<5 {
            scheduledWorks.removeFirst()()
            let opened = transport.opened[idx + 1]
            opened.listener.onOpen(nil)
            now += 3600.0
            if idx % 2 == 0 {
                opened.listener.onClosed(1001, "idle_restart")
            } else {
                opened.listener.onFailure(
                    NSError(domain: NSURLErrorDomain, code: NSURLErrorNetworkConnectionLost),
                    nil
                )
            }
        }

        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(scheduledDelays, Array(repeating: 1.0, count: 6))

        // Immediate post-open failure (< 30s) still advances backoff from 1.0s to 2.0s.
        scheduledWorks.removeFirst()()
        let shortConn = transport.opened.last!
        shortConn.listener.onOpen(nil)
        now += 1.0
        shortConn.listener.onFailure(
            NSError(domain: NSURLErrorDomain, code: NSURLErrorNetworkConnectionLost),
            nil
        )
        XCTAssertEqual(scheduledDelays.last, 2.0)

        // EMSGSIZE failure even after >= 30s MUST NOT reset backoff (advances to 4.0s).
        scheduledWorks.removeFirst()()
        let oversizeConn = transport.opened.last!
        oversizeConn.listener.onOpen(nil)
        now += 60.0
        oversizeConn.listener.onFailure(
            NSError(domain: NSPOSIXErrorDomain, code: Int(EMSGSIZE)),
            nil
        )
        XCTAssertEqual(scheduledDelays.last, 4.0)

        socket.disconnect()
    }

    // MARK: - #450 Hardening: B11-F5 (applySyncGap epoch check) & B10-F4 (snapshot.pending cap)

    func testApplySyncGapRejectsUnestablishedEpochWithoutMutatingState() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        let result = feed.applySyncGap(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-unknown",
            expectedSeq: 1,
            receivedSeq: 5
        )
        XCTAssertEqual(
            result,
            .resyncRequired(
                reason: .unestablishedEpoch(frameType: "gap", receivedEpoch: "ep-unknown"),
                forceSnapshot: true
            )
        )
        XCTAssertNil(feed.syncEpoch)
        XCTAssertEqual(feed.lastSeenSeq, 0)
        XCTAssertTrue(feed.currentEvents.isEmpty)
    }

    func testApplySyncGapRejectsMismatchedEpochWithoutMutatingState() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)
        _ = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 10,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-keep", cursor: 10, status: .pending)]
            ),
            now: now
        )

        let result = feed.applySyncGap(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "ep-foreign",
            expectedSeq: 11,
            receivedSeq: 15
        )
        XCTAssertEqual(
            result,
            .resyncRequired(
                reason: .epochMismatch(expected: "ep-1", received: "ep-foreign"),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 10)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-keep"])
    }

    func testApplySyncGapAcceptsMatchingEpochAfterNormalization() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 10)

        let result = feed.applySyncGap(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            syncEpoch: "  ep-1  ",
            expectedSeq: 11,
            receivedSeq: 15
        )
        XCTAssertEqual(
            result,
            .resyncRequired(
                reason: .serverGap(epoch: "ep-1", expected: 11, received: 15),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 10)
    }

    func testApplySyncSnapshotAcceptsExactPendingCountCap() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        let cap = LiveFeedState.maxSnapshotPendingCount
        let pending = (1...cap).map { idx in
            makeEvent(id: "evt-cap-\(idx)", cursor: Int64(idx), status: .pending)
        }
        var persisted: (String, UInt64)?
        var ackedSeq: UInt64?

        let result = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-cap",
                snapshotSeq: UInt64(cap),
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: pending
            ),
            now: now,
            onCursorPersisted: { persisted = ($0, $1) },
            onAck: { ackedSeq = $0 }
        )

        XCTAssertEqual(result, .snapshotApplied(epoch: "ep-cap", snapshotSeq: UInt64(cap)))
        XCTAssertEqual(feed.currentEvents.count, cap)
        XCTAssertEqual(feed.syncEpoch, "ep-cap")
        XCTAssertEqual(feed.lastSeenSeq, UInt64(cap))
        XCTAssertEqual(persisted?.0, "ep-cap")
        XCTAssertEqual(persisted?.1, UInt64(cap))
        XCTAssertEqual(ackedSeq, UInt64(cap))
    }

    func testApplySyncSnapshotRejectsPendingCountAboveCapFailClosed() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1)

        // Seed valid baseline state so we verify fail-closed preserves all existing state.
        let baseline = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-base",
                snapshotSeq: 25,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-base", cursor: 25, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(baseline, .snapshotApplied(epoch: "ep-base", snapshotSeq: 25))

        let cap = LiveFeedState.maxSnapshotPendingCount
        let oversized = (1...(cap + 1)).map { idx in
            makeEvent(id: "evt-over-\(idx)", cursor: Int64(idx), status: .pending)
        }
        var persistedCalled = false
        var ackCalled = false

        let result = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-new",
                snapshotSeq: 9_999,
                oldestRetainedSeq: 1,
                reason: .requested,
                pending: oversized
            ),
            now: now,
            onCursorPersisted: { _, _ in persistedCalled = true },
            onAck: { _ in ackCalled = true }
        )

        XCTAssertEqual(
            result,
            .resyncRequired(
                reason: .snapshotPendingOverflow(count: cap + 1, limit: cap, snapshotSeq: 9_999),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(
            SyncResyncReason.snapshotPendingOverflow(count: cap + 1, limit: cap, snapshotSeq: 9_999).description,
            "snapshot_pending_overflow(count=\(cap + 1), limit=\(cap), snapshot_seq=9999)"
        )
        // Fail-closed assertions: cursor, epoch, events, and callbacks must remain untouched.
        XCTAssertEqual(feed.syncEpoch, "ep-base")
        XCTAssertEqual(feed.lastSeenSeq, 25)
        XCTAssertEqual(feed.highestCursor, 25)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-base"])
        XCTAssertFalse(persistedCalled)
        XCTAssertFalse(ackCalled)
    }

    @MainActor
    private func makeConnectedSyncAppState(
        suiteSuffix: String
    ) -> (AppState, SyncRecordingTransport, UserDefaults, String) {
        let suiteName = "sentinel.test.450.\(suiteSuffix).\(UUID().uuidString)"
        let defaults = UserDefaults(suiteName: suiteName)!
        defaults.set(endpoint, forKey: "sentinel.endpoint")
        defaults.set("dev-450-01", forKey: "sentinel.paired_device_id")
        defaults.set("gate.example.com", forKey: "sentinel.paired_rp_id")
        defaults.set("key-sync-01", forKey: "sentinel.paired_key_id")

        let transport = SyncRecordingTransport()
        let appState = AppState(
            passkeySessionStore: SyncInMemoryPasskeySessionStore(),
            keyStore: SyncStubKeyStore(),
            gateClient: SyncStubGateClient(),
            userDefaults: defaults,
            wsTransportFactory: { transport }
        )
        appState.connectEventFeedIfNeeded()
        XCTAssertEqual(transport.opened.count, 1)
        transport.opened[0].listener.onOpen(nil)
        return (appState, transport, defaults, suiteName)
    }

    @MainActor
    func testAppStateEmitsDiagnosticForUnestablishedAndMismatchedGapAndOversizedSnapshot() async {
        // 1. Gap before any snapshot establishes epoch -> unestablishedEpoch diagnostic.
        do {
            let (appState, transport, defaults, suiteName) = makeConnectedSyncAppState(suiteSuffix: "unestablished")
            defer {
                appState.disconnectEventFeed()
                defaults.removePersistentDomain(forName: suiteName)
            }
            let unestablishedGapJSON = #"{"type":"gap","epoch":"ep-early","expected_seq":1,"received_seq":3}"#
            transport.opened[0].listener.onMessage(unestablishedGapJSON)
            for _ in 0..<40 {
                if appState.syncResyncCount == 1 { break }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(appState.syncResyncCount, 1)
            XCTAssertEqual(
                appState.lastSyncResync?.reason,
                .unestablishedEpoch(frameType: "gap", receivedEpoch: "ep-early")
            )
            XCTAssertEqual(appState.lastSyncResync?.forceSnapshot, true)
            XCTAssertNil(appState.liveFeedState.syncEpoch)
        }

        // 2. Mismatched-epoch gap after valid snapshot -> epochMismatch diagnostic, state preserved.
        do {
            let (appState, transport, defaults, suiteName) = makeConnectedSyncAppState(suiteSuffix: "mismatch")
            defer {
                appState.disconnectEventFeed()
                defaults.removePersistentDomain(forName: suiteName)
            }
            let validSnapJSON = #"{"type":"snapshot","epoch":"ep-450","snapshot_seq":10,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-450", seq: 10, status: "pending"))]}"#
            transport.opened[0].listener.onMessage(validSnapJSON)
            for _ in 0..<40 {
                if appState.liveFeedState.syncEpoch == "ep-450" && appState.events.map(\.id) == ["evt-450"] { break }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(appState.liveFeedState.syncEpoch, "ep-450")

            let mismatchGapJSON = #"{"type":"gap","epoch":"ep-wrong","expected_seq":11,"received_seq":15}"#
            transport.opened[0].listener.onMessage(mismatchGapJSON)
            for _ in 0..<40 {
                if appState.syncResyncCount == 1 { break }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(appState.syncResyncCount, 1)
            XCTAssertEqual(
                appState.lastSyncResync?.reason,
                .epochMismatch(expected: "ep-450", received: "ep-wrong")
            )
            XCTAssertEqual(appState.lastSyncResync?.forceSnapshot, true)
            XCTAssertEqual(appState.events.map(\.id), ["evt-450"])
            XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 10)
        }

        // 3. Oversized snapshot (cap + 1) after valid snapshot -> snapshotPendingOverflow diagnostic, state preserved.
        do {
            let (appState, transport, defaults, suiteName) = makeConnectedSyncAppState(suiteSuffix: "overflow")
            defer {
                appState.disconnectEventFeed()
                defaults.removePersistentDomain(forName: suiteName)
            }
            let validSnapJSON = #"{"type":"snapshot","epoch":"ep-450","snapshot_seq":10,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-450", seq: 10, status: "pending"))]}"#
            transport.opened[0].listener.onMessage(validSnapJSON)
            for _ in 0..<40 {
                if appState.liveFeedState.syncEpoch == "ep-450" && appState.events.map(\.id) == ["evt-450"] { break }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(appState.liveFeedState.syncEpoch, "ep-450")

            let cap = LiveFeedState.maxSnapshotPendingCount
            let oversizedItems = (1...(cap + 1))
                .map { idx in makeEventJSON(id: "evt-over-\(idx)", seq: UInt64(idx), status: "pending") }
                .joined(separator: ",")
            let oversizedSnapJSON = #"{"type":"snapshot","epoch":"ep-450","snapshot_seq":9999,"oldest_retained_seq":1,"reason":"requested","pending":[\#(oversizedItems)]}"#
            transport.opened[0].listener.onMessage(oversizedSnapJSON)
            for _ in 0..<40 {
                if appState.syncResyncCount == 1 { break }
                try? await Task.sleep(nanoseconds: 10_000_000)
            }
            XCTAssertEqual(appState.syncResyncCount, 1)
            XCTAssertEqual(
                appState.lastSyncResync?.reason,
                .snapshotPendingOverflow(count: cap + 1, limit: cap, snapshotSeq: 9_999)
            )
            XCTAssertEqual(appState.lastSyncResync?.forceSnapshot, true)
            XCTAssertEqual(appState.events.map(\.id), ["evt-450"])
            XCTAssertEqual(appState.liveFeedState.lastSeenSeq, 10)
        }
    }

    /// #466 item 1: Cold start with a corrupted persisted `lastSeenSeq > server snapshotSeq`
    /// in the same epoch rejects the first `(threshold - 1)` WS snapshots, then recovers on
    /// the threshold-th consecutive non-decreasing authoritative WS snapshot. Once recovered,
    /// live-session anti-rollback is strictly enforced indefinitely.
    func testColdStartCorruptedPersistedCursorRecoversAfterConsecutiveAuthoritativeWsSnapshots() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        // Attempt 1 (seq=40 < 100): rejected -> .resyncRequired(.snapshotRegression, forceSnapshot: true).
        var persisted: [(String, UInt64)] = []
        var acked: [UInt64] = []
        let r1 = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 40,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-40", cursor: 40, status: .pending)]
            ),
            now: now,
            onCursorPersisted: { persisted.append(($0, $1)) },
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(
            r1,
            .resyncRequired(
                reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.lastSeenSeq, 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)
        XCTAssertTrue(persisted.isEmpty)
        XCTAssertTrue(acked.isEmpty)

        // Attempt 2 (seq=40 < 100): still rejected (transient stale replica cannot rewind).
        let r2 = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 40,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-40", cursor: 40, status: .pending)]
            ),
            now: now,
            onCursorPersisted: { persisted.append(($0, $1)) },
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(
            r2,
            .resyncRequired(
                reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40),
                forceSnapshot: true
            )
        )
        XCTAssertEqual(feed.lastSeenSeq, 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        // Attempt 3 (seq=42 >= 40, still < 100): threshold reached -> recovers & re-anchors!
        let r3 = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 42,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
            ),
            now: now,
            onCursorPersisted: { persisted.append(($0, $1)) },
            onAck: { acked.append($0) }
        )
        XCTAssertEqual(r3, .snapshotApplied(epoch: "ep-1", snapshotSeq: 42))
        XCTAssertEqual(feed.lastSeenSeq, 42)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-1", lastSeenSeq: 42))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-42"])
        XCTAssertFalse(feed.needsColdStartSnapshot)
        XCTAssertEqual(persisted.count, 1)
        XCTAssertEqual(persisted[0].0, "ep-1")
        XCTAssertEqual(persisted[0].1, 42)
        XCTAssertEqual(acked, [42])

        // Post-recovery live-session anti-rollback: even 5 consecutive regressed snapshots
        // (seq=30 < 42) MUST be rejected indefinitely without rewinding.
        for _ in 0..<5 {
            let reg = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "ep-1",
                    snapshotSeq: 30,
                    oldestRetainedSeq: 1,
                    reason: .requested,
                    pending: []
                ),
                now: now
            )
            XCTAssertEqual(
                reg,
                .resyncRequired(
                    reason: .snapshotRegression(epoch: "ep-1", currentSeq: 42, snapshotSeq: 30),
                    forceSnapshot: true
                )
            )
            XCTAssertEqual(feed.lastSeenSeq, 42)
            XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-42"])
        }
    }

    /// #466 item 1: Oscillating/decreasing WS snapshots (40 -> 30 -> 40 -> 30) re-seed the
    /// consecutive counter to 1 on each new low and NEVER trigger recovery; stale REST snapshots remain
    /// `.staleIgnored` and never contribute to cold-start recovery.
    func testColdStartCorruptedPersistedCursorOscillatingSnapshotsAndStaleRestNeverRecover() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)

        for _ in 0..<5 {
            let restRes = feed.applyRestSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                syncEpoch: "ep-1",
                syncSeq: 40,
                snapshot: [makeEvent(id: "evt-rest", cursor: 40, status: .pending)],
                now: now
            )
            XCTAssertEqual(
                restRes,
                .staleIgnored(currentEpoch: "ep-1", currentSeq: 100, receivedSeq: 40)
            )
            XCTAssertEqual(feed.lastSeenSeq, 100)
            XCTAssertTrue(feed.needsColdStartSnapshot)
        }

        for seq: UInt64 in [40, 30, 40, 30] {
            let res = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "ep-1",
                    snapshotSeq: seq,
                    oldestRetainedSeq: 1,
                    reason: .initial,
                    pending: []
                ),
                now: now
            )
            XCTAssertEqual(
                res,
                .resyncRequired(
                    reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: seq),
                    forceSnapshot: true
                )
            )
            XCTAssertEqual(feed.lastSeenSeq, 100)
        }
    }

    /// #466 item 2: Pin parity with Android — nil or whitespace-only `initialSyncEpoch`
    /// always normalizes `lastSeenSeq` and `syncCursorSnapshot.lastSeenSeq` to 0.
    func testResetNormalizesNilOrWhitespaceEpochLastSeenSeqToZero() {
        let feed = LiveFeedState()

        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: nil, initialLastSeenSeq: 42)
        XCTAssertNil(feed.syncEpoch)
        XCTAssertEqual(feed.lastSeenSeq, 0)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: nil, lastSeenSeq: 0))
        XCTAssertFalse(feed.needsColdStartSnapshot)

        feed.reset(endpoint: endpoint, epoch: 2, initialSyncEpoch: "   ", initialLastSeenSeq: 42)
        XCTAssertNil(feed.syncEpoch)
        XCTAssertEqual(feed.lastSeenSeq, 0)
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: nil, lastSeenSeq: 0))
        XCTAssertFalse(feed.needsColdStartSnapshot)
    }

    /// #468 R2 Finding 1 (B11 F1): Wire decode MUST reject negative seq fields and blank/whitespace
    /// epochs on all sync frame types, and LiveFeedState ingress MUST fail-closed on blank epochs
    /// without advancing the cold-start recovery counter or confirming session state.
    func testMalformedNegativeSeqAndBlankEpochFramesFailClosedWithoutDrivingRecovery() {
        let decoder = GateDiscoveryAndDecisionClient.makeDecoder()
        let malformedPayloads: [String] = [
            // Negative sequence fields (rejected by UInt64 decode)
            #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":-1,"oldest_retained_seq":0,"reason":"initial","pending":[]}"#,
            #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":0,"oldest_retained_seq":-1,"reason":"initial","pending":[]}"#,
            #"{"type":"event","epoch":"ep-1","seq":-1,"event_id":"evt-1","kind":"created","payload":\#(makeEventJSON(id: "evt-1", seq: 1, status: "pending"))}"#,
            #"{"type":"replay_complete","epoch":"ep-1","latest_seq":-1}"#,
            #"{"type":"gap","epoch":"ep-1","expected_seq":-1,"received_seq":1}"#,
            #"{"type":"gap","epoch":"ep-1","expected_seq":1,"received_seq":-1}"#,
            // Blank / whitespace epochs
            #"{"type":"snapshot","epoch":"   ","snapshot_seq":10,"oldest_retained_seq":0,"reason":"initial","pending":[]}"#,
            #"{"type":"event","epoch":"   ","seq":1,"event_id":"evt-1","kind":"created","payload":\#(makeEventJSON(id: "evt-1", seq: 1, status: "pending"))}"#,
            #"{"type":"replay_complete","epoch":"  \t ","latest_seq":10}"#,
            #"{"type":"gap","epoch":"   ","expected_seq":1,"received_seq":2}"#
        ]
        for raw in malformedPayloads {
            XCTAssertThrowsError(
                try decoder.decode(ServerSyncMessage.self, from: Data(raw.utf8)),
                "Expected decode failure for malformed frame: \(raw)"
            )
        }

        // Direct LiveFeedState ingress: blank/whitespace epoch MUST NOT transition epoch,
        // confirm session state, or drive recovery count.
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
        for _ in 0..<5 {
            let res = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "   ",
                    snapshotSeq: 40,
                    oldestRetainedSeq: 0,
                    reason: .initial,
                    pending: []
                ),
                now: now
            )
            XCTAssertEqual(
                res,
                .resyncRequired(
                    reason: .malformedFrame(frameType: "snapshot", detail: "blank_epoch"),
                    forceSnapshot: true
                )
            )
            XCTAssertEqual(feed.syncEpoch, "ep-1")
            XCTAssertEqual(feed.lastSeenSeq, 100)
            XCTAssertTrue(feed.needsColdStartSnapshot)
        }

        // Blank epoch interleaved after 2 valid regressed snapshots MUST NOT trigger recovery,
        // while the 3rd valid regressed snapshot still recovers cleanly.
        for _ in 0..<2 {
            let res = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 40, oldestRetainedSeq: 1, reason: .initial, pending: []),
                now: now
            )
            XCTAssertEqual(
                res,
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40), forceSnapshot: true)
            )
        }
        let blankRes = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(epoch: "   ", snapshotSeq: 40, oldestRetainedSeq: 1, reason: .initial, pending: []),
            now: now
        )
        XCTAssertEqual(
            blankRes,
            .resyncRequired(reason: .malformedFrame(frameType: "snapshot", detail: "blank_epoch"), forceSnapshot: true)
        )
        XCTAssertEqual(feed.lastSeenSeq, 100)

        let recovered = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(
                epoch: "ep-1",
                snapshotSeq: 40,
                oldestRetainedSeq: 1,
                reason: .initial,
                pending: [makeEvent(id: "evt-40", cursor: 40, status: .pending)]
            ),
            now: now
        )
        XCTAssertEqual(recovered, .snapshotApplied(epoch: "ep-1", snapshotSeq: 40))
        XCTAssertEqual(feed.lastSeenSeq, 40)
    }

    /// #468 R2 Finding 1 (B11 F1 + B4 residual lock): Partial recovery count (2) in ep-1
    /// followed by an epoch switch to ep-2 clears unconfirmed state & counter permanently;
    /// neither ep-2 nor a subsequent WS rollback to ep-1 can re-enter the cold-start branch.
    func testColdStartPartialRecoveryCountClearedOnEpochSwitchAndRetiredEpochRollback() {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)

        for _ in 0..<2 {
            let res = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 40, oldestRetainedSeq: 1, reason: .initial, pending: []),
                now: now
            )
            XCTAssertEqual(
                res,
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40), forceSnapshot: true)
            )
        }

        // Epoch switch to ep-2 applies immediately and confirms the session cursor.
        let switched = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(epoch: "ep-2", snapshotSeq: 5, oldestRetainedSeq: 1, reason: .epochMismatch, pending: []),
            now: now
        )
        XCTAssertEqual(switched, .snapshotApplied(epoch: "ep-2", snapshotSeq: 5))
        XCTAssertEqual(feed.syncEpoch, "ep-2")
        XCTAssertEqual(feed.lastSeenSeq, 5)
        XCTAssertFalse(feed.needsColdStartSnapshot)

        // Regressions in ep-2 are rejected indefinitely (no carry-over from partial ep-1 count).
        for _ in 0..<5 {
            let reg = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(epoch: "ep-2", snapshotSeq: 2, oldestRetainedSeq: 1, reason: .requested, pending: []),
                now: now
            )
            XCTAssertEqual(
                reg,
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-2", currentSeq: 5, snapshotSeq: 2), forceSnapshot: true)
            )
            XCTAssertEqual(feed.lastSeenSeq, 5)
        }

        // Even if server rolls back to ep-1 via WS Snapshot, regressions in ep-1 remain rejected indefinitely.
        let rolledBack = feed.applySyncSnapshot(
            endpoint: endpoint,
            epoch: 1,
            isDemoMode: false,
            snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 10, oldestRetainedSeq: 1, reason: .epochMismatch, pending: []),
            now: now
        )
        XCTAssertEqual(rolledBack, .snapshotApplied(epoch: "ep-1", snapshotSeq: 10))
        for _ in 0..<5 {
            let reg = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 4, oldestRetainedSeq: 1, reason: .requested, pending: []),
                now: now
            )
            XCTAssertEqual(
                reg,
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 10, snapshotSeq: 4), forceSnapshot: true)
            )
            XCTAssertEqual(feed.lastSeenSeq, 10)
        }
    }

    /// #468 R2 Finding 2 (B5 F1): Verify exact new-low re-seed semantics:
    /// (a) 40 -> 40 -> 30 re-seeds count = 1 on 30 without recovering;
    /// (b) 40 -> 30 -> 40 -> 50 recovers on the exact 4th sample (50);
    /// (c) stale REST snapshots interleaved between WS regressions do not disturb WS count.
    func testColdStartOscillationReseedAndInterleavedStaleRestSequenceSemantics() {
        // (a) 40 -> 40 -> 30 must NOT recover on 30.
        do {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
            for seq: UInt64 in [40, 40, 30] {
                let res = feed.applySyncSnapshot(
                    endpoint: endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: seq, oldestRetainedSeq: 1, reason: .initial, pending: []),
                    now: now
                )
                XCTAssertEqual(
                    res,
                    .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: seq), forceSnapshot: true)
                )
                XCTAssertEqual(feed.lastSeenSeq, 100)
            }
        }

        // (b) 40 -> 30 -> 40 -> 50: recovers on exact 4th sample (50).
        do {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
            for seq: UInt64 in [40, 30, 40] {
                let res = feed.applySyncSnapshot(
                    endpoint: endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: seq, oldestRetainedSeq: 1, reason: .initial, pending: []),
                    now: now
                )
                XCTAssertEqual(
                    res,
                    .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: seq), forceSnapshot: true)
                )
                XCTAssertEqual(feed.lastSeenSeq, 100)
            }
            let recovered = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "ep-1",
                    snapshotSeq: 50,
                    oldestRetainedSeq: 1,
                    reason: .initial,
                    pending: [makeEvent(id: "evt-50", cursor: 50, status: .pending)]
                ),
                now: now
            )
            XCTAssertEqual(recovered, .snapshotApplied(epoch: "ep-1", snapshotSeq: 50))
            XCTAssertEqual(feed.lastSeenSeq, 50)
            XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-50"])
        }

        // (c) Stale REST interleaved between WS regressions does not disturb WS count.
        do {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
            XCTAssertEqual(
                feed.applySyncSnapshot(
                    endpoint: endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 40, oldestRetainedSeq: 1, reason: .initial, pending: []),
                    now: now
                ),
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40), forceSnapshot: true)
            )
            XCTAssertEqual(
                feed.applyRestSnapshot(endpoint: endpoint, epoch: 1, isDemoMode: false, syncEpoch: "ep-1", syncSeq: 40, snapshot: [], now: now),
                .staleIgnored(currentEpoch: "ep-1", currentSeq: 100, receivedSeq: 40)
            )
            XCTAssertEqual(
                feed.applySyncSnapshot(
                    endpoint: endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 40, oldestRetainedSeq: 1, reason: .initial, pending: []),
                    now: now
                ),
                .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 40), forceSnapshot: true)
            )
            XCTAssertEqual(
                feed.applyRestSnapshot(endpoint: endpoint, epoch: 1, isDemoMode: false, syncEpoch: "ep-1", syncSeq: 30, snapshot: [], now: now),
                .staleIgnored(currentEpoch: "ep-1", currentSeq: 100, receivedSeq: 30)
            )
            let recovered = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "ep-1",
                    snapshotSeq: 40,
                    oldestRetainedSeq: 1,
                    reason: .initial,
                    pending: [makeEvent(id: "evt-40", cursor: 40, status: .pending)]
                ),
                now: now
            )
            XCTAssertEqual(recovered, .snapshotApplied(epoch: "ep-1", snapshotSeq: 40))
            XCTAssertEqual(feed.lastSeenSeq, 40)
        }
    }

    /// #468 R2 Finding 3 (B5 F2): Coordinator-level recovery test matching Android's
    /// `coldStartCorruptedPersistedCursorCoordinatorRecoversBeforeCircuitBreaker`.
    func testColdStartCorruptedPersistedCursorCoordinatorRecoversBeforeCircuitBreaker() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        let transport = SyncRecordingTransport()
        var scheduledDelays: [TimeInterval] = []
        var scheduledWorks: [() -> Void] = []
        var exhaustedCount = 0

        var socketRef: EventFeedSocket?
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialForceSnapshot: feed.needsColdStartSnapshot && feed.currentEvents.isEmpty,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, generation in
                let outcome = feed.applySyncMessage(
                    endpoint: self.endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    message: message,
                    now: self.now
                )
                switch outcome {
                case .snapshotApplied:
                    socketRef?.confirmSnapshotReceived()
                case .resyncRequired(_, let forceSnapshot):
                    socketRef?.requestSyncResync(forceSnapshot: forceSnapshot)
                default:
                    break
                }
            },
            onResyncRequested: { _ in },
            maxSyncResyncAttempts: 5,
            lowFrequencyRetryInterval: 45.0,
            onReconnectExhausted: { exhaustedCount += 1 },
            scheduleWork: { delay, work in
                scheduledDelays.append(delay)
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )
        socketRef = socket

        let snapshotJson = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":12,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-12", seq: 12, status: "pending"))]}"#

        socket.connect()
        // Attempts 0 and 1: forced Hello(nil, 0) -> Snapshot(ep-1, 12) -> resync with 1.0s, 2.0s backoff.
        for i in 0..<2 {
            let opened = transport.opened[i]
            opened.listener.onOpen(nil)
            let helloObj = try XCTUnwrap(
                try JSONSerialization.jsonObject(with: Data(opened.handle.sentStrings[0].utf8)) as? [String: Any]
            )
            XCTAssertTrue(helloObj["epoch"] is NSNull)
            XCTAssertEqual(helloObj["last_seen_seq"] as? UInt64, 0)
            opened.listener.onMessage(snapshotJson)
            XCTAssertEqual(socket.syncResyncAttempts, i + 1)
            XCTAssertEqual(scheduledWorks.count, 1)
            scheduledWorks.removeFirst()()
        }

        // Attempt 2 (3rd consecutive consistent snapshot): recovers, re-anchors to 12, resets backoff.
        let opened3 = transport.opened[2]
        opened3.listener.onOpen(nil)
        let hello3 = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(opened3.handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(hello3["epoch"] is NSNull)
        XCTAssertEqual(hello3["last_seen_seq"] as? UInt64, 0)
        opened3.listener.onMessage(snapshotJson)

        XCTAssertEqual(exhaustedCount, 0)
        XCTAssertEqual(socket.syncResyncAttempts, 0)
        XCTAssertEqual(scheduledDelays, [1.0, 2.0])
        XCTAssertEqual(feed.syncCursorSnapshot, SyncCursorSnapshot(epoch: "ep-1", lastSeenSeq: 12))
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-12"])
        XCTAssertFalse(feed.needsColdStartSnapshot)

        // Subsequent warm reconnect sends normal delta Hello("ep-1", 12).
        opened3.listener.onClosed(1001, "idle")
        XCTAssertEqual(scheduledWorks.count, 1)
        scheduledWorks.removeFirst()()
        let opened4 = transport.opened[3]
        opened4.listener.onOpen(nil)
        let warmHello = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(opened4.handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertEqual(warmHello["epoch"] as? String, "ep-1")
        XCTAssertEqual(warmHello["last_seen_seq"] as? UInt64, 12)

        socket.disconnect()
    }

    /// #468 R2 Finding 3 (B5 F2): ReplayComplete boundary tests:
    /// - `latestSeq < lastSeenSeq` keeps cursor unconfirmed (cold-start recovery remains available).
    /// - `latestSeq == lastSeenSeq` confirms session cursor (locks live-session anti-rollback).
    func testReplayCompleteBoundaryLatestSeqLessThanVsEqualLastSeenSeq() {
        // Case 1: latestSeq < lastSeenSeq -> cursor stays unconfirmed.
        do {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
            let rc = feed.applySyncReplayComplete(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                syncEpoch: "ep-1",
                latestSeq: 42
            )
            XCTAssertEqual(rc, .replayComplete(epoch: "ep-1", latestSeq: 42))
            XCTAssertFalse(feed.needsColdStartSnapshot)
            XCTAssertEqual(feed.lastSeenSeq, 100)

            for _ in 0..<2 {
                XCTAssertEqual(
                    feed.applySyncSnapshot(
                        endpoint: endpoint,
                        epoch: 1,
                        isDemoMode: false,
                        snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 42, oldestRetainedSeq: 1, reason: .requested, pending: []),
                        now: now
                    ),
                    .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 42), forceSnapshot: true)
                )
            }
            let recovered = feed.applySyncSnapshot(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                snapshot: SyncSnapshot(
                    epoch: "ep-1",
                    snapshotSeq: 42,
                    oldestRetainedSeq: 1,
                    reason: .requested,
                    pending: [makeEvent(id: "evt-42", cursor: 42, status: .pending)]
                ),
                now: now
            )
            XCTAssertEqual(recovered, .snapshotApplied(epoch: "ep-1", snapshotSeq: 42))
            XCTAssertEqual(feed.lastSeenSeq, 42)
        }

        // Case 2: latestSeq == lastSeenSeq -> cursor is confirmed; regressions rejected indefinitely.
        do {
            let feed = LiveFeedState()
            feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
            let rc = feed.applySyncReplayComplete(
                endpoint: endpoint,
                epoch: 1,
                isDemoMode: false,
                syncEpoch: "ep-1",
                latestSeq: 100
            )
            XCTAssertEqual(rc, .replayComplete(epoch: "ep-1", latestSeq: 100))
            XCTAssertFalse(feed.needsColdStartSnapshot)
            XCTAssertEqual(feed.lastSeenSeq, 100)

            for _ in 0..<5 {
                XCTAssertEqual(
                    feed.applySyncSnapshot(
                        endpoint: endpoint,
                        epoch: 1,
                        isDemoMode: false,
                        snapshot: SyncSnapshot(epoch: "ep-1", snapshotSeq: 42, oldestRetainedSeq: 1, reason: .requested, pending: []),
                        now: now
                    ),
                    .resyncRequired(reason: .snapshotRegression(epoch: "ep-1", currentSeq: 100, snapshotSeq: 42), forceSnapshot: true)
                )
                XCTAssertEqual(feed.lastSeenSeq, 100)
            }
        }
    }

    /// #468 R3 Finding B11 R2-F1: In sync mode (`useSyncProtocol == true`), malformed sync frames
    /// rejected at decode (both negative `seq` and blank/whitespace `epoch`) MUST retire the active
    /// socket and schedule a generation-safe forced-snapshot sync resync (never calling legacy
    /// `onResyncRequested`), while leaving `LiveFeedState` state, `lastSeenSeq`, and cold-start
    /// recovery count completely unchanged and unconfirmed.
    func testMalformedSyncFramesTriggerGenerationSafeResyncWithoutMutatingState() throws {
        let feed = LiveFeedState()
        feed.reset(endpoint: endpoint, epoch: 1, initialSyncEpoch: "ep-1", initialLastSeenSeq: 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        let transport = SyncRecordingTransport()
        var scheduledWorks: [() -> Void] = []
        var warnings: [String] = []
        var legacyResyncCount = 0
        var syncMessageCount = 0

        var socketRef: EventFeedSocket?
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialForceSnapshot: feed.needsColdStartSnapshot && feed.currentEvents.isEmpty,
            helloProvider: { feed.syncCursorSnapshot.helloMessage },
            pingInterval: 0,
            onEvent: { _ in },
            onSyncMessage: { message, _ in
                syncMessageCount += 1
                let outcome = feed.applySyncMessage(
                    endpoint: self.endpoint,
                    epoch: 1,
                    isDemoMode: false,
                    message: message,
                    now: self.now
                )
                switch outcome {
                case .snapshotApplied:
                    socketRef?.confirmSnapshotReceived()
                case .resyncRequired(_, let forceSnapshot):
                    socketRef?.requestSyncResync(forceSnapshot: forceSnapshot)
                default:
                    break
                }
            },
            onResyncRequested: { _ in legacyResyncCount += 1 },
            onProtocolWarning: { warnings.append($0) },
            maxSyncResyncAttempts: 10,
            lowFrequencyRetryInterval: 45.0,
            scheduleWork: { _, work in
                scheduledWorks.append(work)
                return DispatchWorkItem {}
            }
        )
        socketRef = socket

        let validRegressedSnap = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":40,"oldest_retained_seq":1,"reason":"initial","pending":[\#(makeEventJSON(id: "evt-40", seq: 40, status: "pending"))]}"#
        let negativeSeqSnap = #"{"type":"snapshot","epoch":"ep-1","snapshot_seq":-1,"oldest_retained_seq":0,"reason":"initial","pending":[]}"#
        let blankEpochSnap = #"{"type":"snapshot","epoch":"   ","snapshot_seq":40,"oldest_retained_seq":1,"reason":"initial","pending":[]}"#

        // Seed 2 valid regressed WS snapshots so coldStartRegressionCount == 2 (still unconfirmed).
        socket.connect()
        for i in 0..<2 {
            let opened = transport.opened[i]
            opened.listener.onOpen(nil)
            opened.listener.onMessage(validRegressedSnap)
            XCTAssertEqual(socket.syncResyncAttempts, i + 1)
            XCTAssertEqual(scheduledWorks.count, 1)
            scheduledWorks.removeFirst()()
        }
        XCTAssertEqual(syncMessageCount, 2)
        XCTAssertEqual(feed.lastSeenSeq, 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        // 1. Deliver malformed negative-seq frame on socket[2]: must retire socket[2], schedule
        //    forced-snapshot resync, never invoke onSyncMessage or legacy onResyncRequested, and
        //    preserve LiveFeedState cursor/state/count unchanged.
        let openedNeg = transport.opened[2]
        openedNeg.listener.onOpen(nil)
        openedNeg.listener.onMessage(negativeSeqSnap)
        XCTAssertEqual(warnings.count, 1)
        XCTAssertEqual(syncMessageCount, 2, "Malformed frame must not reach onSyncMessage")
        XCTAssertEqual(legacyResyncCount, 0, "Sync mode must not invoke legacy onResyncRequested")
        XCTAssertTrue(openedNeg.handle.cancelled, "Active socket must be retired on malformed sync frame")
        XCTAssertEqual(socket.syncResyncAttempts, 3)
        XCTAssertEqual(scheduledWorks.count, 1)
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)
        XCTAssertTrue(feed.currentEvents.isEmpty)

        // Advance reconnect -> opens socket[3] which MUST send forced Hello(nil, 0).
        scheduledWorks.removeFirst()()
        let openedBlank = transport.opened[3]
        openedBlank.listener.onOpen(nil)
        let helloAfterNeg = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(openedBlank.handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(helloAfterNeg["epoch"] is NSNull)
        XCTAssertEqual(helloAfterNeg["last_seen_seq"] as? UInt64, 0)

        // Generation safety: a stale malformed callback arriving on retired socket[2] must be ignored.
        openedNeg.listener.onMessage(negativeSeqSnap)
        XCTAssertFalse(openedBlank.handle.cancelled, "Stale generation malformed frame must not retire newer socket")
        XCTAssertEqual(socket.syncResyncAttempts, 3)
        XCTAssertTrue(scheduledWorks.isEmpty)

        // 2. Deliver malformed blank-epoch frame on socket[3]: same fail-closed resync guarantees.
        openedBlank.listener.onMessage(blankEpochSnap)
        XCTAssertEqual(warnings.count, 2)
        XCTAssertEqual(syncMessageCount, 2)
        XCTAssertEqual(legacyResyncCount, 0)
        XCTAssertTrue(openedBlank.handle.cancelled)
        XCTAssertEqual(socket.syncResyncAttempts, 4)
        XCTAssertEqual(scheduledWorks.count, 1)
        XCTAssertEqual(feed.syncEpoch, "ep-1")
        XCTAssertEqual(feed.lastSeenSeq, 100)
        XCTAssertTrue(feed.needsColdStartSnapshot)

        // Advance reconnect -> opens socket[4] sending forced Hello(nil, 0).
        scheduledWorks.removeFirst()()
        let openedFinal = transport.opened[4]
        openedFinal.listener.onOpen(nil)
        let helloAfterBlank = try XCTUnwrap(
            try JSONSerialization.jsonObject(with: Data(openedFinal.handle.sentStrings[0].utf8)) as? [String: Any]
        )
        XCTAssertTrue(helloAfterBlank["epoch"] is NSNull)
        XCTAssertEqual(helloAfterBlank["last_seen_seq"] as? UInt64, 0)

        // 3. Delivering the 3rd valid regressed snapshot now recovers immediately, proving the
        //    2 malformed frames neither incremented nor reset the cold-start recovery count.
        openedFinal.listener.onMessage(validRegressedSnap)
        XCTAssertEqual(syncMessageCount, 3)
        XCTAssertEqual(feed.lastSeenSeq, 40)
        XCTAssertEqual(feed.currentEvents.map(\.id), ["evt-40"])
        XCTAssertFalse(feed.needsColdStartSnapshot)
        XCTAssertEqual(socket.syncResyncAttempts, 0)

        socket.disconnect()
    }
}
