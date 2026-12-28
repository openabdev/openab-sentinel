import XCTest
@testable import Sentinel

private final class SyncRecordingWebSocketHandle: EventFeedWebSocketHandle {
    var resumed = false
    var cancelled = false
    var sentStrings: [String] = []
    var pendingReceive: ((Result<URLSessionWebSocketTask.Message, Error>) -> Void)?

    func resume() { resumed = true }

    func send(_ message: URLSessionWebSocketTask.Message, completionHandler: @escaping (Error?) -> Void) {
        if case .string(let text) = message {
            sentStrings.append(text)
        }
        completionHandler(nil)
    }

    func sendPing(pongReceiveHandler: @escaping (Error?) -> Void) {
        pongReceiveHandler(nil)
    }

    func receive(completionHandler: @escaping (Result<URLSessionWebSocketTask.Message, Error>) -> Void) {
        pendingReceive = completionHandler
    }

    func cancel(with closeCode: URLSessionWebSocketTask.CloseCode, reason: Data?) {
        cancelled = true
    }
}

private final class SyncRecordingTransport: EventFeedTransport {
    struct OpenedSocket {
        let request: URLRequest
        let listener: EventFeedSocketListener
        let handle: SyncRecordingWebSocketHandle
    }

    private(set) var opened: [OpenedSocket] = []

    func openWebSocket(
        request: URLRequest,
        listener: EventFeedSocketListener
    ) -> EventFeedWebSocketHandle {
        let handle = SyncRecordingWebSocketHandle()
        opened.append(OpenedSocket(request: request, listener: listener, handle: handle))
        return handle
    }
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
        let formatter = ISO8601DateFormatter()
        let expiry = formatter.string(from: now.addingTimeInterval(300))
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
        let socket = EventFeedSocket(
            feedTransport: transport,
            baseUrl: endpoint,
            useSyncProtocol: true,
            initialSyncEpoch: "ep-42",
            initialLastSeenSeq: 7,
            onEvent: { _ in },
            onResyncRequested: { _ in }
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

        // Forced snapshot reconnect sends Hello { epoch: null, last_seen_seq: 0 }
        socket.requestSyncResync(forceSnapshot: true)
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

    func testColdStartIssue420BoundarySnapshotNThenTransitionNPlus1RemovesCard() {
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
}
