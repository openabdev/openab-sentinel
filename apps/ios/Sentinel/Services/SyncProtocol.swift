import Foundation

/// Kind of committed log entry in the monotonic `seq` stream (`#422`).
/// Mirrors `sentinel_gate_core::sync::SyncEventKind`.
enum SyncEventKind: String, Codable, Equatable {
    case created
    case updated
    case transition
}

/// Reason a server issued a full `Snapshot` instead of a delta `Replay` (`#422`).
/// Mirrors `sentinel_gate_core::sync::SnapshotReason`.
enum SnapshotReason: String, Codable, Equatable {
    case initial
    case epochMismatch = "epoch_mismatch"
    case gapTooLarge = "gap_too_large"
    case beforeRetentionFloor = "before_retention_floor"
    case lagged
    case requested
}

/// Envelope pushed for every committed event/update/transition on the sync stream (`#422`).
/// Mirrors `sentinel_gate_core::sync::SyncEventEnvelope<GateEvent>`.
struct SyncEventEnvelope: Codable, Equatable {
    let epoch: String
    let seq: UInt64
    let eventId: String
    let kind: SyncEventKind
    let payload: GateEvent

    enum CodingKeys: String, CodingKey {
        case epoch
        case seq
        case eventId = "event_id"
        case kind
        case payload
    }
}

/// Full atomic state snapshot containing all currently pending items at `snapshot_seq` (`#422`).
/// Mirrors `sentinel_gate_core::sync::SyncSnapshot<GateEvent>`.
struct SyncSnapshot: Codable, Equatable {
    let epoch: String
    let snapshotSeq: UInt64
    let oldestRetainedSeq: UInt64
    let reason: SnapshotReason
    let pending: [GateEvent]

    enum CodingKeys: String, CodingKey {
        case epoch
        case snapshotSeq = "snapshot_seq"
        case oldestRetainedSeq = "oldest_retained_seq"
        case reason
        case pending
    }
}

/// Client-to-server sync protocol frame (WebSocket JSON, `#422`).
/// Mirrors `sentinel_gate_core::sync::ClientSyncMessage` (`#[serde(tag = "type", rename_all = "snake_case")]`).
enum ClientSyncMessage: Equatable, Encodable, Decodable {
    case hello(epoch: String?, lastSeenSeq: UInt64)
    case ack(seq: UInt64)

    enum CodingKeys: String, CodingKey {
        case type
        case epoch
        case lastSeenSeq = "last_seen_seq"
        case seq
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "hello":
            let epoch = try container.decodeIfPresent(String.self, forKey: .epoch)
            let lastSeenSeq = try container.decodeIfPresent(UInt64.self, forKey: .lastSeenSeq) ?? 0
            self = .hello(epoch: epoch, lastSeenSeq: lastSeenSeq)
        case "ack":
            let seq = try container.decode(UInt64.self, forKey: .seq)
            self = .ack(seq: seq)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: container,
                debugDescription: "Unknown ClientSyncMessage type: \(type)"
            )
        }
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .hello(let epoch, let lastSeenSeq):
            try container.encode("hello", forKey: .type)
            if let epoch {
                try container.encode(epoch, forKey: .epoch)
            } else {
                try container.encodeNil(forKey: .epoch)
            }
            try container.encode(lastSeenSeq, forKey: .lastSeenSeq)
        case .ack(let seq):
            try container.encode("ack", forKey: .type)
            try container.encode(seq, forKey: .seq)
        }
    }
}

/// Server-to-client sync protocol frame (WebSocket JSON, `#422`).
/// Mirrors `sentinel_gate_core::sync::ServerSyncMessage<GateEvent>` (`#[serde(tag = "type", rename_all = "snake_case")]`).
enum ServerSyncMessage: Equatable, Decodable {
    case snapshot(SyncSnapshot)
    case event(SyncEventEnvelope)
    case replayComplete(epoch: String, latestSeq: UInt64)
    case gap(epoch: String, expectedSeq: UInt64, receivedSeq: UInt64)

    enum CodingKeys: String, CodingKey {
        case type
        case epoch
        case latestSeq = "latest_seq"
        case expectedSeq = "expected_seq"
        case receivedSeq = "received_seq"
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let type = try container.decode(String.self, forKey: .type)
        switch type {
        case "snapshot":
            let snapshot = try SyncSnapshot(from: decoder)
            self = .snapshot(snapshot)
        case "event":
            let envelope = try SyncEventEnvelope(from: decoder)
            self = .event(envelope)
        case "replay_complete":
            let epoch = try container.decode(String.self, forKey: .epoch)
            let latestSeq = try container.decode(UInt64.self, forKey: .latestSeq)
            self = .replayComplete(epoch: epoch, latestSeq: latestSeq)
        case "gap":
            let epoch = try container.decode(String.self, forKey: .epoch)
            let expectedSeq = try container.decode(UInt64.self, forKey: .expectedSeq)
            let receivedSeq = try container.decode(UInt64.self, forKey: .receivedSeq)
            self = .gap(epoch: epoch, expectedSeq: expectedSeq, receivedSeq: receivedSeq)
        default:
            throw DecodingError.dataCorruptedError(
                forKey: .type,
                in: container,
                debugDescription: "Unknown ServerSyncMessage type: \(type)"
            )
        }
    }
}

/// Reason the sync state machine requested a reconnect / resync (`#422`).
enum SyncResyncReason: Equatable {
    case epochMismatch(expected: String, received: String)
    case sequenceGap(expected: UInt64, received: UInt64)
    case serverGap(epoch: String, expected: UInt64, received: UInt64)
}

/// Result of applying a `ServerSyncMessage` to `LiveFeedState` (`#422`).
enum SyncApplyResult: Equatable {
    case snapshotApplied(epoch: String, snapshotSeq: UInt64)
    case eventApplied(seq: UInt64, eventId: String, status: EventStatus)
    case duplicateIgnored(seq: UInt64)
    case replayComplete(epoch: String, latestSeq: UInt64)
    case resyncRequired(reason: SyncResyncReason, forceSnapshot: Bool)
    case ignoredInactive
}
