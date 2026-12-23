import Foundation

/// Simple Codable persistent stub queue for signed decisions awaiting delivery.
/// Decisions are enqueued when offline or relay delivery fails; Sentinel remains fail-closed on expiry.
final class OfflineDecisionQueue {
    private let fileURL: URL
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    init(fileURL: URL = OfflineDecisionQueue.defaultFileURL()) {
        self.fileURL = fileURL
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        self.encoder = encoder

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        self.decoder = decoder
    }

    static func defaultFileURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("Sentinel", isDirectory: true)
            .appendingPathComponent("offline-decision-queue.json")
    }

    func load() throws -> [SignedDecision] {
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            return []
        }
        let data = try Data(contentsOf: fileURL)
        return try decoder.decode([SignedDecision].self, from: data)
    }

    func enqueue(_ decision: SignedDecision) throws {
        var items = try load()
        items.append(decision)
        try persist(items)
    }

    func remove(id: UUID) throws {
        let items = try load().filter { $0.id != id }
        try persist(items)
    }

    func clear() throws {
        try persist([])
    }

    private func persist(_ items: [SignedDecision]) throws {
        let directory = fileURL.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let data = try encoder.encode(items)
        try data.write(to: fileURL, options: .atomic)
    }
}
