import Foundation
import os

private let queueLogger = Logger(subsystem: "com.ttmuse.sentinel", category: "OfflineDecisionQueue")

/// Simple Codable persistent stub queue for signed decisions awaiting delivery.
/// Decisions are enqueued when offline or relay delivery fails; Sentinel remains fail-closed on expiry.
final class OfflineDecisionQueue {
    private let fileURL: URL
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder
    private let now: () -> Date

    init(
        fileURL: URL = OfflineDecisionQueue.defaultFileURL(),
        now: @escaping () -> Date = Date.init
    ) {
        self.fileURL = fileURL
        self.now = now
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
        do {
            return try decoder.decode([SignedDecision].self, from: data)
        } catch let decodeError as DecodingError {
            try quarantineUnreadableFile(reason: decodeError)
            return []
        }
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

    private func quarantineUnreadableFile(reason: Error) throws {
        let fm = FileManager.default
        let backupURL = makeQuarantineURL(fileManager: fm)
        do {
            try fm.moveItem(at: fileURL, to: backupURL)
            queueLogger.warning(
                "Quarantined unreadable offline decision queue to \(backupURL.lastPathComponent, privacy: .public): \(reason.localizedDescription, privacy: .public)"
            )
        } catch {
            queueLogger.error(
                "Failed to quarantine unreadable offline decision queue \(self.fileURL.lastPathComponent, privacy: .public): \(error.localizedDescription, privacy: .public)"
            )
            throw error
        }
    }

    private func makeQuarantineURL(fileManager: FileManager) -> URL {
        let directory = fileURL.deletingLastPathComponent()
        let stem = fileURL.deletingPathExtension().lastPathComponent
        let ext = fileURL.pathExtension.isEmpty ? "json" : fileURL.pathExtension
        let timestamp = Self.formatQuarantineTimestamp(now())

        let baseCandidate = directory.appendingPathComponent("\(stem).corrupt.\(timestamp).\(ext)")
        if !fileManager.fileExists(atPath: baseCandidate.path) {
            return baseCandidate
        }
        let suffix = String(UUID().uuidString.lowercased().prefix(8))
        return directory.appendingPathComponent("\(stem).corrupt.\(timestamp)-\(suffix).\(ext)")
    }

    private static func formatQuarantineTimestamp(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.formatOptions = [.withYear, .withMonth, .withDay, .withTime, .withTimeZone]
        return formatter.string(from: date)
    }
}
