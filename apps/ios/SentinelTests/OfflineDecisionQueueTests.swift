import XCTest
@testable import Sentinel

final class OfflineDecisionQueueTests: XCTestCase {
    private var tempDirectory: URL!
    private var queueURL: URL!

    override func setUpWithError() throws {
        try super.setUpWithError()
        tempDirectory = FileManager.default.temporaryDirectory
            .appendingPathComponent("SentinelQueueTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDirectory, withIntermediateDirectories: true)
        queueURL = tempDirectory.appendingPathComponent("offline-decision-queue.json")
    }

    override func tearDownWithError() throws {
        if let tempDirectory, FileManager.default.fileExists(atPath: tempDirectory.path) {
            try? FileManager.default.removeItem(at: tempDirectory)
        }
        try super.tearDownWithError()
    }

    private func makeSampleDecision(
        id: UUID = UUID(),
        eventId: String = "evt-new-376",
        decision: DecisionKind = .approve
    ) -> SignedDecision {
        let signedAt = Date(timeIntervalSince1970: 1_798_412_104)
        return SignedDecision(
            id: id,
            rpId: "sentinel.local",
            deviceId: "ios-device-test",
            eventId: eventId,
            decision: decision,
            signedAt: signedAt,
            keyID: "key-test-1",
            keySource: .simulatorSoftwareKey,
            signatureBase64: "MEUCIQCYexampleSignature==",
            ownerPresenceVerified: true,
            authMethodLabel: "Face ID",
            simulated: false
        )
    }

    private func quarantineBackups() throws -> [URL] {
        let files = try FileManager.default.contentsOfDirectory(
            at: tempDirectory,
            includingPropertiesForKeys: nil
        )
        return files.filter { $0.lastPathComponent.hasPrefix("offline-decision-queue.corrupt.") }
    }

    /// Pre-#139 (`4157c52`) SignedDecision JSON fixture missing
    /// `rpId`, `deviceId`, `signedAtRFC3339`, `keySource`, and `simulated`.
    func testEnqueueQuarantinesLegacyPre139QueueAndPersistsNewDecision() throws {
        let legacyJSON = """
        [
          {
            "id": "11111111-2222-3333-4444-555555555555",
            "eventId": "evt-legacy-4157c52",
            "decision": "approve",
            "signedAt": "2026-10-01T12:00:00Z",
            "keyID": "legacy-key-0",
            "signatureBase64": "bGVnYWN5LXNpZw==",
            "ownerPresenceVerified": true,
            "authMethodLabel": "Face ID"
          }
        ]
        """
        let originalBytes = Data(legacyJSON.utf8)
        try originalBytes.write(to: queueURL, options: .atomic)

        let fixedNow = Date(timeIntervalSince1970: 1_798_412_100)
        let queue = OfflineDecisionQueue(fileURL: queueURL, now: { fixedNow })
        let newDecision = makeSampleDecision()

        XCTAssertNoThrow(try queue.enqueue(newDecision))

        let backups = try quarantineBackups()
        XCTAssertEqual(backups.count, 1, "Expected exactly one quarantine backup for legacy file")
        let backupURL = try XCTUnwrap(backups.first)
        XCTAssertEqual(backupURL.lastPathComponent, "offline-decision-queue.corrupt.20261227T225500Z.json")
        XCTAssertEqual(try Data(contentsOf: backupURL), originalBytes, "Backup must preserve original bytes intact")

        let loaded = try queue.load()
        XCTAssertEqual(loaded, [newDecision], "New decision must be persisted and not swallowed")

        // Subsequent load creates no additional backup.
        XCTAssertEqual(try quarantineBackups().count, 1)
    }

    func testEnqueueQuarantinesTruncatedInvalidJSONAndPersistsNewDecision() throws {
        let corruptBytes = Data("[{\"id\": \"truncated".utf8)
        try corruptBytes.write(to: queueURL, options: .atomic)

        let fixedNow = Date(timeIntervalSince1970: 1_798_412_100)
        let queue = OfflineDecisionQueue(fileURL: queueURL, now: { fixedNow })
        let newDecision = makeSampleDecision(eventId: "evt-after-corrupt", decision: .deny)

        try queue.enqueue(newDecision)

        let backups = try quarantineBackups()
        XCTAssertEqual(backups.count, 1, "Expected exactly one quarantine backup for corrupt file")
        let backupURL = try XCTUnwrap(backups.first)
        XCTAssertEqual(try Data(contentsOf: backupURL), corruptBytes, "Corrupt backup must preserve original bytes intact")

        let loaded = try queue.load()
        XCTAssertEqual(loaded, [newDecision], "New decision must be persisted and not swallowed")
    }

    func testEnqueueAppendsToValidQueueWithoutQuarantineBackup() throws {
        let queue = OfflineDecisionQueue(fileURL: queueURL)
        let first = makeSampleDecision(eventId: "evt-first", decision: .approve)
        let second = makeSampleDecision(eventId: "evt-second", decision: .deny)

        try queue.enqueue(first)
        try queue.enqueue(second)

        let loaded = try queue.load()
        XCTAssertEqual(loaded, [first, second])
        XCTAssertTrue(try quarantineBackups().isEmpty, "Valid queue file must not create any quarantine backup")
    }

    func testSameSecondQuarantineCollisionUsesUniqueBackupFilename() throws {
        let fixedNow = Date(timeIntervalSince1970: 1_798_412_100)
        let queue = OfflineDecisionQueue(fileURL: queueURL, now: { fixedNow })

        let firstCorrupt = Data("{bad-1".utf8)
        try firstCorrupt.write(to: queueURL, options: .atomic)
        let d1 = makeSampleDecision(eventId: "evt-1")
        try queue.enqueue(d1)

        let secondCorrupt = Data("{bad-2".utf8)
        try secondCorrupt.write(to: queueURL, options: .atomic)
        let d2 = makeSampleDecision(eventId: "evt-2")
        try queue.enqueue(d2)

        let backups = try quarantineBackups()
        XCTAssertEqual(backups.count, 2, "Second same-second quarantine must not overwrite first backup")
        let contents = Set(try backups.map { try Data(contentsOf: $0) })
        XCTAssertEqual(contents, [firstCorrupt, secondCorrupt])
        XCTAssertEqual(try queue.load(), [d2])
    }
}
