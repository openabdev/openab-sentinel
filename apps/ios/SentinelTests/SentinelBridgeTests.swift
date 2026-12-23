import XCTest
@testable import Sentinel

final class SentinelBridgeTests: XCTestCase {
    func testAllowedMethodsStrictlyLimitedToTwo() {
        XCTAssertEqual(SentinelBridge.allowedMethods, Set(["signDecision", "openEvent"]))
    }

    func testParseValidSignDecisionApprove() throws {
        let action = try SentinelBridge.parse(
            method: "signDecision",
            body: ["eventId": "evt_1730", "decision": "approve"]
        )
        XCTAssertEqual(action, .signDecision(SignDecisionRequest(eventId: "evt_1730", decision: .approve)))
    }

    func testParseValidSignDecisionReject() throws {
        let action = try SentinelBridge.parse(
            method: "signDecision",
            body: ["eventId": "evt_1730", "decision": "reject"]
        )
        XCTAssertEqual(action, .signDecision(SignDecisionRequest(eventId: "evt_1730", decision: .reject)))
    }

    func testParseValidOpenEvent() throws {
        let action = try SentinelBridge.parse(
            method: "openEvent",
            body: ["id": "evt_1730"]
        )
        XCTAssertEqual(action, .openEvent(OpenEventRequest(id: "evt_1730")))
    }

    func testRejectsUnknownMethod() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(method: "exportPrivateKey", body: [:])
        ) { error in
            XCTAssertEqual(error as? BridgeError, .unknownMethod("exportPrivateKey"))
        }
    }

    func testRejectsInvalidDecisionValue() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(method: "signDecision", body: ["eventId": "evt_1", "decision": "maybe"])
        ) { error in
            guard case .invalidPayload = error as? BridgeError else {
                return XCTFail("Expected invalidPayload, got \(error)")
            }
        }
    }

    func testRejectsUnexpectedFields() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(
                method: "openEvent",
                body: ["id": "evt_1", "token": "should-not-pass"]
            )
        ) { error in
            XCTAssertEqual(error as? BridgeError, .unexpectedFields(Set(["token"])))
        }
    }

    func testApplyThemeJavaScriptUsesThemeId() {
        let js = SentinelBridge.applyThemeJavaScript(themeId: .styleB)
        XCTAssertTrue(js.contains("applyTheme(\"style-b\")"))
    }

    func testOfflineDecisionQueuePersistence() throws {
        let tempURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-queue-test-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempURL) }

        let queue = OfflineDecisionQueue(fileURL: tempURL)
        XCTAssertTrue(try queue.load().isEmpty)

        let signed = SignedDecision(
            eventId: "evt_1730",
            decision: .approve,
            signedAt: Date(timeIntervalSince1970: 1_700_000_000),
            keyID: "[stub key] test",
            signatureBase64: "[stub key] abc",
            ownerPresenceVerified: true,
            authMethodLabel: "Mock Face ID"
        )
        try queue.enqueue(signed)

        let reloaded = try OfflineDecisionQueue(fileURL: tempURL).load()
        XCTAssertEqual(reloaded.count, 1)
        XCTAssertEqual(reloaded.first?.eventId, "evt_1730")
        XCTAssertEqual(reloaded.first?.decision, .approve)

        try queue.remove(id: signed.id)
        XCTAssertTrue(try queue.load().isEmpty)
    }

    func testFaceIDUsageDescriptionPresentInInfoPlist() {
        let description = Bundle.main.object(forInfoDictionaryKey: "NSFaceIDUsageDescription") as? String
        XCTAssertNotNil(description, "NSFaceIDUsageDescription must be present in Info.plist")
        XCTAssertFalse(
            (description ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty,
            "NSFaceIDUsageDescription must be non-empty"
        )
    }

    func testPlaceholderCardResourceBundled() {
        let url = Bundle.main.url(forResource: "placeholder-card", withExtension: "html")
        XCTAssertNotNil(url, "placeholder-card.html must be bundled in Sentinel.app")
    }

    func testGateEventSchemaDecoding() throws {
        let json = """
        {
          "id": "evt_1730",
          "caller": "ttmuse",
          "target": "openab",
          "action": "開 issue",
          "title": "P1 storage 營運改善計劃",
          "reason": "Capacity planning",
          "body_ref": "stub://body/1730",
          "scan": [
            { "category": "node_name", "count": 2 }
          ],
          "risk": "orange",
          "expiry": "2026-12-23T02:00:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let event = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(event.id, "evt_1730")
        XCTAssertEqual(event.caller, "ttmuse")
        XCTAssertEqual(event.target, "openab")
        XCTAssertEqual(event.action, "開 issue")
        XCTAssertEqual(event.scan.first?.category, "node_name")
        XCTAssertEqual(event.scan.first?.count, 2)
        XCTAssertEqual(event.risk, .orange)
    }
}
