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

    func testJsonStringLiteralEscapesHostileInputs() throws {
        let hostile = "evt\"1'\\line1\nline2</script><script>alert(1)</script>"
        let literal = SentinelBridge.jsonStringLiteral(hostile)

        // Must be a valid JSON string literal and never contain raw </script> or raw newlines.
        XCTAssertFalse(literal.contains("</script>"), "JSON literal must not contain raw </script>")
        XCTAssertFalse(literal.contains("</"), "JSON literal must escape </ sequences")
        XCTAssertFalse(literal.contains("\n"), "JSON literal must escape newlines")
        XCTAssertTrue(literal.hasPrefix("\"") && literal.hasSuffix("\""), "JSON literal must be quoted")

        let decoded = try JSONDecoder().decode(String.self, from: Data(literal.utf8))
        XCTAssertEqual(decoded, hostile, "Round-tripping JSON literal must preserve original string")
    }

    func testSetEventsJavaScriptSafelyEncodesHostileEvent() throws {
        let hostileId = "evt\"'\\\n</script>"
        let hostileTitle = "Bad \"title\" 'here' \\ \n </script><img src=x onerror=alert(1)>"
        let event = GateEvent(
            id: hostileId,
            caller: "attacker",
            target: "repo",
            action: "open",
            title: hostileTitle,
            reason: "reason\n</script>",
            bodyRef: nil,
            scan: [],
            risk: .red,
            expiry: Date(timeIntervalSince1970: 1_700_000_000)
        )

        let js = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [event]))
        XCTAssertFalse(js.contains("</script>"), "Generated JS must not contain raw </script>")
        XCTAssertFalse(js.contains("</"), "Generated JS must escape </ sequences")
        XCTAssertFalse(js.contains("\n"), "Generated JS must not contain raw newlines")

        let prefix = "window.SentinelApp && typeof window.SentinelApp.setEvents === 'function' && window.SentinelApp.setEvents("
        let suffix = ");"
        XCTAssertTrue(js.hasPrefix(prefix) && js.hasSuffix(suffix))
        let jsonSlice = String(js.dropFirst(prefix.count).dropLast(suffix.count))

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode([GateEvent].self, from: Data(jsonSlice.utf8))
        XCTAssertEqual(decoded.count, 1)
        XCTAssertEqual(decoded[0].id, hostileId)
        XCTAssertEqual(decoded[0].title, hostileTitle)
    }

    func testLocalAuthSigningServiceDefaultDisablesFallback() {
        let service = LocalAuthSigningService()
        XCTAssertFalse(service.allowUnavailableFallback, "Production default must not allow biometrics-unavailable fallback")
    }

    func testSignDecisionThrowsWhenBiometricsUnavailableAndFallbackDisabled() async {
        let service = LocalAuthSigningService(
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )
        XCTAssertFalse(service.allowUnavailableFallback)

        do {
            _ = try await service.signDecision(eventId: "evt_1730", decision: .approve)
            XCTFail("Expected biometricsUnavailable error when fallback is disabled")
        } catch let error as SigningError {
            XCTAssertEqual(error, .biometricsUnavailable("No biometrics enrolled"))
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testSignDecisionFallbackMarksOwnerPresenceUnverified() async throws {
        let service = LocalAuthSigningService(
            allowUnavailableFallback: true,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        let decision = try await service.signDecision(eventId: "evt_1730", decision: .approve)
        XCTAssertFalse(decision.ownerPresenceVerified, "Fallback decision must NOT set ownerPresenceVerified = true")
        XCTAssertEqual(decision.authMethodLabel, LocalAuthSigningService.fallbackAuthMethodLabel)
        XCTAssertFalse(decision.authMethodLabel.contains("Face ID"))
        XCTAssertFalse(decision.authMethodLabel.contains("Touch ID"))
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
