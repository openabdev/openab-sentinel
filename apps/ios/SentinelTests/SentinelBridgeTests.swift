import CryptoKit
import XCTest
@testable import Sentinel

final class SentinelBridgeTests: XCTestCase {
    func testAllowedMethodsStrictlyLimitedToAllowlist() {
        XCTAssertEqual(SentinelBridge.allowedMethods, Set(["signDecision", "openEvent", "dismissExpired"]))
    }

    func testParseValidSignDecisionApprove() throws {
        let action = try SentinelBridge.parse(
            method: "signDecision",
            body: ["eventId": "evt_1730", "decision": "approve"]
        )
        XCTAssertEqual(action, .signDecision(SignDecisionRequest(eventId: "evt_1730", decision: .approve)))
    }

    func testParseValidSignDecisionDeny() throws {
        let action = try SentinelBridge.parse(
            method: "signDecision",
            body: ["eventId": "evt_1730", "decision": "deny"]
        )
        XCTAssertEqual(action, .signDecision(SignDecisionRequest(eventId: "evt_1730", decision: .deny)))
    }

    func testRejectsLegacyRejectDecisionValue() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(method: "signDecision", body: ["eventId": "evt_1730", "decision": "reject"])
        ) { error in
            guard case .invalidPayload = error as? BridgeError else {
                return XCTFail("Expected invalidPayload for legacy 'reject', got \(error)")
            }
        }
    }

    func testParseValidOpenEvent() throws {
        let action = try SentinelBridge.parse(
            method: "openEvent",
            body: ["id": "evt_1730"]
        )
        XCTAssertEqual(action, .openEvent(OpenEventRequest(id: "evt_1730")))
    }

    func testParseValidDismissExpired() throws {
        let action = try SentinelBridge.parse(
            method: "dismissExpired",
            body: ["id": "evt_exp_1"]
        )
        XCTAssertEqual(action, .dismissExpired(DismissExpiredRequest(id: "evt_exp_1")))
    }

    func testDismissExpiredRejectsEmptyId() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(method: "dismissExpired", body: ["id": "   "])
        ) { error in
            XCTAssertEqual(error as? BridgeError, .emptyIdentifier("id"))
        }
    }

    func testDismissExpiredRejectsUnexpectedFields() {
        XCTAssertThrowsError(
            try SentinelBridge.parse(method: "dismissExpired", body: ["id": "evt_exp_1", "decision": "deny"])
        ) { error in
            XCTAssertEqual(error as? BridgeError, .unexpectedFields(Set(["decision"])))
        }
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
            scan: .init(),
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
            deviceId: "ios-test-01",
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
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true),
            deviceId: "ios-test-01",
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
            keyID: "pk_0123456789abcdef",
            keySource: .simulatorSoftwareKey,
            signatureBase64: "MEUCIQDummyBase64==",
            ownerPresenceVerified: true,
            authMethodLabel: "Mock Face ID",
            simulated: true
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
          "payload_ref": "stub://body/1730",
          "scan": {
            "hits": {
              "node_name": 2,
              "internal_path": 1
            },
            "escalated": false
          },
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
        XCTAssertEqual(event.scan.hits["node_name"], 2)
        XCTAssertEqual(event.scan.hits["internal_path"], 1)
        XCTAssertFalse(event.scan.escalated)
        XCTAssertEqual(event.risk, .orange)
        XCTAssertNil(event.tierSource)
    }

    func testGateEventDecodesTierSourceAndScanHitsAndForwardsToSpa516() throws {
        let json = """
        {
          "id": "evt_516_pattern",
          "caller": "agent",
          "target": "openabdev/openab-sentinel",
          "action": "留言",
          "title": "Issue #516",
          "reason": "status update",
          "payload_ref": "sha256:abc",
          "scan": {
            "hits": {
              "infra_tailnet_ip": 1,
              "infra_tailnet_host": 1
            },
            "escalated": true
          },
          "risk": "orange",
          "tier_source": "pattern: infra_tailnet_ip, infra_tailnet_host",
          "expiry": "2026-12-29T05:00:00Z"
        }
        """.data(using: .utf8)!

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let event = try decoder.decode(GateEvent.self, from: json)
        XCTAssertEqual(event.scan.hits["infra_tailnet_ip"], 1)
        XCTAssertEqual(event.scan.hits["infra_tailnet_host"], 1)
        XCTAssertTrue(event.scan.escalated)
        XCTAssertEqual(event.tierSource, "pattern: infra_tailnet_ip, infra_tailnet_host")

        let js = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [event]))
        XCTAssertTrue(js.contains("tier_source"))
        XCTAssertTrue(js.contains("pattern: infra_tailnet_ip, infra_tailnet_host"))
        XCTAssertTrue(js.contains("infra_tailnet_ip"))
    }

    // MARK: - Face ID Policy (#130)

    func testFaceIDPolicyDefaultIsHighOnly() {
        XCTAssertEqual(FaceIDPolicy.default, .highOnly)
        XCTAssertEqual(
            FaceIDPolicy.allCases.map(\.displayName),
            [
                "全部決策都需要",
                "全部都不需要",
                "只有中高風險才需要",
                "只有高風險才需要"
            ]
        )
    }

    func testFaceIDPolicyMatrix4x3() {
        let matrix: [(FaceIDPolicy, GateEvent.RiskLevel, Bool)] = [
            // all
            (.all, .none, true),
            (.all, .orange, true),
            (.all, .red, true),
            // none
            (.none, .none, false),
            (.none, .orange, false),
            (.none, .red, false),
            // mediumAndHigh
            (.mediumAndHigh, .none, false),
            (.mediumAndHigh, .orange, true),
            (.mediumAndHigh, .red, true),
            // highOnly (default)
            (.highOnly, .none, false),
            (.highOnly, .orange, false),
            (.highOnly, .red, true)
        ]

        XCTAssertEqual(matrix.count, 12, "Matrix must cover all 4 x 3 policy x risk combinations")
        for (policy, risk, expected) in matrix {
            XCTAssertEqual(
                policy.requiresFaceID(for: risk),
                expected,
                "Policy \(policy.rawValue) for risk \(risk.rawValue) expected requiresFaceID=\(expected)"
            )
        }
    }

    @MainActor
    func testFaceIDPolicyPersistenceRoundTrip() throws {
        let suiteName = "com.ttmuse.sentinel.tests.faceid-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-policy-persist-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let state1 = AppState(
            signingService: MockSigningService(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        XCTAssertEqual(state1.faceIDPolicy, .highOnly, "Fresh install default must be highOnly")

        for policy in FaceIDPolicy.allCases {
            state1.faceIDPolicy = policy
            let state2 = AppState(
                signingService: MockSigningService(),
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                userDefaults: defaults
            )
            XCTAssertEqual(state2.faceIDPolicy, policy, "Policy \(policy.rawValue) must persist in UserDefaults")
        }
    }

    @MainActor
    func testAppStateSignDecisionHonorsAll12PolicyRiskCombinations() async throws {
        let cases: [(FaceIDPolicy, GateEvent.RiskLevel, Bool)] = [
            (.all, .none, true),
            (.all, .orange, true),
            (.all, .red, true),
            (.none, .none, false),
            (.none, .orange, false),
            (.none, .red, false),
            (.mediumAndHigh, .none, false),
            (.mediumAndHigh, .orange, true),
            (.mediumAndHigh, .red, true),
            (.highOnly, .none, false),
            (.highOnly, .orange, false),
            (.highOnly, .red, true)
        ]

        for (policy, risk, shouldInvokeBiometrics) in cases {
            let suiteName = "com.ttmuse.sentinel.tests.matrix-\(UUID().uuidString)"
            let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
            defer { defaults.removePersistentDomain(forName: suiteName) }

            let tempQueueURL = FileManager.default.temporaryDirectory
                .appendingPathComponent("sentinel-matrix-\(UUID().uuidString).json")
            defer { try? FileManager.default.removeItem(at: tempQueueURL) }

            let mockSigning = MockSigningService()
            let state = AppState(
                signingService: mockSigning,
                gateClient: AcceptingGateClient(),
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                userDefaults: defaults
            )
            state.endpoint = "https://sentinel.example.test"
            let event = GateEvent(
                id: "evt_\(policy.rawValue)_\(risk.rawValue)",
                caller: "ttmuse",
                target: "openab",
                action: "開 issue",
                title: "Matrix Test",
                reason: "Verify Face ID policy",
                bodyRef: nil,
                scan: .init(),
                risk: risk,
                expiry: Date().addingTimeInterval(3600)
            )
            state.events = [event]
            state.faceIDPolicy = policy

            await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .approve))

            XCTAssertEqual(state.decisionHistory.count, 1, "Decision should be recorded for \(policy)/\(risk)")
            let recorded = try XCTUnwrap(state.decisionHistory.first)
            if shouldInvokeBiometrics {
                XCTAssertEqual(mockSigning.authenticateCallCount, 1, "Expected biometrics call for \(policy)/\(risk)")
                XCTAssertTrue(recorded.ownerPresenceVerified, "Expected verified=true for \(policy)/\(risk)")
                XCTAssertEqual(recorded.authMethodLabel, "Mock Face ID")
            } else {
                XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Expected NO biometrics call for \(policy)/\(risk)")
                XCTAssertFalse(recorded.ownerPresenceVerified, "Bypassed decision MUST set ownerPresenceVerified = false for \(policy)/\(risk)")
                XCTAssertEqual(recorded.authMethodLabel, LocalAuthSigningService.policyBypassAuthMethodLabel)
                XCTAssertFalse(recorded.authMethodLabel.contains("Face ID"))
                XCTAssertFalse(recorded.authMethodLabel.contains("Touch ID"))
            }
        }
    }

    @MainActor
    func testFaceIDPolicyChangeTakesEffectImmediatelyAndFailsClosedWhenUnavailable() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.failclosed-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-failclosed-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let service = LocalAuthSigningService(
            allowUnavailableFallback: false,
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true),
            deviceId: "ios-test-01",
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )
        let state = AppState(
            signingService: service,
            gateClient: AcceptingGateClient(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.endpoint = "https://sentinel.example.test"
        let orangeEvent = GateEvent(
            id: "evt_orange_fc",
            caller: "ttmuse",
            target: "openab",
            action: "開 issue",
            title: "Orange",
            reason: "Test",
            bodyRef: nil,
            scan: .init(hits: ["node_name": 1], escalated: false),
            risk: .orange,
            expiry: Date().addingTimeInterval(3600)
        )
        let redEvent = GateEvent(
            id: "evt_red_fc",
            caller: "ttmuse",
            target: "openab-sentinel",
            action: "開 PR",
            title: "Red",
            reason: "Test",
            bodyRef: nil,
            scan: .init(hits: ["credential_pattern": 1], escalated: true),
            risk: .red,
            expiry: Date().addingTimeInterval(3600)
        )
        state.events = [orangeEvent, redEvent]

        // Default is highOnly: orange signs without Face ID (honest provenance), red fails closed.
        await state.signDecision(request: SignDecisionRequest(eventId: orangeEvent.id, decision: .approve))
        XCTAssertEqual(state.decisionHistory.count, 1)
        XCTAssertFalse(state.decisionHistory[0].ownerPresenceVerified)
        XCTAssertEqual(state.decisionHistory[0].authMethodLabel, LocalAuthSigningService.policyBypassAuthMethodLabel)

        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
        XCTAssertEqual(state.decisionHistory.count, 1, "Red event must fail closed when Face ID required and unavailable")
        XCTAssertTrue(state.statusBannerIsError, "Fail-closed error must show error banner")
        XCTAssertTrue(state.events.contains(where: { $0.id == redEvent.id }), "Red event must stay in queue on fail-closed error")

        // Switch policy to none: takes effect immediately without restart, red signs without Face ID.
        state.faceIDPolicy = .none
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
        XCTAssertEqual(state.decisionHistory.count, 2)
        XCTAssertEqual(state.decisionHistory[0].eventId, redEvent.id)
        XCTAssertFalse(state.decisionHistory[0].ownerPresenceVerified)
        XCTAssertEqual(state.decisionHistory[0].authMethodLabel, LocalAuthSigningService.policyBypassAuthMethodLabel)
    }

    @MainActor
    func testUnknownEventRiskFailsClosedUnderHighOnly() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.unknownrisk-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-unknownrisk-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let mockSigning = MockSigningService()
        let state = AppState(
            signingService: mockSigning,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.events = []
        state.faceIDPolicy = .highOnly

        await state.signDecision(request: SignDecisionRequest(eventId: "evt_missing", decision: .approve))
        XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Absent event ID must be discarded inertly without invoking Face ID (#220)")
        XCTAssertTrue(state.decisionHistory.isEmpty)
        XCTAssertEqual(state.statusBanner, L10n.t("detail_removed_remotely_banner", state.appLanguage))
        XCTAssertFalse(state.statusBannerIsError)
    }

    @MainActor
    func testOpenEventUnknownIdDefaultsToRedAndFailsClosedUnderHighOnly() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.openunknown-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-openunknown-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        // First verify with MockSigningService that biometrics are invoked.
        let mockSigning = MockSigningService()
        let state = AppState(
            signingService: mockSigning,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.events = []
        state.faceIDPolicy = .highOnly

        state.openEvent(id: "evt_unknown_xyz")
        XCTAssertNil(state.selectedEventForDetail, "openEvent must not synthesize an actionable placeholder for missing/retired event IDs")
        XCTAssertEqual(state.statusBanner, L10n.t("detail_removed_remotely_banner", state.appLanguage))
        XCTAssertFalse(state.statusBannerIsError)

        await state.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_xyz", decision: .approve))
        XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Absent event must be discarded inertly without invoking Face ID (#220)")
        XCTAssertTrue(state.decisionHistory.isEmpty)

        // Next verify with LocalAuthSigningService (no fallback) that it fails closed when biometrics are unavailable.
        let failClosedService = LocalAuthSigningService(
            allowUnavailableFallback: false,
            deviceId: "ios-test-01",
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )
        let failClosedState = AppState(
            signingService: failClosedService,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        failClosedState.events = []
        failClosedState.faceIDPolicy = .highOnly
        failClosedState.openEvent(id: "evt_unknown_xyz")
        XCTAssertNil(failClosedState.selectedEventForDetail)

        let historyBefore = failClosedState.decisionHistory.count
        await failClosedState.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_xyz", decision: .approve))
        XCTAssertEqual(failClosedState.decisionHistory.count, historyBefore, "Absent/retired event must NOT record a decision")
        XCTAssertEqual(failClosedState.statusBanner, L10n.t("detail_removed_remotely_banner", failClosedState.appLanguage))
        XCTAssertFalse(failClosedState.statusBannerIsError)
    }

    // MARK: - Reject / Deny Never Requires Face ID (#137 / #136)

    @MainActor
    func testRejectNeverRequiresFaceIDAcrossAllPoliciesAndRiskLevels() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.reject-matrix-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-reject-matrix-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        for policy in FaceIDPolicy.allCases {
            for risk in GateEvent.RiskLevel.allCases {
                let mockSigning = MockSigningService()
                let state = AppState(
                    signingService: mockSigning,
                    gateClient: AcceptingGateClient(),
                    decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                    userDefaults: defaults
                )
                state.endpoint = "https://sentinel.example.test"
                state.faceIDPolicy = policy
                let event = GateEvent(
                    id: "evt_deny_\(policy.rawValue)_\(risk.rawValue)",
                    caller: "ttmuse",
                    target: "openab",
                    action: "開 PR",
                    title: "Deny Test",
                    reason: "Verify deny never invokes Face ID",
                    bodyRef: nil,
                    scan: .init(),
                    risk: risk,
                    expiry: Date().addingTimeInterval(3600)
                )
                state.events = [event]

                await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .deny))
                XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Deny must never invoke biometrics for \(policy)/\(risk)")
                XCTAssertEqual(state.decisionHistory.first?.decision, .deny)
                XCTAssertFalse(state.decisionHistory.first?.ownerPresenceVerified ?? true)
                XCTAssertEqual(state.decisionHistory.first?.authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
            }
        }
    }

    @MainActor
    func testRejectUnknownEventAfterOpenEventBypassesFaceID() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.reject-unknown-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-reject-unknown-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let mockSigning = MockSigningService()
        let state = AppState(
            signingService: mockSigning,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.events = []
        state.faceIDPolicy = .all
        state.openEvent(id: "evt_unknown_reject_xyz")
        XCTAssertNil(state.selectedEventForDetail, "openEvent must not synthesize an actionable placeholder for missing/retired event IDs")

        await state.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_reject_xyz", decision: .deny))
        XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Deny of absent/retired event must NOT invoke Face ID")
        XCTAssertTrue(state.decisionHistory.isEmpty, "Deny of absent/retired event must be inert local discard only (#220)")
        XCTAssertEqual(state.statusBanner, L10n.t("detail_removed_remotely_banner", state.appLanguage))
        XCTAssertFalse(state.statusBannerIsError)
    }

    @MainActor
    func testRejectSucceedsWhenBiometricsUnavailableAndApproveRedStillFailsClosed() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.reject-unavail-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-reject-unavail-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let failClosedService = LocalAuthSigningService(
            allowUnavailableFallback: false,
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true),
            deviceId: "ios-test-01",
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )

        // Direct service call: deny must NOT throw even when requireOwnerPresence: true is passed.
        let directSigned = try await failClosedService.signDecision(
            eventId: "evt_direct_reject",
            decision: .deny,
            requireOwnerPresence: true
        )
        XCTAssertFalse(directSigned.ownerPresenceVerified)
        XCTAssertEqual(directSigned.authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
        XCTAssertFalse(directSigned.authMethodLabel.contains("Face ID"))
        XCTAssertFalse(directSigned.authMethodLabel.contains("Touch ID"))

        // AppState flow: approve red fails closed under .all and .highOnly; deny red succeeds immediately.
        let state = AppState(
            signingService: failClosedService,
            gateClient: AcceptingGateClient(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.endpoint = "https://sentinel.example.test"
        let redEvent = GateEvent(
            id: "evt_red_reject_vs_approve",
            caller: "ttmuse",
            target: "openab",
            action: "合併 PR",
            title: "Red Event Test",
            reason: "Verify fail-closed approve vs always-open deny",
            bodyRef: nil,
            scan: .init(hits: ["credential_pattern": 1], escalated: true),
            risk: .red,
            expiry: Date().addingTimeInterval(3600)
        )
        state.events = [redEvent]

        for policy in [FaceIDPolicy.all, FaceIDPolicy.highOnly] {
            state.faceIDPolicy = policy
            await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
            XCTAssertEqual(state.decisionHistory.count, 0, "Approve .red under \(policy) must fail closed when biometrics unavailable")
            XCTAssertTrue(state.statusBannerIsError, "Fail-closed approve error must set statusBannerIsError = true")
            XCTAssertTrue(state.events.contains(where: { $0.id == redEvent.id }))
        }

        state.faceIDPolicy = .all
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .deny))
        XCTAssertEqual(state.decisionHistory.count, 1, "Deny .red under .all must succeed even when biometrics unavailable")
        XCTAssertFalse(state.statusBannerIsError)
        XCTAssertFalse(state.decisionHistory[0].ownerPresenceVerified)
        XCTAssertEqual(state.decisionHistory[0].authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
        XCTAssertFalse(state.events.contains(where: { $0.id == redEvent.id }))
    }

    // MARK: - Frozen #135 Contract & #136 Device Key Signing

    func testRFC3339TimestampHasSecondsPrecisionAndTrailingZ() {
        let date = Date(timeIntervalSince1970: 1_798_045_200.789)
        let formatted = DecisionCanonicalPayload.formatRFC3339UTCSeconds(date)
        XCTAssertTrue(formatted.hasSuffix("Z"), "RFC 3339 timestamp must end with Z")
        XCTAssertFalse(formatted.contains("."), "RFC 3339 timestamp must not contain fractional seconds")
        XCTAssertEqual(formatted.count, 20, "Expected YYYY-MM-DDTHH:MM:SSZ")
    }

    func testCanonicalPreimageByteForByteAndRejectsNewlineInjection() throws {
        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: "sentinel.example.com",
            deviceId: "dev_01",
            keyId: "pk_deadbeef01020304",
            decisionId: "dec_1234",
            eventId: "evt_5678",
            decision: .approve,
            signedAt: "2026-12-23T17:00:00Z"
        )
        let expected =
            "sentinel-gate-decision-v1\n" +
            "sentinel.example.com\n" +
            "dev_01\n" +
            "pk_deadbeef01020304\n" +
            "dec_1234\n" +
            "evt_5678\n" +
            "approve\n" +
            "2026-12-23T17:00:00Z\n"
        XCTAssertEqual(preimage, Data(expected.utf8))

        // Rejects LF and CR injection in any field.
        for bad in ["bad\nvalue", "bad\rvalue", "bad\r\nvalue"] {
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: bad, deviceId: "dev_01", keyId: "pk_1", decisionId: "dec_1", eventId: "evt_1", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "rp", deviceId: bad, keyId: "pk_1", decisionId: "dec_1", eventId: "evt_1", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "rp", deviceId: "dev_01", keyId: bad, decisionId: "dec_1", eventId: "evt_1", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "rp", deviceId: "dev_01", keyId: "pk_1", decisionId: bad, eventId: "evt_1", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "rp", deviceId: "dev_01", keyId: "pk_1", decisionId: "dec_1", eventId: bad, decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "rp", deviceId: "dev_01", keyId: "pk_1", decisionId: "dec_1", eventId: "evt_1", decision: .approve, signedAt: bad))
        }
    }

    func testPublicKeyEncodesTo65ByteUncompressedX963() throws {
        let store = SoftwareDeviceKeyStore()
        let info = try store.enrollNewKey()
        XCTAssertEqual(info.keySource, .simulatorSoftwareKey)
        let x963 = try XCTUnwrap(Data(base64Encoded: info.publicKeyX963Base64))
        XCTAssertEqual(x963.count, 65, "Uncompressed ANSI X9.63 P-256 public key must be 65 bytes")
        XCTAssertEqual(x963.first, 0x04, "Uncompressed ANSI X9.63 P-256 public key must start with 0x04")
        _ = try P256.Signing.PublicKey(x963Representation: x963)
    }

    func testSignedDecisionDERVerifiesAndFailsOnTamperedFields() async throws {
        let store = SoftwareDeviceKeyStore()
        let keyInfo = try store.enrollNewKey()
        let x963 = try XCTUnwrap(Data(base64Encoded: keyInfo.publicKeyX963Base64))
        let publicKey = try P256.Signing.PublicKey(x963Representation: x963)

        let service = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: store,
            rpId: "sentinel.test",
            deviceId: "ios-sim-01",
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )

        let signed = try await service.signDecision(eventId: "evt_golden_1", decision: .approve)
        let wire = signed.wireRequest

        // Must never contain stub key strings anywhere in production signing output.
        XCTAssertFalse(signed.keyID.contains("[stub key]"))
        XCTAssertFalse(signed.signatureBase64.contains("[stub key]"))
        XCTAssertFalse(wire.keyId.contains("[stub key]"))
        XCTAssertFalse(wire.signatureDerB64.contains("[stub key]"))
        XCTAssertTrue(wire.simulated, "Simulator software key / fallback decision must be marked simulated=true")

        let sigDER = try XCTUnwrap(Data(base64Encoded: wire.signatureDerB64))
        let signature = try P256.Signing.ECDSASignature(derRepresentation: sigDER)

        let validPreimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: "sentinel.test",
            deviceId: "ios-sim-01",
            keyId: wire.keyId,
            decisionId: wire.decisionId,
            eventId: wire.eventId,
            decision: wire.decision,
            signedAt: wire.signedAt
        )
        XCTAssertTrue(publicKey.isValidSignature(signature, for: validPreimage))

        // Tampering with any field (including key_id) must fail signature verification.
        let tamperedCases: [(String, String, String, String, String, DecisionKind, String)] = [
            ("evil.test", wire.deviceId, wire.keyId, wire.decisionId, wire.eventId, wire.decision, wire.signedAt),
            ("sentinel.test", "other-dev", wire.keyId, wire.decisionId, wire.eventId, wire.decision, wire.signedAt),
            ("sentinel.test", wire.deviceId, "pk_tampered", wire.decisionId, wire.eventId, wire.decision, wire.signedAt),
            ("sentinel.test", wire.deviceId, wire.keyId, "tampered-dec", wire.eventId, wire.decision, wire.signedAt),
            ("sentinel.test", wire.deviceId, wire.keyId, wire.decisionId, "tampered-evt", wire.decision, wire.signedAt),
            ("sentinel.test", wire.deviceId, wire.keyId, wire.decisionId, wire.eventId, .deny, wire.signedAt),
            ("sentinel.test", wire.deviceId, wire.keyId, wire.decisionId, wire.eventId, wire.decision, "2099-01-01T00:00:00Z")
        ]
        for (rp, dev, kId, decId, evtId, dec, ts) in tamperedCases {
            let tampered = try DecisionCanonicalPayload.buildPreimage(
                rpId: rp,
                deviceId: dev,
                keyId: kId,
                decisionId: decId,
                eventId: evtId,
                decision: dec,
                signedAt: ts
            )
            XCTAssertFalse(publicKey.isValidSignature(signature, for: tampered))
        }
    }

    func testSignedDecisionRequestWireJSONMatchesFrozen135Contract() async throws {
        let store = SoftwareDeviceKeyStore()
        _ = try store.enrollNewKey()
        let service = LocalAuthSigningService(
            allowUnavailableFallback: false,
            keyStore: store,
            rpId: "sentinel.test",
            deviceId: "ios-sim-02",
            biometricsAvailabilityOverride: { (false, "No biometrics") }
        )

        // Deny never requires Face ID, even when biometrics are unavailable.
        let signed = try await service.signDecision(eventId: "evt_wire_1", decision: .deny, requireOwnerPresence: true)
        let data = try JSONEncoder().encode(signed.wireRequest)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])

        let expectedKeys: Set<String> = [
            "rp_id",
            "device_id",
            "key_id",
            "decision_id",
            "event_id",
            "decision",
            "signed_at",
            "signature_der_b64",
            "owner_presence_verified",
            "simulated"
        ]
        XCTAssertEqual(Set(obj.keys), expectedKeys, "SignedDecisionRequest wire JSON must match frozen #138 types.rs exactly")
        XCTAssertEqual(obj["rp_id"] as? String, "sentinel.test")
        XCTAssertEqual(obj["event_id"] as? String, "evt_wire_1")
        XCTAssertEqual(obj["decision"] as? String, "deny")
        XCTAssertEqual(obj["device_id"] as? String, "ios-sim-02")
        XCTAssertEqual(obj["owner_presence_verified"] as? Bool, false)
        XCTAssertEqual(obj["simulated"] as? Bool, true)
        XCTAssertNotNil(obj["decision_id"] as? String)
        XCTAssertNotNil(obj["signed_at"] as? String)
        XCTAssertNotNil(obj["key_id"] as? String)
        XCTAssertNotNil(obj["signature_der_b64"] as? String)
        XCTAssertNil(obj["v"])
        XCTAssertNil(obj["auth_method"])
        XCTAssertNil(obj["signature"])
    }

    @MainActor
    func testDenyDecisionNeverInvokesBiometricsUnderAllPolicy() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.deny-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-deny-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let mockSigning = MockSigningService()
        let state = AppState(
            signingService: mockSigning,
            gateClient: AcceptingGateClient(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.endpoint = "https://sentinel.example.test"
        state.faceIDPolicy = .all
        let redEvent = GateEvent(
            id: "evt_red_deny",
            caller: "agent-runner",
            target: "openab-sentinel",
            action: "開 PR",
            title: "Red Deny Test",
            reason: "Deny must never require Face ID",
            bodyRef: nil,
            scan: .init(hits: ["credential_pattern": 1], escalated: true),
            risk: .red,
            expiry: Date().addingTimeInterval(3600)
        )
        state.events = [redEvent]

        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .deny))
        XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Deny decision must never invoke biometrics even under .all policy")
        XCTAssertEqual(state.decisionHistory.count, 1)
        XCTAssertEqual(state.decisionHistory.first?.decision, .deny)
        XCTAssertEqual(state.decisionHistory.first?.ownerPresenceVerified, false)
    }

    func testUnenrolledSoftwareKeyStoreFailsClosedWithoutSilentRegeneration() async {
        let store = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: false)
        XCTAssertThrowsError(try store.loadExistingKeyInfo()) { error in
            XCTAssertEqual(error as? SigningError, .keyNotEnrolled)
        }
        let service = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: store,
            deviceId: "ios-test-01",
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        do {
            _ = try await service.signDecision(eventId: "evt_no_key", decision: .deny)
            XCTFail("Expected keyNotEnrolled when no key is enrolled")
        } catch let error as SigningError {
            XCTAssertEqual(error, .keyNotEnrolled)
        } catch {
            XCTFail("Unexpected error: \(error)")
        }
    }

    func testEmptyAndWhitespacePreimageFieldsRejected() {
        for empty in ["", "   ", "\t"] {
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: empty, deviceId: "d", keyId: "k", decisionId: "dec", eventId: "e", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "r", deviceId: empty, keyId: "k", decisionId: "dec", eventId: "e", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "r", deviceId: "d", keyId: empty, decisionId: "dec", eventId: "e", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "r", deviceId: "d", keyId: "k", decisionId: empty, eventId: "e", decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "r", deviceId: "d", keyId: "k", decisionId: "dec", eventId: empty, decision: .approve, signedAt: "2026-12-23T17:00:00Z"))
            XCTAssertThrowsError(try DecisionCanonicalPayload.buildPreimage(rpId: "r", deviceId: "d", keyId: "k", decisionId: "dec", eventId: "e", decision: .approve, signedAt: empty))
        }
    }

    func testUnpairedDeviceFailsClosedEvenWithEnrolledKey() async throws {
        let store = SoftwareDeviceKeyStore()
        _ = try store.enrollNewKey()
        let service = LocalAuthSigningService(
            allowUnavailableFallback: true,
            keyStore: store,
            biometricsAvailabilityOverride: { (false, "Simulator") }
        )
        XCTAssertFalse(service.isPaired)
        do {
            _ = try await service.signDecision(eventId: "evt_unpaired", decision: .deny)
            XCTFail("Expected deviceNotPaired error when deviceId is unpaired default")
        } catch let error as SigningError {
            XCTAssertEqual(error, .deviceNotPaired)
        }
    }

    func testInvalidDERSignaturesRejected() throws {
        let store = SoftwareDeviceKeyStore()
        let info = try store.enrollNewKey()
        let x963 = try XCTUnwrap(Data(base64Encoded: info.publicKeyX963Base64))
        let pub = try P256.Signing.PublicKey(x963Representation: x963)
        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: "sentinel.tailnet.ts.net",
            deviceId: "dev_1",
            keyId: info.keyID,
            decisionId: "dec_1",
            eventId: "evt_1",
            decision: .approve,
            signedAt: "2026-12-23T17:00:00Z"
        )
        let validDER = try store.sign(preimage: preimage)
        XCTAssertTrue(pub.isValidSignature(try P256.Signing.ECDSASignature(derRepresentation: validDER), for: preimage))

        // Flipped byte inside valid DER fails verification.
        var flipped = validDER
        flipped[flipped.count - 1] ^= 0x01
        if let flippedSig = try? P256.Signing.ECDSASignature(derRepresentation: flipped) {
            XCTAssertFalse(pub.isValidSignature(flippedSig, for: preimage))
        }

        // Empty / truncated / garbage bytes fail DER decoding.
        for bad in [Data(), validDER.prefix(10), Data("not-a-der-signature".utf8)] {
            XCTAssertThrowsError(try P256.Signing.ECDSASignature(derRepresentation: bad))
        }
    }

    func testDeviceKeyInfoUsesFrozen138PublicKeyFieldName() throws {
        let store = SoftwareDeviceKeyStore()
        let info = try store.enrollNewKey()
        let data = try JSONEncoder().encode(info)
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        XCTAssertNotNil(obj["public_key_x963_b64"])
        XCTAssertNil(obj["public_key_x963"])
    }

    func testCrossLanguageOpenSSLP256KnownAnswerVector() throws {
        // Independently generated and verified with `openssl dgst -sha256 -sign / -verify` (prime256v1, ASN.1 DER).
        let pubX963B64 = "BOgxfy0qGxmZZWG4nysAFOq4EizSFSNED7xuqCJP/Qb7e68j1FErcztMmBLEr4w+QiVo4pgm2CzBORWDaD5XK5o="
        let sigDERB64 = "MEQCIGBExdN4i4xCTw+1/gZfqe3iObmokakyCHS8bqLBGyBOAiBrNXO1MC+3FtjZeDZAiEMf49xf0rLMdlZGdk9rtvR3GA=="

        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: "sentinel.tailnet.ts.net",
            deviceId: "dev_iphone_1",
            keyId: "key_se_1",
            decisionId: "dec_golden_001",
            eventId: "evt_golden_001",
            decision: .approve,
            signedAt: "2026-12-23T17:00:00Z"
        )
        let pubBytes = try XCTUnwrap(Data(base64Encoded: pubX963B64))
        XCTAssertEqual(pubBytes.count, 65)
        XCTAssertEqual(pubBytes.first, 0x04)
        let pubKey = try P256.Signing.PublicKey(x963Representation: pubBytes)

        let sigBytes = try XCTUnwrap(Data(base64Encoded: sigDERB64))
        let sig = try P256.Signing.ECDSASignature(derRepresentation: sigBytes)

        XCTAssertTrue(pubKey.isValidSignature(sig, for: preimage))
    }

    @MainActor
    func testSignDecisionFailureIncrementsCardRenderRevisionAndForcesWebViewRepush() async throws {
        let suiteName = "com.ttmuse.sentinel.tests.rev-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-rev-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let redEvent = GateEvent(
            id: "evt_red_retry",
            caller: "ttmuse",
            target: "openab-sentinel",
            action: "開 PR",
            title: "Red retry",
            reason: "Test",
            bodyRef: nil,
            scan: .init(hits: ["credential_pattern": 1], escalated: true),
            risk: .red,
            expiry: Date().addingTimeInterval(3600)
        )
        let signing = LocalAuthSigningService(
            allowUnavailableFallback: false,
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true),
            deviceId: "ios-test-01",
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )
        let state = AppState(
            signingService: signing,
            gateClient: AcceptingGateClient(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        state.endpoint = "https://sentinel.example.test"
        state.events = [redEvent]
        state.faceIDPolicy = .highOnly

        let coordinator = SentinelWebView.Coordinator(
            onSignDecision: { _ in },
            onOpenEvent: { _ in },
            onDismissExpired: { _ in },
            onRejectMessage: { _, _ in }
        )
        coordinator.lastEvents = state.events
        coordinator.lastThemeID = state.themeID
        coordinator.lastSwapSwipeDirection = state.swapSwipeDirection
        coordinator.lastCardRenderRevision = state.cardRenderRevision

        // Pure destination switch / drawer open with unchanged inputs must not force re-push.
        XCTAssertFalse(
            coordinator.shouldPushState(
                events: state.events,
                themeID: state.themeID,
                swapSwipeDirection: state.swapSwipeDirection,
                cardRenderRevision: state.cardRenderRevision
            ),
            "Unchanged inputs must skip redundant pushState calls"
        )

        // Failed / canceled signing keeps the event queued and bumps cardRenderRevision.
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
        XCTAssertEqual(state.cardRenderRevision, 1, "Failed/canceled sign must increment cardRenderRevision")
        XCTAssertTrue(state.statusBannerIsError, "Failed/canceled sign must show error banner")
        XCTAssertTrue(state.events.contains(where: { $0.id == redEvent.id }), "Event must stay in queue for retry")
        XCTAssertTrue(
            coordinator.shouldPushState(
                events: state.events,
                themeID: state.themeID,
                swapSwipeDirection: state.swapSwipeDirection,
                cardRenderRevision: state.cardRenderRevision
            ),
            "Incremented cardRenderRevision must force WebView re-push so swiped-off card is restored for retry"
        )

        // Sync coordinator after forced re-push; a second failure bumps again.
        coordinator.lastCardRenderRevision = state.cardRenderRevision
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
        XCTAssertEqual(state.cardRenderRevision, 2, "Repeated failure must keep incrementing cardRenderRevision")
        XCTAssertTrue(
            coordinator.shouldPushState(
                events: state.events,
                themeID: state.themeID,
                swapSwipeDirection: state.swapSwipeDirection,
                cardRenderRevision: state.cardRenderRevision
            ),
            "Each failure must trigger another forced re-push"
        )

        // Successful retry (policy .none) removes the event without bumping cardRenderRevision.
        state.faceIDPolicy = .none
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .approve))
        XCTAssertEqual(state.cardRenderRevision, 2, "Successful sign should not bump cardRenderRevision")
        XCTAssertFalse(state.events.contains(where: { $0.id == redEvent.id }))
        XCTAssertEqual(state.decisionHistory.count, 1)
    }

    func testGateEventVisibilityDisplayLabelOmitsUnknown() throws {
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)

        let priv = GateEvent(
            id: "evt-priv", caller: "agent", target: "org/repo", action: "開 Issue",
            title: "T", reason: "R", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate,
            visibility: "private"
        )
        XCTAssertEqual(priv.visibilityDisplayLabel, "私人 repo")

        let pub = GateEvent(
            id: "evt-pub", caller: "agent", target: "org/repo", action: "開 Issue",
            title: "T", reason: "R", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate,
            visibility: "public"
        )
        XCTAssertEqual(pub.visibilityDisplayLabel, "公開 repo")

        let missing = GateEvent(
            id: "evt-unknown", caller: "agent", target: "org/repo", action: "開 Issue",
            title: "T", reason: "R", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate,
            visibility: nil
        )
        XCTAssertNil(missing.visibilityDisplayLabel, "Unknown visibility must not default to 公開 repo")

        let jsonMissing = """
        {"id":"evt-dec","caller":"a","target":"o/r","action":"act","title":"T","reason":"R","scan":{"hits":{},"escalated":false},"risk":"none","expiry":"2026-12-26T12:00:00Z"}
        """
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let decoded = try decoder.decode(GateEvent.self, from: Data(jsonMissing.utf8))
        XCTAssertNil(decoded.visibility)
        XCTAssertNil(decoded.visibilityDisplayLabel)

        let jsonPrivate = """
        {"id":"evt-dec-p","caller":"a","target":"o/r","action":"act","title":"T","reason":"R","visibility":"private","scan":{"hits":{},"escalated":false},"risk":"none","expiry":"2026-12-26T12:00:00Z"}
        """
        let decodedPriv = try decoder.decode(GateEvent.self, from: Data(jsonPrivate.utf8))
        XCTAssertEqual(decodedPriv.visibility, "private")
        XCTAssertEqual(decodedPriv.visibilityDisplayLabel, "私人 repo")
    }

    func testGateEventIsReasonMissingDetection() {
        let baseDate = Date(timeIntervalSince1970: 1_700_000_000)

        let empty = GateEvent(
            id: "e1", caller: "a", target: "o/r", action: "act",
            title: "T", reason: "", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate
        )
        XCTAssertTrue(empty.isReasonMissing)

        let whitespace = GateEvent(
            id: "e2", caller: "a", target: "o/r", action: "act",
            title: "T", reason: "   \n\t ", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate
        )
        XCTAssertTrue(whitespace.isReasonMissing)

        let sentinelMissing = GateEvent(
            id: "e3", caller: "a", target: "o/r", action: "act",
            title: "T", reason: "未提供理由", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate
        )
        XCTAssertTrue(sentinelMissing.isReasonMissing)

        let provided = GateEvent(
            id: "e4", caller: "a", target: "o/r", action: "act",
            title: "T", reason: "Fix CI timeout", bodyRef: nil, scan: .init(), risk: .none, expiry: baseDate
        )
        XCTAssertFalse(provided.isReasonMissing)
    }

    func testPlaceholderCardHTMLUsesLabeledReasonAndOmitsUnknownVisibility() throws {
        let htmlURL = try XCTUnwrap(
            Bundle(for: AppState.self).url(forResource: "placeholder-card", withExtension: "html"),
            "placeholder-card.html must be bundled"
        )
        let html = try String(contentsOf: htmlURL, encoding: .utf8)
        XCTAssertTrue(html.contains("理由（agent 自述）"))
        XCTAssertTrue(html.contains("未提供理由"))
        XCTAssertTrue(html.contains("sg-reason-missing"))
        XCTAssertFalse(html.contains("event.visibility || '公開 repo'"), "Must not default missing visibility to 公開 repo")
        XCTAssertFalse(html.contains("body[data-theme=\"style-b\"] .sg-reason {"), "Reason styles must be unscoped for Style A parity")
    }
}

private final class AcceptingGateClient: GateDiscoveryAndDecisionClientProtocol {
    func discoverGate(endpointRaw: String) async throws -> WellKnownConfig {
        throw PairingError.invalidResponse("unused")
    }

    func fetchPendingEvents(
        endpointRaw: String,
        bearerToken: String?,
        locale: String?
    ) async throws -> [GateEvent] {
        []
    }

    func submitDecision(
        _ request: SignedDecisionRequest,
        endpointRaw: String
    ) async throws -> DecisionOutcomeResponse {
        DecisionOutcomeResponse(
            decisionId: request.decisionId,
            eventId: request.eventId,
            decision: request.decision,
            status: request.decision == .approve ? .approved : .denied,
            idempotentReplay: false,
            ownerPresenceVerified: request.ownerPresenceVerified,
            resolvedAt: request.signedAt
        )
    }
}
