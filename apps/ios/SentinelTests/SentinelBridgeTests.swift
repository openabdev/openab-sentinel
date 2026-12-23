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
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                userDefaults: defaults
            )
            let event = GateEvent(
                id: "evt_\(policy.rawValue)_\(risk.rawValue)",
                caller: "ttmuse",
                target: "openab",
                action: "開 issue",
                title: "Matrix Test",
                reason: "Verify Face ID policy",
                bodyRef: nil,
                scan: [],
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
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )
        let state = AppState(
            signingService: service,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        let orangeEvent = GateEvent(
            id: "evt_orange_fc",
            caller: "ttmuse",
            target: "openab",
            action: "開 issue",
            title: "Orange",
            reason: "Test",
            bodyRef: nil,
            scan: [.init(category: "node_name", count: 1)],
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
            scan: [.init(category: "credential_pattern", count: 1)],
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
        XCTAssertEqual(mockSigning.authenticateCallCount, 1, "Unknown event ID must default to high risk and invoke Face ID")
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
        XCTAssertEqual(state.selectedEventForDetail?.id, "evt_unknown_xyz")
        XCTAssertEqual(state.selectedEventForDetail?.risk, .red, "Synthesized unknown event placeholder must default to .red (fail-closed)")

        await state.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_xyz", decision: .approve))
        XCTAssertEqual(mockSigning.authenticateCallCount, 1, "Unknown opened event must require Face ID under .highOnly")

        // Next verify with LocalAuthSigningService (no fallback) that it fails closed when biometrics are unavailable.
        let failClosedService = LocalAuthSigningService(
            allowUnavailableFallback: false,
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
        XCTAssertEqual(failClosedState.selectedEventForDetail?.risk, .red)

        let historyBefore = failClosedState.decisionHistory.count
        await failClosedState.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_xyz", decision: .approve))
        XCTAssertEqual(failClosedState.decisionHistory.count, historyBefore, "Fail-closed unknown event must NOT record a decision when biometrics are unavailable")
        XCTAssertTrue(failClosedState.statusBannerIsError, "Fail-closed error must set statusBannerIsError = true")
    }

    @MainActor
    func testRejectNeverRequiresFaceIDAcrossAllPoliciesAndRiskLevels() async throws {
        for policy in FaceIDPolicy.allCases {
            for risk in GateEvent.RiskLevel.allCases {
                let suiteName = "com.ttmuse.sentinel.tests.reject-\(policy.rawValue)-\(risk.rawValue)-\(UUID().uuidString)"
                let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
                defer { defaults.removePersistentDomain(forName: suiteName) }

                let tempQueueURL = FileManager.default.temporaryDirectory
                    .appendingPathComponent("sentinel-reject-\(UUID().uuidString).json")
                defer { try? FileManager.default.removeItem(at: tempQueueURL) }

                let mockSigning = MockSigningService()
                let state = AppState(
                    signingService: mockSigning,
                    decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                    userDefaults: defaults
                )
                let event = GateEvent(
                    id: "evt_reject_\(policy.rawValue)_\(risk.rawValue)",
                    caller: "ttmuse",
                    target: "openab",
                    action: "開 PR",
                    title: "Reject Bypass Matrix Test",
                    reason: "Verify reject never triggers Face ID",
                    bodyRef: nil,
                    scan: [],
                    risk: risk,
                    expiry: Date().addingTimeInterval(3600)
                )
                state.events = [event]
                state.faceIDPolicy = policy

                await state.signDecision(request: SignDecisionRequest(eventId: event.id, decision: .reject))

                XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Reject MUST NEVER call biometrics for \(policy)/\(risk)")
                XCTAssertEqual(state.decisionHistory.count, 1, "Reject must succeed for \(policy)/\(risk)")
                let recorded = try XCTUnwrap(state.decisionHistory.first)
                XCTAssertEqual(recorded.decision, .reject)
                XCTAssertFalse(recorded.ownerPresenceVerified, "Reject bypass must record ownerPresenceVerified = false")
                XCTAssertEqual(recorded.authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
                XCTAssertFalse(recorded.authMethodLabel.contains("Face ID"))
                XCTAssertFalse(recorded.authMethodLabel.contains("Touch ID"))
                XCTAssertFalse(state.events.contains(where: { $0.id == event.id }), "Rejected event must be removed from queue")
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
        XCTAssertEqual(state.selectedEventForDetail?.risk, .red)

        await state.signDecision(request: SignDecisionRequest(eventId: "evt_unknown_reject_xyz", decision: .reject))
        XCTAssertEqual(mockSigning.authenticateCallCount, 0, "Reject of unknown .red event under .all must NOT invoke Face ID")
        XCTAssertEqual(state.decisionHistory.count, 1)
        XCTAssertFalse(state.decisionHistory[0].ownerPresenceVerified)
        XCTAssertEqual(state.decisionHistory[0].authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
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
            biometricsAvailabilityOverride: { (false, "No biometrics enrolled") }
        )

        // Direct service call: reject must NOT throw even when requireOwnerPresence: true is passed.
        let directSigned = try await failClosedService.signDecision(
            eventId: "evt_direct_reject",
            decision: .reject,
            requireOwnerPresence: true
        )
        XCTAssertFalse(directSigned.ownerPresenceVerified)
        XCTAssertEqual(directSigned.authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
        XCTAssertFalse(directSigned.authMethodLabel.contains("Face ID"))
        XCTAssertFalse(directSigned.authMethodLabel.contains("Touch ID"))

        // AppState flow: approve red fails closed under .all and .highOnly; reject red succeeds immediately.
        let state = AppState(
            signingService: failClosedService,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        let redEvent = GateEvent(
            id: "evt_red_reject_vs_approve",
            caller: "ttmuse",
            target: "openab",
            action: "合併 PR",
            title: "Red Event Test",
            reason: "Verify fail-closed approve vs always-open reject",
            bodyRef: nil,
            scan: [.init(category: "credential_pattern", count: 1)],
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
        await state.signDecision(request: SignDecisionRequest(eventId: redEvent.id, decision: .reject))
        XCTAssertEqual(state.decisionHistory.count, 1, "Reject .red under .all must succeed even when biometrics unavailable")
        XCTAssertFalse(state.statusBannerIsError)
        XCTAssertFalse(state.decisionHistory[0].ownerPresenceVerified)
        XCTAssertEqual(state.decisionHistory[0].authMethodLabel, LocalAuthSigningService.rejectBypassAuthMethodLabel)
        XCTAssertFalse(state.events.contains(where: { $0.id == redEvent.id }))
    }
}

