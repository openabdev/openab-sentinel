import Foundation
import XCTest
@testable import Sentinel

private final class ZeroNetworkURLProtocol: URLProtocol {
    private static let lock = NSLock()
    private static var _requestCount = 0
    private static var _recordedURLs: [String] = []

    static var requestCount: Int {
        lock.lock()
        defer { lock.unlock() }
        return _requestCount
    }

    static var recordedURLs: [String] {
        lock.lock()
        defer { lock.unlock() }
        return _recordedURLs
    }

    static func reset() {
        lock.lock()
        _requestCount = 0
        _recordedURLs = []
        lock.unlock()
    }

    override class func canInit(with request: URLRequest) -> Bool {
        true
    }

    override class func canonicalRequest(for request: URLRequest) -> URLRequest {
        request
    }

    override func startLoading() {
        Self.lock.lock()
        Self._requestCount += 1
        Self._recordedURLs.append(request.url?.absoluteString ?? "<nil>")
        Self.lock.unlock()
        client?.urlProtocol(self, didFailWithError: DemoModeError.networkDisabled)
    }

    override func stopLoading() {}
}

final class DemoModeTests: XCTestCase {
    private func isRFC5737IPv4(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".").compactMap { Int($0) }
        guard parts.count == 4, parts.allSatisfy({ (0...255).contains($0) }) else {
            return false
        }
        return (parts[0] == 192 && parts[1] == 0 && parts[2] == 2)
            || (parts[0] == 198 && parts[1] == 51 && parts[2] == 100)
            || (parts[0] == 203 && parts[1] == 0 && parts[2] == 113)
    }

    private func extractIPv4Addresses(from text: String) -> [String] {
        let pattern = #"\b(?:\d{1,3}\.){3}\d{1,3}\b"#
        guard let regex = try? NSRegularExpression(pattern: pattern) else { return [] }
        let range = NSRange(text.startIndex..<text.endIndex, in: text)
        return regex.matches(in: text, range: range).compactMap { match in
            Range(match.range, in: text).map { String(text[$0]) }
        }
    }

    func testDemoFixturesContainOnlyFictionalDemoOrgAndRFC5737IPs() throws {
        let events = DemoFixtures.events()
        XCTAssertEqual(events.count, 4, "Demo Mode must ship all 4 canonical review events")

        // 1. Clean green merge (no hits)
        XCTAssertTrue(events.contains(where: { $0.risk == .none && $0.scan.isEmpty && $0.action.contains("合併") }))
        // 2. Infra orange hit (swipe-approvable)
        XCTAssertTrue(events.contains(where: { $0.risk == .orange && ($0.scan.hits["infra"] ?? 0) > 0 && !$0.scan.escalated }))
        // 3. Credential red hit (locked on card list)
        XCTAssertTrue(events.contains(where: { $0.risk == .red && ($0.scan.hits["credential"] ?? 0) > 0 && $0.scan.escalated }))
        // 4. Non-merge action (issue creation)
        XCTAssertTrue(events.contains(where: { $0.action == "開 issue" }))

        let banned = ["調整設定", "更新資源", "執行操作", "修改設定", "一般操作", "其他操作", "未知操作"]
        let allowedVerbs = ["開", "改", "刪", "合併"]
        for event in events {
            XCTAssertFalse(banned.contains(where: { event.action.contains($0) }), "Action \(event.action) must not be vague")
            let firstWord = event.action.split(separator: " ").first.map(String.init) ?? ""
            XCTAssertTrue(allowedVerbs.contains(firstWord), "Action \(event.action) must start with closed grammar verb")
        }

        var foundIPs: [String] = []
        for event in events {
            XCTAssertEqual(event.target, "demo-org/demo-repo")
            XCTAssertTrue(event.caller.hasPrefix("demo-"), "Caller must be fictional demo-* placeholder: \(event.caller)")
            XCTAssertTrue(event.id.hasPrefix("evt_demo_"), "Event ID must be prefixed evt_demo_: \(event.id)")
            XCTAssertTrue((event.bodyRef ?? "").hasPrefix("demo://"), "bodyRef must stay local demo:// scheme")

            let combined = [event.caller, event.target, event.action, event.title, event.reason, event.bodyRef ?? ""].joined(separator: " ")
            XCTAssertFalse(combined.localizedCaseInsensitiveContains(".ts.net"), "Demo fixtures must not contain tailnet URLs")
            XCTAssertFalse(combined.localizedCaseInsensitiveContains("https://"), "Demo fixtures must not contain external URLs")
            XCTAssertFalse(combined.localizedCaseInsensitiveContains("openab"), "Demo fixtures must not reference real repos")

            let ips = extractIPv4Addresses(from: combined)
            for ip in ips {
                XCTAssertTrue(isRFC5737IPv4(ip), "IP \(ip) in \(event.id) must belong to RFC 5737 documentation ranges")
                foundIPs.append(ip)
            }
        }
        XCTAssertGreaterThanOrEqual(foundIPs.count, 3, "Expected sample events to use RFC 5737 documentation IPs")
    }

    @MainActor
    func testDemoModeMakesZeroNetworkCalls() async throws {
        URLProtocol.registerClass(ZeroNetworkURLProtocol.self)
        defer { URLProtocol.unregisterClass(ZeroNetworkURLProtocol.self) }
        ZeroNetworkURLProtocol.reset()

        let realSuite = "com.ttmuse.sentinel.tests.real-net-\(UUID().uuidString)"
        let demoSuite = "com.ttmuse.sentinel.tests.demo-net-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: demoSuite))
        defer {
            realDefaults.removePersistentDomain(forName: realSuite)
            demoDefaults.removePersistentDomain(forName: demoSuite)
        }

        let tempDir = FileManager.default.temporaryDirectory
        let realQueueURL = tempDir.appendingPathComponent("real-net-\(UUID().uuidString).json")
        let demoQueueURL = tempDir.appendingPathComponent("demo-net-\(UUID().uuidString).json")
        defer {
            try? FileManager.default.removeItem(at: realQueueURL)
            try? FileManager.default.removeItem(at: demoQueueURL)
        }

        let demoSigning = DemoSigningService(
            allowUnavailableFallback: true,
            biometricsAvailabilityOverride: { (false, "Test simulator") }
        )
        let state = AppState(
            signingService: LocalAuthSigningService(
                allowUnavailableFallback: true,
                keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true),
                deviceId: "ios-test-net",
                biometricsAvailabilityOverride: { (false, "Test simulator") }
            ),
            decisionQueue: OfflineDecisionQueue(fileURL: realQueueURL),
            userDefaults: realDefaults,
            demoSigningService: demoSigning,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: demoQueueURL),
            demoUserDefaults: demoDefaults
        )

        state.enterDemoMode()
        XCTAssertTrue(state.isDemoMode)

        // Exercise full local flow + restricted network actions
        state.endpoint = "https://should-never-be-called.example.ts.net"
        await state.pairDevice()
        await state.unpairDevice()
        await state.clearOrphanLocalKey()
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_002", decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .deny))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_004", decision: .approve))
        state.clearHistory()
        state.exitDemoMode()

        XCTAssertEqual(ZeroNetworkURLProtocol.requestCount, 0, "Demo Mode made unexpected network requests: \(ZeroNetworkURLProtocol.recordedURLs)")
    }

    @MainActor
    func testEnteringAndExitingDemoModePreservesRealProfileStateAndKeys() async throws {
        let realSuite = "com.ttmuse.sentinel.tests.real-iso-\(UUID().uuidString)"
        let demoSuite = "com.ttmuse.sentinel.tests.demo-iso-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: demoSuite))
        defer {
            realDefaults.removePersistentDomain(forName: realSuite)
            demoDefaults.removePersistentDomain(forName: demoSuite)
        }

        let tempDir = FileManager.default.temporaryDirectory
        let realQueueURL = tempDir.appendingPathComponent("real-iso-\(UUID().uuidString).json")
        let demoQueueURL = tempDir.appendingPathComponent("demo-iso-\(UUID().uuidString).json")
        defer {
            try? FileManager.default.removeItem(at: realQueueURL)
            try? FileManager.default.removeItem(at: demoQueueURL)
        }

        let realKeyStore = SoftwareDeviceKeyStore()
        let realKeyInfo = try realKeyStore.enrollNewKey()

        realDefaults.set("https://sentinel.example.ts.net", forKey: "sentinel.endpoint")
        realDefaults.set("dev_real_01", forKey: "sentinel.paired_device_id")
        realDefaults.set("sentinel.example.ts.net", forKey: "sentinel.paired_rp_id")
        realDefaults.set(realKeyInfo.keyID, forKey: "sentinel.paired_key_id")
        realDefaults.set(Date(timeIntervalSince1970: 1_700_000_000).timeIntervalSince1970, forKey: "sentinel.paired_at")
        realDefaults.set(ThemeID.styleA.rawValue, forKey: "sentinel.theme_id")
        realDefaults.set(true, forKey: "sentinel.swap_swipe_direction")
        realDefaults.set(FaceIDPolicy.mediumAndHigh.rawValue, forKey: "sentinel.faceid_policy")

        let realQueue = OfflineDecisionQueue(fileURL: realQueueURL)
        let realDecision = SignedDecision(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev_real_01",
            eventId: "evt_real_001",
            decision: .approve,
            signedAt: Date(timeIntervalSince1970: 1_700_000_000),
            keyID: realKeyInfo.keyID,
            keySource: .simulatorSoftwareKey,
            signatureBase64: "REAL_SIG",
            ownerPresenceVerified: true,
            authMethodLabel: "Face ID",
            simulated: false
        )
        try realQueue.enqueue(realDecision)

        let demoSigning = DemoSigningService(
            allowUnavailableFallback: true,
            biometricsAvailabilityOverride: { (false, "Test simulator") }
        )
        let state = AppState(
            signingService: LocalAuthSigningService(
                allowUnavailableFallback: true,
                keyStore: realKeyStore,
                rpId: "sentinel.example.ts.net",
                deviceId: "dev_real_01",
                expectedKeyId: realKeyInfo.keyID,
                biometricsAvailabilityOverride: { (false, "Test simulator") }
            ),
            keyStore: realKeyStore,
            decisionQueue: realQueue,
            userDefaults: realDefaults,
            demoSigningService: demoSigning,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: demoQueueURL),
            demoUserDefaults: demoDefaults
        )

        let originalPairingState = state.pairingState
        let originalEvents = state.events
        let originalHistory = state.decisionHistory

        // Enter Demo Mode and mutate everything aggressively
        state.enterDemoMode()
        XCTAssertTrue(state.isDemoMode)
        XCTAssertTrue(state.isAuthenticated)
        XCTAssertEqual(state.pairingState, .unpaired)
        XCTAssertEqual(state.endpoint, "")
        XCTAssertEqual(state.events.count, 4)

        state.themeID = .styleD
        state.swapSwipeDirection = false
        state.faceIDPolicy = .none
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .deny))
        XCTAssertEqual(state.decisionHistory.count, 2)
        XCTAssertTrue(state.decisionHistory.allSatisfy { $0.simulated && $0.keySource == .demoLocalKey })

        // Attempt restricted actions in Demo Mode
        await state.pairDevice()
        await state.unpairDevice()
        await state.clearOrphanLocalKey()

        // Exit Demo Mode and verify real state is completely intact
        state.exitDemoMode()
        XCTAssertFalse(state.isDemoMode)
        XCTAssertFalse(state.isAuthenticated)
        XCTAssertEqual(state.pairingState, originalPairingState)
        XCTAssertEqual(state.endpoint, "https://sentinel.example.ts.net")
        XCTAssertEqual(state.themeID, .styleA)
        XCTAssertTrue(state.swapSwipeDirection)
        XCTAssertEqual(state.faceIDPolicy, .mediumAndHigh)
        XCTAssertEqual(state.events, originalEvents)
        XCTAssertEqual(state.decisionHistory, originalHistory)
        XCTAssertEqual(try realKeyStore.loadExistingKeyInfo(), realKeyInfo)
        XCTAssertEqual(try realQueue.load(), [realDecision])
        XCTAssertEqual(realDefaults.string(forKey: "sentinel.paired_device_id"), "dev_real_01")
        XCTAssertEqual(realDefaults.string(forKey: "sentinel.theme_id"), ThemeID.styleA.rawValue)
    }

    @MainActor
    func testDemoSigningRespectsFaceIDPolicyAndRejectNeverRequiresFaceID() async throws {
        var authCalls = 0
        let demoSigning = DemoSigningService(
            allowUnavailableFallback: true,
            biometricsAvailabilityOverride: {
                authCalls += 1
                return (false, "No biometrics in unit test")
            }
        )
        let suite = "com.ttmuse.sentinel.tests.demo-policy-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("demo-policy-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let state = AppState(
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults,
            demoSigningService: demoSigning,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoUserDefaults: defaults
        )
        state.enterDemoMode()

        // Default highOnly: green/orange approve skip Face ID; red approve invokes Face ID.
        XCTAssertEqual(state.faceIDPolicy, .highOnly)
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        XCTAssertEqual(authCalls, 0)
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_002", decision: .approve))
        XCTAssertEqual(authCalls, 0)
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .approve))
        XCTAssertEqual(authCalls, 1)

        // Policy .all: deny STILL never invokes Face ID.
        state.events = DemoFixtures.events()
        state.faceIDPolicy = .all
        authCalls = 0
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .deny))
        XCTAssertEqual(authCalls, 0, "Deny must never invoke Face ID even under .all policy")

        let latest = try XCTUnwrap(state.decisionHistory.first)
        XCTAssertTrue(latest.simulated)
        XCTAssertEqual(latest.keySource, .demoLocalKey)
        XCTAssertEqual(latest.rpId, DemoFixtures.demoRPID)
        XCTAssertEqual(latest.deviceId, DemoFixtures.demoDeviceID)
        XCTAssertTrue(latest.keyID.hasPrefix("demo-key-"))
    }
}

private final class GatedSigningService: SigningServiceProtocol {
    private var startedContinuation: CheckedContinuation<Void, Never>?
    private var releaseContinuation: CheckedContinuation<SignedDecision, Error>?
    private var pendingDecision: SignedDecision?
    private let lock = NSLock()
    private var hasStarted = false

    func waitUntilStarted() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            if hasStarted {
                lock.unlock()
                continuation.resume()
            } else {
                startedContinuation = continuation
                lock.unlock()
            }
        }
    }

    func release(with decision: SignedDecision) {
        lock.lock()
        if let cont = releaseContinuation {
            releaseContinuation = nil
            lock.unlock()
            cont.resume(returning: decision)
        } else {
            pendingDecision = decision
            lock.unlock()
        }
    }

    func authenticateOwnerPresence(reason: String) async throws -> String {
        "Gated"
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        try await signDecision(eventId: eventId, decision: decision, requireOwnerPresence: true)
    }

    func signDecision(eventId: String, decision: DecisionKind, requireOwnerPresence: Bool) async throws -> SignedDecision {
        lock.lock()
        hasStarted = true
        let started = startedContinuation
        startedContinuation = nil
        lock.unlock()
        started?.resume()

        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if let ready = pendingDecision {
                pendingDecision = nil
                lock.unlock()
                continuation.resume(returning: ready)
            } else {
                releaseContinuation = continuation
                lock.unlock()
            }
        }
    }
}

private final class GatedPairingClient: PairingClientProtocol {
    private var startedContinuation: CheckedContinuation<Void, Never>?
    private var releaseContinuation: CheckedContinuation<PairingResult, Error>?
    private var pendingResult: PairingResult?
    private var revokeStartedContinuation: CheckedContinuation<Void, Never>?
    private var revokeReleaseContinuation: CheckedContinuation<Void, Error>?
    private var pendingRevokeResult: Result<Void, Error>?
    private let lock = NSLock()
    private var hasStarted = false
    private var hasRevokeStarted = false

    func waitUntilStarted() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            if hasStarted {
                lock.unlock()
                continuation.resume()
            } else {
                startedContinuation = continuation
                lock.unlock()
            }
        }
    }

    func release(with result: PairingResult) {
        lock.lock()
        if let cont = releaseContinuation {
            releaseContinuation = nil
            lock.unlock()
            cont.resume(returning: result)
        } else {
            pendingResult = result
            lock.unlock()
        }
    }

    func waitUntilRevokeStarted() async {
        await withCheckedContinuation { continuation in
            lock.lock()
            if hasRevokeStarted {
                lock.unlock()
                continuation.resume()
            } else {
                revokeStartedContinuation = continuation
                lock.unlock()
            }
        }
    }

    func releaseRevoke(with result: Result<Void, Error>) {
        lock.lock()
        if let cont = revokeReleaseContinuation {
            revokeReleaseContinuation = nil
            lock.unlock()
            cont.resume(with: result)
        } else {
            pendingRevokeResult = result
            lock.unlock()
        }
    }

    func pair(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult {
        lock.lock()
        hasStarted = true
        let started = startedContinuation
        startedContinuation = nil
        lock.unlock()
        started?.resume()

        return try await withCheckedThrowingContinuation { continuation in
            lock.lock()
            if let ready = pendingResult {
                pendingResult = nil
                lock.unlock()
                continuation.resume(returning: ready)
            } else {
                releaseContinuation = continuation
                lock.unlock()
            }
        }
    }

    func revokeDevice(endpoint: String, deviceId: String) async throws {
        lock.lock()
        hasRevokeStarted = true
        let started = revokeStartedContinuation
        revokeStartedContinuation = nil
        lock.unlock()
        started?.resume()

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            lock.lock()
            if let ready = pendingRevokeResult {
                pendingRevokeResult = nil
                lock.unlock()
                continuation.resume(with: ready)
            } else {
                revokeReleaseContinuation = continuation
                lock.unlock()
            }
        }
    }
}

final class DemoModeRound1IsolationTests: XCTestCase {
    @MainActor
    func testInFlightSignDecisionDemoToRealDoesNotLeakIntoRealProfile() async throws {
        let realSuite = "com.ttmuse.sentinel.tests.r1-d2r-real-\(UUID().uuidString)"
        let demoSuite = "com.ttmuse.sentinel.tests.r1-d2r-demo-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: demoSuite))
        defer {
            realDefaults.removePersistentDomain(forName: realSuite)
            demoDefaults.removePersistentDomain(forName: demoSuite)
        }

        let tempDir = FileManager.default.temporaryDirectory
        let realQueueURL = tempDir.appendingPathComponent("r1-d2r-real-\(UUID().uuidString).json")
        let demoQueueURL = tempDir.appendingPathComponent("r1-d2r-demo-\(UUID().uuidString).json")
        defer {
            try? FileManager.default.removeItem(at: realQueueURL)
            try? FileManager.default.removeItem(at: demoQueueURL)
        }

        let realQueue = OfflineDecisionQueue(fileURL: realQueueURL)
        let demoQueue = OfflineDecisionQueue(fileURL: demoQueueURL)
        let gatedDemoSigner = GatedSigningService()

        let state = AppState(
            decisionQueue: realQueue,
            userDefaults: realDefaults,
            demoSigningService: gatedDemoSigner,
            demoDecisionQueue: demoQueue,
            demoUserDefaults: demoDefaults
        )

        state.enterDemoMode()
        let realEventCountAfterExit = 0

        let task = Task {
            await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        }
        await gatedDemoSigner.waitUntilStarted()

        // Exit Demo Mode while Demo signDecision is still awaiting!
        state.exitDemoMode()
        XCTAssertFalse(state.isDemoMode)

        gatedDemoSigner.release(with: SignedDecision(
            rpId: DemoFixtures.demoRPID,
            deviceId: DemoFixtures.demoDeviceID,
            eventId: "evt_demo_001",
            decision: .approve,
            keyID: "demo-key-gated",
            keySource: .demoLocalKey,
            signatureBase64: "DEMO_SIG",
            ownerPresenceVerified: true,
            authMethodLabel: "Gated · DEMO",
            simulated: true
        ))
        await task.value

        XCTAssertTrue(try realQueue.load().isEmpty, "Demo decision must NEVER leak into real queue")
        XCTAssertTrue(try demoQueue.load().isEmpty, "Stale Demo decision after exit must be dropped")
        XCTAssertTrue(state.decisionHistory.isEmpty, "Real history must remain empty")
        XCTAssertEqual(state.events.count, realEventCountAfterExit)
    }

    @MainActor
    func testInFlightSignDecisionRealToDemoDoesNotLeakIntoDemoProfile() async throws {
        let realSuite = "com.ttmuse.sentinel.tests.r1-r2d-real-\(UUID().uuidString)"
        let demoSuite = "com.ttmuse.sentinel.tests.r1-r2d-demo-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: demoSuite))
        defer {
            realDefaults.removePersistentDomain(forName: realSuite)
            demoDefaults.removePersistentDomain(forName: demoSuite)
        }

        let tempDir = FileManager.default.temporaryDirectory
        let realQueueURL = tempDir.appendingPathComponent("r1-r2d-real-\(UUID().uuidString).json")
        let demoQueueURL = tempDir.appendingPathComponent("r1-r2d-demo-\(UUID().uuidString).json")
        defer {
            try? FileManager.default.removeItem(at: realQueueURL)
            try? FileManager.default.removeItem(at: demoQueueURL)
        }

        let realQueue = OfflineDecisionQueue(fileURL: realQueueURL)
        let demoQueue = OfflineDecisionQueue(fileURL: demoQueueURL)
        let gatedRealSigner = GatedSigningService()

        let state = AppState(
            signingService: gatedRealSigner,
            decisionQueue: realQueue,
            userDefaults: realDefaults,
            demoDecisionQueue: demoQueue,
            demoUserDefaults: demoDefaults
        )
        state.endpoint = "https://sentinel.example.test"
        state.events = [AppState.samplePrimaryEvent()]

        let task = Task {
            await state.signDecision(request: SignDecisionRequest(eventId: "evt_proto_1730", decision: .approve))
        }
        await gatedRealSigner.waitUntilStarted()

        // Enter Demo Mode while real signDecision is still awaiting!
        state.enterDemoMode()
        XCTAssertTrue(state.isDemoMode)

        gatedRealSigner.release(with: SignedDecision(
            rpId: "sentinel.example.ts.net",
            deviceId: "dev_real_01",
            eventId: "evt_proto_1730",
            decision: .approve,
            keyID: "pk_real",
            keySource: .simulatorSoftwareKey,
            signatureBase64: "REAL_SIG",
            ownerPresenceVerified: true,
            authMethodLabel: "Face ID",
            simulated: false
        ))
        await task.value

        XCTAssertTrue(try demoQueue.load().isEmpty, "Real decision must NEVER leak into Demo queue")
        XCTAssertTrue(try realQueue.load().isEmpty, "Stale real decision after entering Demo must be dropped")
        XCTAssertTrue(state.decisionHistory.isEmpty, "Demo history must remain empty")
        XCTAssertEqual(state.events.count, 4, "Demo events must remain intact")
    }

    @MainActor
    func testInFlightPairDeviceAcrossProfileSwitchIsDropped() async throws {
        let realSuite = "com.ttmuse.sentinel.tests.r1-pair-real-\(UUID().uuidString)"
        let demoSuite = "com.ttmuse.sentinel.tests.r1-pair-demo-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        let demoDefaults = try XCTUnwrap(UserDefaults(suiteName: demoSuite))
        defer {
            realDefaults.removePersistentDomain(forName: realSuite)
            demoDefaults.removePersistentDomain(forName: demoSuite)
        }

        let tempDir = FileManager.default.temporaryDirectory
        let realQueueURL = tempDir.appendingPathComponent("r1-pair-real-\(UUID().uuidString).json")
        let demoQueueURL = tempDir.appendingPathComponent("r1-pair-demo-\(UUID().uuidString).json")
        defer {
            try? FileManager.default.removeItem(at: realQueueURL)
            try? FileManager.default.removeItem(at: demoQueueURL)
        }

        let gatedPairing = GatedPairingClient()
        let state = AppState(
            pairingClient: gatedPairing,
            apnsService: MockAPNsService(),
            decisionQueue: OfflineDecisionQueue(fileURL: realQueueURL),
            userDefaults: realDefaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: demoQueueURL),
            demoUserDefaults: demoDefaults
        )
        state.endpoint = "https://sentinel.example.ts.net"

        let task = Task {
            await state.pairDevice(deviceName: "Test iPhone")
        }
        await gatedPairing.waitUntilStarted()

        // Option (a): enterDemoMode() MUST be refused while pairDevice is in flight.
        XCTAssertTrue(state.isPairingMutationInFlight)
        state.enterDemoMode()
        XCTAssertFalse(state.isDemoMode, "enterDemoMode must be blocked while pairDevice is in flight")
        XCTAssertTrue(state.statusBannerIsError)

        let profile = EnrolledDeviceProfile(
            deviceId: "dev_real_99",
            tailnetIdentity: "test@example.ts.net",
            keyId: "pk_99",
            publicKeyX963B64: "AAAA",
            passkeyCredentialId: nil,
            apnsToken: nil,
            apnsEnvironment: nil,
            enrolledAt: "2026-12-24T00:00:00Z",
            revoked: false
        )
        gatedPairing.release(with: PairingResult(
            profile: profile,
            rpId: "sentinel.example.ts.net",
            rpName: "Sentinel",
            keySource: .simulatorSoftwareKey,
            pairedAt: Date(timeIntervalSince1970: 1_700_000_000)
        ))
        await task.value

        XCTAssertFalse(state.isPairingMutationInFlight)
        XCTAssertEqual(state.activePairedDeviceId, "dev_real_99", "Real pairing metadata must be fully persisted")
        XCTAssertEqual(realDefaults.string(forKey: "sentinel.paired_device_id"), "dev_real_99")
        XCTAssertEqual(realDefaults.string(forKey: "sentinel.paired_key_id"), "pk_99")
        XCTAssertEqual(realDefaults.string(forKey: "sentinel.paired_rp_id"), "sentinel.example.ts.net")

        // Once pairDevice finishes, entering Demo Mode works normally.
        state.enterDemoMode()
        XCTAssertTrue(state.isDemoMode)
        XCTAssertNil(state.activePairedDeviceId)
    }

    @MainActor
    func testInFlightUnpairDeviceBlocksEnterDemoModeOnSuccessAndFailure() async throws {
        // --- Path 1: revoke succeeds ---
        do {
            let realSuite = "com.ttmuse.sentinel.tests.r2-unpair-ok-\(UUID().uuidString)"
            let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
            defer { realDefaults.removePersistentDomain(forName: realSuite) }

            let keyStore = SoftwareDeviceKeyStore()
            let keyInfo = try keyStore.enrollNewKey()
            realDefaults.set("https://sentinel.example.ts.net", forKey: "sentinel.endpoint")
            realDefaults.set("dev_real_ok", forKey: "sentinel.paired_device_id")
            realDefaults.set("sentinel.example.ts.net", forKey: "sentinel.paired_rp_id")
            realDefaults.set(keyInfo.keyID, forKey: "sentinel.paired_key_id")
            realDefaults.set(Date(timeIntervalSince1970: 1_700_000_000).timeIntervalSince1970, forKey: "sentinel.paired_at")

            let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("r2-unpair-ok-\(UUID().uuidString).json")
            defer { try? FileManager.default.removeItem(at: tempQueue) }

            let gatedPairing = GatedPairingClient()
            let state = AppState(
                signingService: LocalAuthSigningService(
                    allowUnavailableFallback: true,
                    keyStore: keyStore,
                    rpId: "sentinel.example.ts.net",
                    deviceId: "dev_real_ok",
                    expectedKeyId: keyInfo.keyID
                ),
                pairingClient: gatedPairing,
                keyStore: keyStore,
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
                userDefaults: realDefaults,
                demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
                demoPreferences: InMemoryPreferencesStore()
            )
            XCTAssertEqual(state.activePairedDeviceId, "dev_real_ok")

            let task = Task { await state.unpairDevice() }
            await gatedPairing.waitUntilRevokeStarted()

            XCTAssertTrue(state.isPairingMutationInFlight)
            state.enterDemoMode()
            XCTAssertFalse(state.isDemoMode, "enterDemoMode must be blocked while unpairDevice is in flight (success path)")

            gatedPairing.releaseRevoke(with: .success(()))
            await task.value

            XCTAssertFalse(state.isPairingMutationInFlight)
            XCTAssertEqual(state.pairingState, .unpaired)
            XCTAssertNil(state.activePairedDeviceId)
            XCTAssertNil(keyStore.peekExistingKeyInfo(), "Real local key must be deleted after unpair")
            XCTAssertNil(realDefaults.string(forKey: "sentinel.paired_device_id"))
            XCTAssertFalse(realDefaults.bool(forKey: "sentinel.pending_revoke"))
        }

        // --- Path 2: revoke fails (pendingRevoke tombstone preserved) ---
        do {
            let realSuite = "com.ttmuse.sentinel.tests.r2-unpair-fail-\(UUID().uuidString)"
            let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
            defer { realDefaults.removePersistentDomain(forName: realSuite) }

            let keyStore = SoftwareDeviceKeyStore()
            let keyInfo = try keyStore.enrollNewKey()
            realDefaults.set("https://sentinel.example.ts.net", forKey: "sentinel.endpoint")
            realDefaults.set("dev_real_fail", forKey: "sentinel.paired_device_id")
            realDefaults.set("sentinel.example.ts.net", forKey: "sentinel.paired_rp_id")
            realDefaults.set(keyInfo.keyID, forKey: "sentinel.paired_key_id")
            realDefaults.set(Date(timeIntervalSince1970: 1_700_000_000).timeIntervalSince1970, forKey: "sentinel.paired_at")

            let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("r2-unpair-fail-\(UUID().uuidString).json")
            defer { try? FileManager.default.removeItem(at: tempQueue) }

            let gatedPairing = GatedPairingClient()
            let state = AppState(
                signingService: LocalAuthSigningService(
                    allowUnavailableFallback: true,
                    keyStore: keyStore,
                    rpId: "sentinel.example.ts.net",
                    deviceId: "dev_real_fail",
                    expectedKeyId: keyInfo.keyID
                ),
                pairingClient: gatedPairing,
                keyStore: keyStore,
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
                userDefaults: realDefaults,
                demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
                demoPreferences: InMemoryPreferencesStore()
            )

            let task = Task { await state.unpairDevice() }
            await gatedPairing.waitUntilRevokeStarted()

            XCTAssertTrue(state.isPairingMutationInFlight)
            state.enterDemoMode()
            XCTAssertFalse(state.isDemoMode, "enterDemoMode must be blocked while unpairDevice is in flight (failure path)")

            gatedPairing.releaseRevoke(with: .failure(PairingError.transportError("offline")))
            await task.value

            XCTAssertFalse(state.isPairingMutationInFlight)
            XCTAssertNotNil(state.pendingRevokeRecord, "pendingRevoke tombstone must be preserved when remote revoke fails")
            XCTAssertEqual(state.pendingRevokeRecord?.deviceId, "dev_real_fail")
            XCTAssertNil(keyStore.peekExistingKeyInfo(), "Real local key must remain deleted")
            XCTAssertTrue(realDefaults.bool(forKey: "sentinel.pending_revoke"))
            XCTAssertEqual(realDefaults.string(forKey: "sentinel.paired_device_id"), "dev_real_fail")
        }
    }

    @MainActor
    func testDemoModeHardReturnsNilPairingStateAndInMemoryFallback() throws {
        let realSuite = "com.ttmuse.sentinel.tests.r1-hardnil-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        defer { realDefaults.removePersistentDomain(forName: realSuite) }

        realDefaults.set("dev_real_01", forKey: "sentinel.paired_device_id")
        realDefaults.set("sentinel.example.ts.net", forKey: "sentinel.paired_rp_id")

        let inMemory = InMemoryPreferencesStore()
        let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("r1-hardnil-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let state = AppState(
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: realDefaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: inMemory
        )

        XCTAssertEqual(state.activePairedDeviceId, "dev_real_01")
        state.enterDemoMode()
        XCTAssertNil(state.activePairedDeviceId, "Demo Mode must hard-return nil for activePairedDeviceId")
        XCTAssertNil(state.activeEnrollmentRecord, "Demo Mode must hard-return nil for activeEnrollmentRecord")
        XCTAssertFalse(state.canUnpair, "Demo Mode must never expose Unpair")
        XCTAssertFalse(state.needsLocalCleanup, "Demo Mode must never expose orphan cleanup")
        XCTAssertTrue(state.pairingClient is DemoPairingClient)

        state.themeID = .styleA
        XCTAssertEqual(inMemory.string(forKey: "sentinel.theme_id"), ThemeID.styleA.rawValue)
        XCTAssertNil(realDefaults.string(forKey: "sentinel.theme_id"))

        // Drawer simulateIncomingGateEvent must be a no-op in Demo Mode
        let beforeEvents = state.events
        state.simulateIncomingGateEvent()
        XCTAssertEqual(state.events, beforeEvents, "simulateIncomingGateEvent must not leak real names into Demo Mode")

        state.exitDemoMode()
        XCTAssertEqual(state.activePairedDeviceId, "dev_real_01")
    }

    @MainActor
    func testDemoSigningCoversAllFourFaceIDPolicies() async throws {
        var authCalls = 0
        let demoSigning = DemoSigningService(
            allowUnavailableFallback: true,
            biometricsAvailabilityOverride: {
                authCalls += 1
                return (false, "No biometrics in unit test")
            }
        )
        let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("r1-4pol-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let state = AppState(
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: UserDefaults(suiteName: "com.ttmuse.sentinel.tests.r1-4pol-\(UUID().uuidString)")!,
            demoSigningService: demoSigning,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: InMemoryPreferencesStore()
        )
        state.enterDemoMode()

        // Policy .none: never prompts Face ID for green, orange, or red
        state.faceIDPolicy = .none
        authCalls = 0
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_002", decision: .approve))
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .approve))
        XCTAssertEqual(authCalls, 0, "Policy .none must not require Face ID for any risk tier")

        // Policy .mediumAndHigh: skips green, prompts orange & red
        state.events = DemoFixtures.events()
        state.faceIDPolicy = .mediumAndHigh
        authCalls = 0
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        XCTAssertEqual(authCalls, 0, "Policy .mediumAndHigh must skip Face ID for green")
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_002", decision: .approve))
        XCTAssertEqual(authCalls, 1, "Policy .mediumAndHigh must require Face ID for orange")
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .approve))
        XCTAssertEqual(authCalls, 2, "Policy .mediumAndHigh must require Face ID for red")

        // Policy .all: prompts for green, orange, red approve; never for deny
        state.events = DemoFixtures.events()
        state.faceIDPolicy = .all
        authCalls = 0
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_001", decision: .approve))
        XCTAssertEqual(authCalls, 1)
        await state.signDecision(request: SignDecisionRequest(eventId: "evt_demo_003", decision: .deny))
        XCTAssertEqual(authCalls, 1, "Deny must never require Face ID even under .all")
    }

    func testDemoRateClampingAndRandomizedIntervalBounds() {
        XCTAssertEqual(DemoEventGenerator.clampRatePerHour(0), 1)
        XCTAssertEqual(DemoEventGenerator.clampRatePerHour(-5), 1)
        XCTAssertEqual(DemoEventGenerator.clampRatePerHour(21), 20)
        XCTAssertEqual(DemoEventGenerator.clampRatePerHour(999), 20)
        XCTAssertEqual(DemoEventGenerator.clampRatePerHour(6), 6)

        // At 1/hr: mean = 3600s, range = 1800s..5400s
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 1, randomUnit: 0.0), 1800)
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 1, randomUnit: 0.5), 3600)
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 1, randomUnit: 1.0), 5400)

        // At 20/hr: mean = 180s, range = 90s..270s
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 20, randomUnit: 0.0), 90)
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 20, randomUnit: 0.5), 180)
        XCTAssertEqual(DemoEventGenerator.nextIntervalSeconds(ratePerHour: 20, randomUnit: 1.0), 270)
    }

    func testGeneratedDemoEventsCoverAllThreeTiersWithFictionalReposAndClosedGrammar() {
        let generator = DemoEventGenerator(nextUnitDouble: { 0.5 })
        let generated = (0..<9).map { _ in generator.nextEvent() }

        let risks = Set(generated.map(\.risk))
        XCTAssertEqual(risks, [.none, .orange, .red])

        let allEvents = DemoFixtures.events() + generated
        for evt in allEvents {
            XCTAssertTrue(evt.id.hasPrefix("evt_demo_"), "Expected evt_demo_ prefix for \(evt.id)")
            XCTAssertTrue(
                evt.target == DemoFixtures.demoRepository || DemoFixtures.fictionalRepositories.contains(evt.target),
                "Expected fictional repo for \(evt.target)"
            )
            let verb = evt.action.split(separator: " ").first.map(String.init) ?? ""
            XCTAssertTrue(DemoFixtures.allowedVerbs.contains(verb), "Action must use closed 4-verb grammar: \(evt.action)")
            for banned in DemoFixtures.bannedVagueTitles {
                XCTAssertFalse(evt.action.contains(banned), "Banned vague action found: \(evt.action)")
                XCTAssertFalse(evt.title.contains(banned), "Banned vague title found: \(evt.title)")
            }
            if evt.risk == .red {
                XCTAssertTrue(evt.scan.escalated, "Red card must be escalated: \(evt.id)")
                XCTAssertFalse(evt.scan.isEmpty, "Red card must carry scan hits: \(evt.id)")
            }
        }
    }

    func testVibrationTierMappingProducesOneTwoThreePulses() {
        XCTAssertEqual(DemoHaptics.pattern(for: .none).pulseCount, 1)
        XCTAssertEqual(DemoHaptics.pattern(for: .orange).pulseCount, 2)
        XCTAssertEqual(DemoHaptics.pattern(for: .red).pulseCount, 3)
    }

    @MainActor
    func testExitingDemoModeClearsAllDemoCardsAndPersistsRateInDemoPrefsOnly() throws {
        let realSuite = "com.ttmuse.sentinel.tests.demo-rate-\(UUID().uuidString)"
        let realDefaults = try XCTUnwrap(UserDefaults(suiteName: realSuite))
        defer { realDefaults.removePersistentDomain(forName: realSuite) }

        let demoPrefs = InMemoryPreferencesStore()
        let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("demo-rate-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let state = AppState(
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: realDefaults,
            demoDecisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            demoPreferences: demoPrefs
        )

        state.enterDemoMode()
        state.demoRequestsPerHour = 99
        XCTAssertEqual(state.demoRequestsPerHour, 20)
        XCTAssertEqual(demoPrefs.integer(forKey: "sentinel.demo_rate_per_hour"), 20)
        XCTAssertEqual(realDefaults.integer(forKey: "sentinel.demo_rate_per_hour"), 0)

        state.exitDemoMode()
        XCTAssertFalse(state.events.contains(where: { $0.id.hasPrefix("evt_demo_") }), "No demo cards may survive exitDemoMode")
    }

    @MainActor
    func testFreshAppStateStartsWithEmptyEventsUnpairedAndPaired539() throws {
        // 1. Fresh unpaired AppState must start with zero events (no evt_proto_* or evt_demo_*).
        let unpairedSuite = "com.ttmuse.sentinel.tests.539-unpaired-\(UUID().uuidString)"
        let unpairedDefaults = try XCTUnwrap(UserDefaults(suiteName: unpairedSuite))
        defer { unpairedDefaults.removePersistentDomain(forName: unpairedSuite) }

        let tempQueue1 = FileManager.default.temporaryDirectory.appendingPathComponent("539-unpaired-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue1) }

        let unpairedState = AppState(
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: false),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue1),
            userDefaults: unpairedDefaults
        )
        XCTAssertFalse(unpairedState.isDemoMode)
        XCTAssertTrue(unpairedState.events.isEmpty, "Fresh unpaired AppState must start with empty events")
        XCTAssertFalse(unpairedState.events.contains(where: { $0.id.hasPrefix("evt_proto_") || $0.id.hasPrefix("evt_demo_") }))

        // 2. Fresh paired AppState (with persisted pairing record + enrolled key) must also start empty.
        let pairedSuite = "com.ttmuse.sentinel.tests.539-paired-\(UUID().uuidString)"
        let pairedDefaults = try XCTUnwrap(UserDefaults(suiteName: pairedSuite))
        defer { pairedDefaults.removePersistentDomain(forName: pairedSuite) }

        let keyStore = SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        let enrolledKey = try keyStore.enrollNewKey()
        pairedDefaults.set("https://sentinel.example.test", forKey: "sentinel.endpoint")
        pairedDefaults.set("dev_539_test", forKey: "sentinel.paired_device_id")
        pairedDefaults.set("sentinel.example.test", forKey: "sentinel.paired_rp_id")
        pairedDefaults.set(enrolledKey.keyID, forKey: "sentinel.paired_key_id")
        pairedDefaults.set(Date().timeIntervalSince1970, forKey: "sentinel.paired_at")

        let tempQueue2 = FileManager.default.temporaryDirectory.appendingPathComponent("539-paired-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue2) }

        let pairedState = AppState(
            keyStore: keyStore,
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue2),
            userDefaults: pairedDefaults
        )
        XCTAssertFalse(pairedState.isDemoMode)
        if case .paired = pairedState.pairingState {
            // Expected paired state
        } else {
            XCTFail("Expected pairedState to be .paired, got \(pairedState.pairingState)")
        }
        XCTAssertTrue(pairedState.events.isEmpty, "Fresh paired AppState must start with empty events until live sync delivers real cards")
        XCTAssertFalse(pairedState.events.contains(where: { $0.id.hasPrefix("evt_proto_") || $0.id.hasPrefix("evt_demo_") }))
    }

    @MainActor
    func testExitDemoModeWithNilSnapshotLeavesEventsEmptyAndEnterDemoModePopulatesFixtures539() throws {
        let suite = "com.ttmuse.sentinel.tests.539-exit-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }

        let tempQueue = FileManager.default.temporaryDirectory.appendingPathComponent("539-exit-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueue) }

        let state = AppState(
            keyStore: SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: false),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueue),
            userDefaults: defaults
        )
        XCTAssertTrue(state.events.isEmpty)

        // Entering Demo Mode explicitly populates DemoFixtures.events().
        state.enterDemoMode()
        XCTAssertTrue(state.isDemoMode)
        XCTAssertEqual(state.events.count, DemoFixtures.events().count)
        XCTAssertTrue(state.events.allSatisfy { $0.id.hasPrefix("evt_demo_") })

        // Exiting Demo Mode via fallback branch (realProfileSnapshot == nil) must leave events empty.
        state.dropRealProfileSnapshotForTesting()
        state.exitDemoMode()
        XCTAssertFalse(state.isDemoMode)
        XCTAssertTrue(state.events.isEmpty, "exitDemoMode fallback must leave events empty (zero sample/demo cards)")
    }
}
