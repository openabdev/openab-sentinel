#if canImport(UIKit)
import UIKit
#endif
import CryptoKit
import Foundation

/// Minimal preferences abstraction so Demo Mode can fail closed to an isolated in-memory store
/// instead of ever falling back to `UserDefaults.standard`.
protocol PreferencesStoring: AnyObject {
    func string(forKey defaultName: String) -> String?
    func bool(forKey defaultName: String) -> Bool
    func integer(forKey defaultName: String) -> Int
    func set(_ value: Any?, forKey defaultName: String)
}

extension UserDefaults: PreferencesStoring {}

/// Fail-closed in-memory preferences store for Demo Mode when a dedicated `UserDefaults` suite is unavailable.
final class InMemoryPreferencesStore: PreferencesStoring {
    private var storage: [String: Any] = [:]

    func string(forKey defaultName: String) -> String? {
        storage[defaultName] as? String
    }

    func bool(forKey defaultName: String) -> Bool {
        storage[defaultName] as? Bool ?? false
    }

    func integer(forKey defaultName: String) -> Int {
        storage[defaultName] as? Int ?? 0
    }

    func set(_ value: Any?, forKey defaultName: String) {
        if let value {
            storage[defaultName] = value
        } else {
            storage.removeValue(forKey: defaultName)
        }
    }
}

/// Errors thrown by Demo Mode guards when code attempts restricted operations (e.g., network egress).
enum DemoModeError: LocalizedError, Equatable {
    case networkDisabled

    var errorDescription: String? {
        "Demo Mode is strictly offline and never makes network requests."
    }
}

/// Strictly offline pairing client used in Demo Mode.
/// Never accesses `URLSession` or performs any network I/O.
final class DemoPairingClient: PairingClientProtocol {
    func pair(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult {
        throw DemoModeError.networkDisabled
    }

    func revokeDevice(endpoint: String, deviceId: String) async throws {
        throw DemoModeError.networkDisabled
    }
}

/// Fictional, local-only sample data for App Store review and community preview (openabdev/openab-sentinel#149).
/// Contains ONLY placeholder names (`demo-org/demo-repo`) and RFC 5737 documentation IP addresses
/// (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`). Zero real infrastructure, domains, or secrets.
enum DemoFixtures {
    static let profileName = "Demo"
    static let demoDefaultsSuiteName = "com.ttmuse.sentinel.demo"
    static let demoRPID = "demo.local"
    static let demoDeviceID = "demo-device-local"
    static let demoRepository = "demo-org/demo-repo"
    static let fictionalRepositories = [
        "acme-widgets/checkout-api",
        "northwind-labs/billing-worker",
        "contoso-docs/handbook",
        "fabrikam-tools/cli-runner"
    ]
    /// Closed 4-verb grammar enforced by #229.
    static let allowedVerbs: Set<String> = ["開", "改", "刪", "合併"]
    /// Zero-information titles banned by #229.
    static let bannedVagueTitles = ["調整設定", "更新資源", "變更設定", "處理請求"]

    static let identityStatus = IdentityLayerStatus(
        deviceLayerTailnetConnected: false,
        deviceLayerEnrolledKey: false,
        ownerPresencePasskeyEnrolled: false,
        ownerPresenceFaceIDReady: true
    )

    static func defaultQueueURL() -> URL {
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return appSupport
            .appendingPathComponent("SentinelDemo", isDirectory: true)
            .appendingPathComponent("demo-decision-queue.json")
    }

    /// Four canonical sample events covering the review matrix required by #149:
    /// 1. Clean green merge (no scan hits)
    /// 2. `infra` orange hit (swipe-approvable, RFC 5737 IP 192.0.2.10)
    /// 3. `credential` red hit (locked on card list — approve only inside detail view, RFC 5737 IP 198.51.100.42)
    /// 4. Non-merge action (issue creation, RFC 5737 IP 203.0.113.7)
    static func events(now: Date = Date()) -> [GateEvent] {
        [
            GateEvent(
                id: "evt_demo_001",
                caller: "demo-bot",
                target: demoRepository,
                action: "合併 PR #42",
                title: "Update README getting-started guide",
                reason: "Documentation-only merge with zero scan hits (fictional Demo Mode sample).",
                bodyRef: "demo://events/evt_demo_001/body",
                scan: .init(),
                risk: .none,
                expiry: now.addingTimeInterval(3600)
            ),
            GateEvent(
                id: "evt_demo_002",
                caller: "demo-ops",
                target: demoRepository,
                action: "改 檔案 config/staging.toml",
                title: "Point staging fixture to 192.0.2.10",
                reason: "References RFC 5737 documentation IP 192.0.2.10 and placeholder host demo-node-01 (swipe-approvable).",
                bodyRef: "demo://events/evt_demo_002/body",
                scan: .init(hits: [
                    "infra": 2,
                    "node_name": 1
                ], escalated: false),
                risk: .orange,
                expiry: now.addingTimeInterval(5400)
            ),
            GateEvent(
                id: "evt_demo_003",
                caller: "demo-ci",
                target: demoRepository,
                action: "開 PR",
                title: "開 PR #42",
                reason: "Simulated credential hit in sample diff for 198.51.100.42. Swipe approval is locked; open detail view to decide.",
                bodyRef: "demo://events/evt_demo_003/body",
                scan: .init(hits: [
                    "credential": 1
                ], escalated: true),
                risk: .red,
                expiry: now.addingTimeInterval(1800)
            ),
            GateEvent(
                id: "evt_demo_004",
                caller: "demo-planner",
                target: demoRepository,
                action: "開 issue",
                title: "開 issue #19",
                reason: "Fictional non-merge issue referencing documentation gateway 203.0.113.7 (no real secrets or hosts).",
                bodyRef: "demo://events/evt_demo_004/body",
                scan: .init(),
                risk: .none,
                expiry: now.addingTimeInterval(7200)
            )
        ]
    }
}

/// Ephemeral demo-scoped signing service.
/// - Never touches `SecureEnclaveDeviceKeyStore` or any real enrolled key.
/// - Exercises the exact same `LocalAuthentication` owner-presence policy (#130) and deny-never-verifies rule (#137).
/// - Every produced `SignedDecision` is unmistakably marked `simulated: true`, `keySource: .demoLocalKey`,
///   `rpId: "demo.local"`, `deviceId: "demo-device-local"`, and `keyID: "demo-key-..."`.
final class DemoSigningService: SigningServiceProtocol {
    private let privateKey = P256.Signing.PrivateKey()
    private let authDelegate: LocalAuthSigningService
    let keyID: String

    init(
        allowUnavailableFallback: Bool = false,
        biometricsAvailabilityOverride: (() -> (available: Bool, reason: String?))? = nil
    ) {
        let x963 = privateKey.publicKey.x963Representation
        let derived = DecisionCanonicalPayload.deriveKeyID(fromX963: x963)
        self.keyID = "demo-key-\(derived.prefix(12))"
        self.authDelegate = LocalAuthSigningService(
            allowUnavailableFallback: allowUnavailableFallback,
            rpId: DemoFixtures.demoRPID,
            deviceId: DemoFixtures.demoDeviceID,
            biometricsAvailabilityOverride: biometricsAvailabilityOverride
        )
    }

    func authenticateOwnerPresence(reason: String) async throws -> String {
        try await authDelegate.authenticateOwnerPresence(reason: reason)
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        try await signDecision(eventId: eventId, decision: decision, requireOwnerPresence: decision == .approve)
    }

    func signDecision(
        eventId: String,
        decision: DecisionKind,
        requireOwnerPresence: Bool
    ) async throws -> SignedDecision {
        let auth: (method: String, verified: Bool, isFallback: Bool)
        if decision == .deny {
            auth = (LocalAuthSigningService.rejectBypassAuthMethodLabel, false, false)
        } else if requireOwnerPresence {
            auth = try await authDelegate.authenticateOwnerPresenceWithVerification(
                reason: "Verify owner presence to \(decision.rawValue) demo event \(eventId)"
            )
        } else {
            auth = (LocalAuthSigningService.policyBypassAuthMethodLabel, false, false)
        }

        let decisionUUID = UUID()
        let signedAtDate = Date()
        let signedAtRFC3339 = DecisionCanonicalPayload.formatRFC3339UTCSeconds(signedAtDate)
        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: DemoFixtures.demoRPID,
            deviceId: DemoFixtures.demoDeviceID,
            keyId: keyID,
            decisionId: decisionUUID.uuidString.lowercased(),
            eventId: eventId,
            decision: decision,
            signedAt: signedAtRFC3339
        )
        let signatureDER = try privateKey.signature(for: preimage).derRepresentation

        return SignedDecision(
            id: decisionUUID,
            rpId: DemoFixtures.demoRPID,
            deviceId: DemoFixtures.demoDeviceID,
            eventId: eventId,
            decision: decision,
            signedAt: signedAtDate,
            signedAtRFC3339: signedAtRFC3339,
            keyID: keyID,
            keySource: .demoLocalKey,
            signatureBase64: signatureDER.base64EncodedString(),
            ownerPresenceVerified: auth.verified,
            authMethodLabel: "\(auth.method) · DEMO",
            simulated: true
        )
    }
}


/// 3-tier vibration pattern metadata matching L1/L2/L3 risk tiers (#228).
struct DemoVibrationPattern: Equatable {
    let tier: Int
    let pulseCount: Int
}

enum DemoHaptics {
    static func pattern(for risk: GateEvent.RiskLevel) -> DemoVibrationPattern {
        switch risk {
        case .none:
            return DemoVibrationPattern(tier: 1, pulseCount: 1)
        case .orange:
            return DemoVibrationPattern(tier: 2, pulseCount: 2)
        case .red:
            return DemoVibrationPattern(tier: 3, pulseCount: 3)
        }
    }

    #if canImport(UIKit)
    @MainActor
    static func play(for risk: GateEvent.RiskLevel) {
        let count = pattern(for: risk).pulseCount
        let generator = UIImpactFeedbackGenerator(style: risk == .red ? .heavy : (risk == .orange ? .medium : .light))
        generator.prepare()
        Task { @MainActor in
            for i in 0..<count {
                generator.impactOccurred()
                if i + 1 < count {
                    try? await Task.sleep(nanoseconds: 180_000_000)
                }
            }
        }
    }
    #endif
}

/// Generates strictly local, fictional fake approval requests at a user-configured rate
/// of 1..=20 per hour with randomized arrival intervals (#228).
/// Uses injectable RNG and clock for deterministic unit tests.
final class DemoEventGenerator {
    struct Template {
        let caller: String
        let target: String
        let action: String
        let title: String
        let reason: String
        let scan: GateEvent.ScanSummary
        let risk: GateEvent.RiskLevel
        let ttlSeconds: TimeInterval
    }

    static let minRatePerHour = 1
    static let maxRatePerHour = 20
    static let defaultRatePerHour = 6
    static let minIntervalSeconds: TimeInterval = 15

    static func clampRatePerHour(_ rate: Int) -> Int {
        min(max(rate, minRatePerHour), maxRatePerHour)
    }

    static func nextIntervalSeconds(ratePerHour: Int, randomUnit: Double) -> TimeInterval {
        let clamped = clampRatePerHour(ratePerHour)
        let mean = 3600.0 / Double(clamped)
        let u = min(max(randomUnit, 0.0), 1.0)
        let jitterFactor = 0.5 + u // 0.5x .. 1.5x
        return max(minIntervalSeconds, (mean * jitterFactor).rounded())
    }

    private static let templates: [Template] = [
        // L1 (none) - 1 short pulse
        Template(
            caller: "demo-reviewer",
            target: "contoso-docs/handbook",
            action: "開 評論",
            title: "開 issue #14 評論",
            reason: "Fictional documentation comment with zero scan hits (L1 demo request).",
            scan: .init(),
            risk: .none,
            ttlSeconds: 3600
        ),
        Template(
            caller: "demo-planner",
            target: "acme-widgets/checkout-api",
            action: "開 issue",
            title: "開 issue #29",
            reason: "Fictional bug triage issue referencing RFC 5737 host 203.0.113.12 (L1 demo request).",
            scan: .init(),
            risk: .none,
            ttlSeconds: 5400
        ),
        Template(
            caller: "demo-bot",
            target: "fabrikam-tools/cli-runner",
            action: "開 PR",
            title: "開 PR #18",
            reason: "Fictional CLI formatting pull request with zero scan hits (L1 demo request).",
            scan: .init(),
            risk: .none,
            ttlSeconds: 3600
        ),
        // L2 (orange) - 2 pulses
        Template(
            caller: "demo-ops",
            target: "northwind-labs/billing-worker",
            action: "刪 label",
            title: "刪 issue #27 label triage",
            reason: "Fictional label removal touching workflow rule on 192.0.2.24 (L2 demo request).",
            scan: .init(hits: ["infra": 1], escalated: false),
            risk: .orange,
            ttlSeconds: 2700
        ),
        Template(
            caller: "demo-ops",
            target: "acme-widgets/checkout-api",
            action: "改 檔案",
            title: "改 檔案 config/staging.toml",
            reason: "Fictional staging config change referencing RFC 5737 IP 192.0.2.15 (L2 demo request).",
            scan: .init(hits: ["infra": 2, "node_name": 1], escalated: false),
            risk: .orange,
            ttlSeconds: 3600
        ),
        Template(
            caller: "demo-ci",
            target: "fabrikam-tools/cli-runner",
            action: "改 label",
            title: "改 issue #33 label staging",
            reason: "Fictional release label update for demo-node-02 (L2 demo request).",
            scan: .init(hits: ["node_name": 1], escalated: false),
            risk: .orange,
            ttlSeconds: 2700
        ),
        // L3 (red) - 3 pulses, locked on deck
        Template(
            caller: "demo-release",
            target: "acme-widgets/checkout-api",
            action: "合併 PR",
            title: "合併 PR #42",
            reason: "Fictional high-risk merge with simulated credential hit on 198.51.100.42 (L3 demo request).",
            scan: .init(hits: ["credential": 1], escalated: true),
            risk: .red,
            ttlSeconds: 1800
        ),
        Template(
            caller: "demo-ci",
            target: "northwind-labs/billing-worker",
            action: "改 檔案",
            title: "改 檔案 config/secrets.example",
            reason: "Fictional secret template edit with simulated credential hit on 198.51.100.77 (L3 demo request).",
            scan: .init(hits: ["credential": 1], escalated: true),
            risk: .red,
            ttlSeconds: 1800
        ),
        Template(
            caller: "demo-release",
            target: "northwind-labs/billing-worker",
            action: "合併 PR",
            title: "合併 PR #58",
            reason: "Fictional production worker merge requiring detail-view biometric approval (L3 demo request).",
            scan: .init(hits: ["credential": 1, "infra": 1], escalated: true),
            risk: .red,
            ttlSeconds: 1800
        )
    ]

    private let nextUnitDouble: () -> Double
    private let clock: () -> Date
    private var seq: Int = 100
    private var templateCursor: Int = 0

    init(
        nextUnitDouble: @escaping () -> Double = { Double.random(in: 0.0...1.0) },
        clock: @escaping () -> Date = { Date() }
    ) {
        self.nextUnitDouble = nextUnitDouble
        self.clock = clock
    }

    func nextDelaySeconds(ratePerHour: Int) -> TimeInterval {
        Self.nextIntervalSeconds(ratePerHour: ratePerHour, randomUnit: nextUnitDouble())
    }

    func nextEvent(now: Date? = nil) -> GateEvent {
        let timestamp = now ?? clock()
        let template = Self.templates[templateCursor % Self.templates.count]
        templateCursor += 1
        seq += 1
        let id = "evt_demo_gen_\(seq)"
        return GateEvent(
            id: id,
            caller: template.caller,
            target: template.target,
            action: template.action,
            title: template.title,
            reason: template.reason,
            bodyRef: "demo://events/\(id)/body",
            scan: template.scan,
            risk: template.risk,
            expiry: timestamp.addingTimeInterval(template.ttlSeconds)
        )
    }
}
