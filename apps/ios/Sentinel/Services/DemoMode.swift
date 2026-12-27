import CryptoKit
import Foundation

/// Minimal preferences abstraction so Demo Mode can fail closed to an isolated in-memory store
/// instead of ever falling back to `UserDefaults.standard`.
protocol PreferencesStoring: AnyObject {
    func string(forKey defaultName: String) -> String?
    func bool(forKey defaultName: String) -> Bool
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
                title: "Rotate placeholder token fixture (locked)",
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
                title: "Track quarterly demo checklist",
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
