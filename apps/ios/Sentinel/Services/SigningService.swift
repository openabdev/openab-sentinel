import CryptoKit
import Foundation
import LocalAuthentication

/// Frozen #135 / #138 wire payload submitted to `POST /api/v1/decisions`.
struct SignedDecisionRequest: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let keyId: String
    let decisionId: String
    let eventId: String
    let decision: DecisionKind
    /// RFC 3339 UTC timestamp with seconds precision (no fractional seconds, trailing `Z`).
    let signedAt: String
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature over the canonical #135 preimage.
    let signatureDerB64: String
    /// **Unauthenticated client claim** in v1 (not covered by the canonical signed preimage).
    /// Sentinel never treats this boolean as cryptographic proof of owner presence.
    let ownerPresenceVerified: Bool
    let simulated: Bool

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case keyId = "key_id"
        case decisionId = "decision_id"
        case eventId = "event_id"
        case decision
        case signedAt = "signed_at"
        case signatureDerB64 = "signature_der_b64"
        case ownerPresenceVerified = "owner_presence_verified"
        case simulated
    }
}

/// Signed decision envelope produced by the native signing service.
/// Only this opaque signed payload crosses the relay boundary; never event body/diff or credentials.
struct SignedDecision: Codable, Equatable, Identifiable {
    let id: UUID
    let rpId: String
    let deviceId: String
    let eventId: String
    let decision: DecisionKind
    let signedAt: Date
    let signedAtRFC3339: String
    let keyID: String
    let keySource: DeviceKeySource
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature.
    let signatureBase64: String
    let ownerPresenceVerified: Bool
    let authMethodLabel: String
    let simulated: Bool

    init(
        id: UUID = UUID(),
        rpId: String = LocalAuthSigningService.defaultRPID,
        deviceId: String = LocalAuthSigningService.defaultDeviceID,
        eventId: String,
        decision: DecisionKind,
        signedAt: Date = Date(),
        signedAtRFC3339: String? = nil,
        keyID: String,
        keySource: DeviceKeySource = .simulatorSoftwareKey,
        signatureBase64: String,
        ownerPresenceVerified: Bool,
        authMethodLabel: String = "Face ID",
        simulated: Bool = false
    ) {
        self.id = id
        self.rpId = rpId
        self.deviceId = deviceId
        self.eventId = eventId
        self.decision = decision
        self.signedAt = signedAt
        self.signedAtRFC3339 = signedAtRFC3339 ?? DecisionCanonicalPayload.formatRFC3339UTCSeconds(signedAt)
        self.keyID = keyID
        self.keySource = keySource
        self.signatureBase64 = signatureBase64
        self.ownerPresenceVerified = ownerPresenceVerified
        self.authMethodLabel = authMethodLabel
        self.simulated = simulated
    }

    var wireRequest: SignedDecisionRequest {
        SignedDecisionRequest(
            rpId: rpId,
            deviceId: deviceId,
            keyId: keyID,
            decisionId: id.uuidString.lowercased(),
            eventId: eventId,
            decision: decision,
            signedAt: signedAtRFC3339,
            signatureDerB64: signatureBase64,
            ownerPresenceVerified: ownerPresenceVerified,
            simulated: simulated
        )
    }
}

enum SigningError: LocalizedError, Equatable {
    case ownerPresenceDenied(String)
    case biometricsUnavailable(String)
    case deviceNotPaired
    case keyNotEnrolled
    case keyIdMismatch(expected: String, actual: String)
    case keyGenerationFailed(String)
    case invalidPublicKey(String)
    case invalidPreimageField(String)
    case signingFailed(String)

    var errorDescription: String? {
        switch self {
        case .ownerPresenceDenied(let msg):
            return msg
        case .biometricsUnavailable(let msg):
            return msg
        case .deviceNotPaired:
            return "Device is not paired with a Sentinel server. Please complete pairing first."
        case .keyNotEnrolled:
            return "Device signing key is not enrolled. Please re-pair this device."
        case .keyIdMismatch(let expected, let actual):
            return "Enrolled device key ID mismatch (expected \(expected), got \(actual)). Please unpair and re-pair."
        case .keyGenerationFailed(let msg):
            return "Failed to generate device signing key: \(msg)"
        case .invalidPublicKey(let msg):
            return "Invalid device public key: \(msg)"
        case .invalidPreimageField(let field):
            return "Canonical signing field '\(field)' contains disallowed newline characters."
        case .signingFailed(let msg):
            return "Decision signing failed: \(msg)"
        }
    }
}

/// Contract for Face ID owner-presence gate + Secure Enclave device key signing.
protocol SigningServiceProtocol {
    func authenticateOwnerPresence(reason: String) async throws -> String
    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision
    func signDecision(eventId: String, decision: DecisionKind, requireOwnerPresence: Bool) async throws -> SignedDecision
}

/// Production signing service (openabdev/openab-sentinel#136):
/// - **REAL** `LocalAuthentication` biometric (Face ID / Touch ID) gate when required and available.
/// - **REAL** ECDSA-P256-SHA256 ASN.1 DER signature over the frozen `#135` canonical preimage via `DeviceKeyStoring`.
/// - On real devices, `DeviceKeyStore.defaultStore()` is strictly `SecureEnclaveDeviceKeyStore`.
final class LocalAuthSigningService: SigningServiceProtocol {
    static let defaultRPID = "sentinel.local"
    static let unpairedDeviceID = "ios-device-unpaired"
    static let defaultDeviceID = unpairedDeviceID

    var isPaired: Bool {
        !deviceId.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && deviceId != Self.unpairedDeviceID
    }

    let allowUnavailableFallback: Bool
    let keyStore: DeviceKeyStoring
    let rpId: String
    let deviceId: String
    let expectedKeyId: String?
    /// Keeps a strong reference to the active `LAContext` while evaluation is in flight.
    private var activeContext: LAContext?
    /// Optional availability override used by deterministic unit tests.
    private let biometricsAvailabilityOverride: (() -> (available: Bool, reason: String?))?

    init(
        allowUnavailableFallback: Bool = false,
        keyStore: DeviceKeyStoring = DeviceKeyStore.defaultStore(),
        rpId: String = LocalAuthSigningService.defaultRPID,
        deviceId: String = LocalAuthSigningService.defaultDeviceID,
        expectedKeyId: String? = nil,
        biometricsAvailabilityOverride: (() -> (available: Bool, reason: String?))? = nil
    ) {
        self.allowUnavailableFallback = allowUnavailableFallback
        self.keyStore = keyStore
        self.rpId = rpId
        self.deviceId = deviceId
        self.expectedKeyId = expectedKeyId
        self.biometricsAvailabilityOverride = biometricsAvailabilityOverride
    }

    func withPairing(deviceId: String, rpId: String, expectedKeyId: String? = nil) -> LocalAuthSigningService {
        LocalAuthSigningService(
            allowUnavailableFallback: allowUnavailableFallback,
            keyStore: keyStore,
            rpId: rpId,
            deviceId: deviceId,
            expectedKeyId: expectedKeyId,
            biometricsAvailabilityOverride: biometricsAvailabilityOverride
        )
    }

    static var fallbackAuthMethodLabel: String {
        L10n.t("auth_method_fallback", .default)
    }
    static var policyBypassAuthMethodLabel: String {
        L10n.t("auth_method_policy_bypass", .default)
    }
    static var rejectBypassAuthMethodLabel: String {
        L10n.t("auth_method_reject_bypass", .default)
    }

    func authenticateOwnerPresenceWithVerification(reason: String) async throws -> (method: String, verified: Bool, isFallback: Bool) {
        if let override = biometricsAvailabilityOverride {
            let status = override()
            if !status.available {
                if allowUnavailableFallback {
                    return (Self.fallbackAuthMethodLabel, false, true)
                }
                throw SigningError.biometricsUnavailable(status.reason ?? "Biometrics unavailable")
            }
        }

        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var authError: NSError?

        if context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError) {
            let biometryLabel: String = {
                switch context.biometryType {
                case .faceID: return "Face ID"
                case .touchID: return "Touch ID"
                default: return "Biometrics"
                }
            }()

            await MainActor.run {
                self.activeContext = context
            }

            let label = try await withCheckedThrowingContinuation { continuation in
                var hasResumed = false
                context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { [weak self] success, error in
                    // Explicitly retain `context` until the main-actor completion runs and resume at most once.
                    let retainedContext = context
                    DispatchQueue.main.async {
                        defer {
                            retainedContext.invalidate()
                            if self?.activeContext === retainedContext {
                                self?.activeContext = nil
                            }
                        }
                        guard !hasResumed else { return }
                        hasResumed = true
                        if success {
                            continuation.resume(returning: biometryLabel)
                        } else {
                            let msg = error?.localizedDescription ?? "Biometric authentication failed."
                            continuation.resume(throwing: SigningError.ownerPresenceDenied(msg))
                        }
                    }
                }
            }
            return (label, true, false)
        }

        // Simulator or test-only explicit opt-in fallback: never verified as owner presence.
        if allowUnavailableFallback {
            return (Self.fallbackAuthMethodLabel, false, true)
        }
        throw SigningError.biometricsUnavailable(authError?.localizedDescription ?? "Biometrics unavailable")
    }

    func authenticateOwnerPresence(reason: String) async throws -> String {
        try await authenticateOwnerPresenceWithVerification(reason: reason).method
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        try await signDecision(eventId: eventId, decision: decision, requireOwnerPresence: decision == .approve)
    }

    func signDecision(
        eventId: String,
        decision: DecisionKind,
        requireOwnerPresence: Bool
    ) async throws -> SignedDecision {
        guard isPaired else {
            throw SigningError.deviceNotPaired
        }
        let auth: (method: String, verified: Bool, isFallback: Bool)
        if decision == .deny {
            // Owner rule (#137 / #136): deny never invokes LAContext / Face ID under any policy or risk tier.
            auth = (Self.rejectBypassAuthMethodLabel, false, false)
        } else if requireOwnerPresence {
            auth = try await authenticateOwnerPresenceWithVerification(
                reason: "Verify owner presence to \(decision.rawValue) \(eventId)"
            )
        } else {
            auth = (Self.policyBypassAuthMethodLabel, false, false)
        }

        let keyInfo = try keyStore.loadExistingKeyInfo()
        if let expectedKeyId, !expectedKeyId.isEmpty, keyInfo.keyID != expectedKeyId {
            throw SigningError.keyIdMismatch(expected: expectedKeyId, actual: keyInfo.keyID)
        }
        let decisionUUID = UUID()
        let signedAtDate = Date()
        let signedAtRFC3339 = DecisionCanonicalPayload.formatRFC3339UTCSeconds(signedAtDate)
        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: rpId,
            deviceId: deviceId,
            keyId: keyInfo.keyID,
            decisionId: decisionUUID.uuidString.lowercased(),
            eventId: eventId,
            decision: decision,
            signedAt: signedAtRFC3339
        )
        let signatureDER = try keyStore.sign(preimage: preimage)
        let simulated = auth.isFallback || keyInfo.keySource != .secureEnclave

        return SignedDecision(
            id: decisionUUID,
            rpId: rpId,
            deviceId: deviceId,
            eventId: eventId,
            decision: decision,
            signedAt: signedAtDate,
            signedAtRFC3339: signedAtRFC3339,
            keyID: keyInfo.keyID,
            keySource: keyInfo.keySource,
            signatureBase64: signatureDER.base64EncodedString(),
            ownerPresenceVerified: auth.verified,
            authMethodLabel: auth.method,
            simulated: simulated
        )
    }
}

/// Deterministic mock implementation for unit tests (never triggers UI prompts).
/// Signs the real frozen #135 canonical preimage using a P-256 CryptoKit key.
final class MockSigningService: SigningServiceProtocol {
    var shouldApprovePresence: Bool
    var isEnrolled: Bool
    let rpId: String
    let deviceId: String
    let privateKey: P256.Signing.PrivateKey
    private(set) var authenticateCallCount: Int = 0

    init(
        shouldApprovePresence: Bool = true,
        isEnrolled: Bool = true,
        rpId: String = LocalAuthSigningService.defaultRPID,
        deviceId: String = "ios-device-mock",
        privateKey: P256.Signing.PrivateKey = P256.Signing.PrivateKey()
    ) {
        self.shouldApprovePresence = shouldApprovePresence
        self.isEnrolled = isEnrolled
        self.rpId = rpId
        self.deviceId = deviceId
        self.privateKey = privateKey
    }

    var enrolledKeyID: String {
        DecisionCanonicalPayload.deriveKeyID(fromX963: privateKey.publicKey.x963Representation)
    }

    func authenticateOwnerPresence(reason: String) async throws -> String {
        authenticateCallCount += 1
        if shouldApprovePresence {
            return "Mock Face ID"
        }
        throw SigningError.ownerPresenceDenied("Mock denied")
    }

    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision {
        try await signDecision(eventId: eventId, decision: decision, requireOwnerPresence: decision == .approve)
    }

    func signDecision(
        eventId: String,
        decision: DecisionKind,
        requireOwnerPresence: Bool
    ) async throws -> SignedDecision {
        guard isEnrolled else {
            throw SigningError.keyNotEnrolled
        }
        let method: String
        let verified: Bool
        if decision == .deny {
            // Owner rule (#137 / #136): deny never invokes biometrics under any policy or risk tier.
            method = LocalAuthSigningService.rejectBypassAuthMethodLabel
            verified = false
        } else if requireOwnerPresence {
            method = try await authenticateOwnerPresence(reason: "Sign \(decision.rawValue) for \(eventId)")
            verified = true
        } else {
            method = LocalAuthSigningService.policyBypassAuthMethodLabel
            verified = false
        }

        let keyID = enrolledKeyID
        let decisionUUID = UUID()
        let signedAtDate = Date()
        let signedAtRFC3339 = DecisionCanonicalPayload.formatRFC3339UTCSeconds(signedAtDate)
        let preimage = try DecisionCanonicalPayload.buildPreimage(
            rpId: rpId,
            deviceId: deviceId,
            keyId: keyID,
            decisionId: decisionUUID.uuidString.lowercased(),
            eventId: eventId,
            decision: decision,
            signedAt: signedAtRFC3339
        )
        let signatureDER = try privateKey.signature(for: preimage).derRepresentation

        return SignedDecision(
            id: decisionUUID,
            rpId: rpId,
            deviceId: deviceId,
            eventId: eventId,
            decision: decision,
            signedAt: signedAtDate,
            signedAtRFC3339: signedAtRFC3339,
            keyID: keyID,
            keySource: .simulatorSoftwareKey,
            signatureBase64: signatureDER.base64EncodedString(),
            ownerPresenceVerified: verified,
            authMethodLabel: method,
            simulated: true
        )
    }
}
