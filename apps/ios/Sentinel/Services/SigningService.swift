import Foundation
import LocalAuthentication

/// Signed decision envelope produced by the native signing service.
/// Only this opaque signed payload crosses the relay boundary; never event body/diff or credentials.
struct SignedDecision: Codable, Equatable, Identifiable {
    let id: UUID
    let eventId: String
    let decision: DecisionKind
    let signedAt: Date
    let keyID: String
    let signatureBase64: String
    let ownerPresenceVerified: Bool
    let authMethodLabel: String

    init(
        id: UUID = UUID(),
        eventId: String,
        decision: DecisionKind,
        signedAt: Date = Date(),
        keyID: String,
        signatureBase64: String,
        ownerPresenceVerified: Bool,
        authMethodLabel: String = "Face ID"
    ) {
        self.id = id
        self.eventId = eventId
        self.decision = decision
        self.signedAt = signedAt
        self.keyID = keyID
        self.signatureBase64 = signatureBase64
        self.ownerPresenceVerified = ownerPresenceVerified
        self.authMethodLabel = authMethodLabel
    }
}

enum SigningError: LocalizedError, Equatable {
    case ownerPresenceDenied(String)
    case biometricsUnavailable(String)
    case keyNotEnrolled

    var errorDescription: String? {
        switch self {
        case .ownerPresenceDenied(let msg):
            return msg
        case .biometricsUnavailable(let msg):
            return msg
        case .keyNotEnrolled:
            return "Device signing key is not enrolled."
        }
    }
}

/// Contract for Face ID owner-presence gate + Secure Enclave device key signing.
protocol SigningServiceProtocol {
    func authenticateOwnerPresence(reason: String) async throws -> String
    func signDecision(eventId: String, decision: DecisionKind) async throws -> SignedDecision
    func signDecision(eventId: String, decision: DecisionKind, requireOwnerPresence: Bool) async throws -> SignedDecision
}

/// Prototype signing service:
/// - **REAL** `LocalAuthentication` biometric (Face ID / Touch ID) gate when available.
/// - **STUB** signing key (marked `[stub key]`); real Secure Enclave P-256 key enrollment is next phase.
final class LocalAuthSigningService: SigningServiceProtocol {
    let allowUnavailableFallback: Bool
    let keyID: String
    /// Keeps a strong reference to the active `LAContext` while evaluation is in flight.
    private var activeContext: LAContext?
    /// Optional availability override used by deterministic unit tests.
    private let biometricsAvailabilityOverride: (() -> (available: Bool, reason: String?))?

    init(
        allowUnavailableFallback: Bool = false,
        keyID: String = "[stub key] se-proto-01",
        biometricsAvailabilityOverride: (() -> (available: Bool, reason: String?))? = nil
    ) {
        self.allowUnavailableFallback = allowUnavailableFallback
        self.keyID = keyID
        self.biometricsAvailabilityOverride = biometricsAvailabilityOverride
    }

    static let fallbackAuthMethodLabel = "無生物辨識（模擬／測試 fallback）"
    static let policyBypassAuthMethodLabel = "免驗證（依使用者政策）"
    static let rejectBypassAuthMethodLabel = "免驗證（駁回操作）"

    func authenticateOwnerPresenceWithVerification(reason: String) async throws -> (method: String, verified: Bool) {
        if let override = biometricsAvailabilityOverride {
            let status = override()
            if !status.available {
                if allowUnavailableFallback {
                    return (Self.fallbackAuthMethodLabel, false)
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
            return (label, true)
        }

        // Simulator or test-only explicit opt-in fallback: never verified as owner presence.
        if allowUnavailableFallback {
            return (Self.fallbackAuthMethodLabel, false)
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
        let auth: (method: String, verified: Bool)
        if decision == .reject {
            // Owner rule: reject never invokes LAContext / Face ID under any policy or risk tier.
            auth = (Self.rejectBypassAuthMethodLabel, false)
        } else if requireOwnerPresence {
            auth = try await authenticateOwnerPresenceWithVerification(
                reason: "Verify owner presence to \(decision.rawValue) \(eventId)"
            )
        } else {
            auth = (Self.policyBypassAuthMethodLabel, false)
        }
        let payload = "\(eventId)|\(decision.rawValue)|\(keyID)"
        let signatureBase64 = "[stub key] " + Data(payload.utf8).base64EncodedString()
        return SignedDecision(
            id: UUID(),
            eventId: eventId,
            decision: decision,
            signedAt: Date(),
            keyID: keyID,
            signatureBase64: signatureBase64,
            ownerPresenceVerified: auth.verified,
            authMethodLabel: auth.method
        )
    }
}

/// Deterministic mock implementation for unit tests (never triggers UI prompts).
final class MockSigningService: SigningServiceProtocol {
    var shouldApprovePresence: Bool
    var enrolledKeyID: String?
    private(set) var authenticateCallCount: Int = 0

    init(shouldApprovePresence: Bool = true, enrolledKeyID: String? = "[stub key] se-mock-01") {
        self.shouldApprovePresence = shouldApprovePresence
        self.enrolledKeyID = enrolledKeyID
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
        guard let keyID = enrolledKeyID else {
            throw SigningError.keyNotEnrolled
        }
        let method: String
        let verified: Bool
        if decision == .reject {
            method = LocalAuthSigningService.rejectBypassAuthMethodLabel
            verified = false
        } else if requireOwnerPresence {
            method = try await authenticateOwnerPresence(reason: "Sign \(decision.rawValue) for \(eventId)")
            verified = true
        } else {
            method = LocalAuthSigningService.policyBypassAuthMethodLabel
            verified = false
        }
        let payload = "\(eventId)|\(decision.rawValue)|\(keyID)"
        let signatureBase64 = "[stub key] " + Data(payload.utf8).base64EncodedString()
        return SignedDecision(
            id: UUID(),
            eventId: eventId,
            decision: decision,
            signedAt: Date(),
            keyID: keyID,
            signatureBase64: signatureBase64,
            ownerPresenceVerified: verified,
            authMethodLabel: method
        )
    }
}
