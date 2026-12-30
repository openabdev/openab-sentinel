import CryptoKit
import Foundation
import LocalAuthentication
import Security

/// Wire model for `device_key_step_up` on `PUT /api/v1/tier-overrides` (`#547`).
/// Mutually exclusive with `passkey_assertion`.
struct TierOverrideDeviceKeyStepUp: Codable, Equatable {
    let challenge: String
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature over
    /// `TierOverrideStepUpCanonicalPayload`.
    let signatureDerB64: String

    enum CodingKeys: String, CodingKey {
        case challenge
        case signatureDerB64 = "signature_der_b64"
    }
}

/// Explicit reason for registering or rotating a dedicated biometric-bound step-up key (`#547`).
enum StepUpKeyRotationReason: String, Codable, Equatable {
    case initial
    case voluntary
    case invalidationRecovery = "invalidation_recovery"
}

/// Request payload for `POST /api/v1/tier-overrides/step-up/key/challenge` (`#547`).
/// Field names match server `#[serde(deny_unknown_fields)]` contract strictly.
struct StepUpKeyChallengeRequest: Codable, Equatable {
    let deviceId: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
    }
}

/// Response payload for `POST /api/v1/tier-overrides/step-up/key/challenge` (`#547`).
struct StepUpKeyChallengeResponse: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let challenge: String
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case challenge
        case expiresAt = "expires_at"
    }
}

/// Request payload for `POST /api/v1/tier-overrides/step-up/key` (`#547`).
/// Field names match server `#[serde(deny_unknown_fields)]` contract strictly.
struct RegisterStepUpKeyRequest: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let keyId: String
    let stepUpKeyId: String
    let stepUpPublicKeyX963B64: String
    /// Single-use challenge from `POST /api/v1/tier-overrides/step-up/key/challenge`.
    let challenge: String
    /// Explicit registration/rotation mode.
    let rotationReason: StepUpKeyRotationReason?
    /// RFC 3339 UTC timestamp with seconds precision (trailing `Z`).
    let signedAt: String
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER signature by the enrolled legacy device key.
    let deviceSignatureDerB64: String
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER PoP signature by the new step-up key.
    let stepUpPopSignatureDerB64: String
    /// Base64-encoded ECDSA-P256-SHA256 ASN.1 DER co-signature by the previous step-up key
    /// (REQUIRED when `rotationReason == .voluntary`).
    let previousStepUpSignatureDerB64: String?

    init(
        rpId: String,
        deviceId: String,
        keyId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        rotationReason: StepUpKeyRotationReason? = nil,
        signedAt: String,
        deviceSignatureDerB64: String,
        stepUpPopSignatureDerB64: String,
        previousStepUpSignatureDerB64: String? = nil
    ) {
        self.rpId = rpId
        self.deviceId = deviceId
        self.keyId = keyId
        self.stepUpKeyId = stepUpKeyId
        self.stepUpPublicKeyX963B64 = stepUpPublicKeyX963B64
        self.challenge = challenge
        self.rotationReason = rotationReason
        self.signedAt = signedAt
        self.deviceSignatureDerB64 = deviceSignatureDerB64
        self.stepUpPopSignatureDerB64 = stepUpPopSignatureDerB64
        self.previousStepUpSignatureDerB64 = previousStepUpSignatureDerB64
    }

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case keyId = "key_id"
        case stepUpKeyId = "step_up_key_id"
        case stepUpPublicKeyX963B64 = "step_up_public_key_x963_b64"
        case challenge
        case rotationReason = "rotation_reason"
        case signedAt = "signed_at"
        case deviceSignatureDerB64 = "device_signature_der_b64"
        case stepUpPopSignatureDerB64 = "step_up_pop_signature_der_b64"
        case previousStepUpSignatureDerB64 = "previous_step_up_signature_der_b64"
    }
}

/// Response payload for `POST /api/v1/tier-overrides/step-up/key` (`#547`).
struct RegisterStepUpKeyResponse: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let stepUpKeyId: String
    let registeredAt: String
    let rotated: Bool
    let rotationReason: StepUpKeyRotationReason
    let broadcast: BroadcastResult

    init(
        rpId: String,
        deviceId: String,
        stepUpKeyId: String,
        registeredAt: String,
        rotated: Bool,
        rotationReason: StepUpKeyRotationReason = .initial,
        broadcast: BroadcastResult = BroadcastResult()
    ) {
        self.rpId = rpId
        self.deviceId = deviceId
        self.stepUpKeyId = stepUpKeyId
        self.registeredAt = registeredAt
        self.rotated = rotated
        self.rotationReason = rotationReason
        self.broadcast = broadcast
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.rpId = try c.decode(String.self, forKey: .rpId)
        self.deviceId = try c.decode(String.self, forKey: .deviceId)
        self.stepUpKeyId = try c.decode(String.self, forKey: .stepUpKeyId)
        self.registeredAt = try c.decode(String.self, forKey: .registeredAt)
        self.rotated = try c.decode(Bool.self, forKey: .rotated)
        self.rotationReason = try c.decode(StepUpKeyRotationReason.self, forKey: .rotationReason)
        self.broadcast = try c.decodeIfPresent(BroadcastResult.self, forKey: .broadcast) ?? BroadcastResult()
    }

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case stepUpKeyId = "step_up_key_id"
        case registeredAt = "registered_at"
        case rotated
        case rotationReason = "rotation_reason"
        case broadcast
    }
}

/// Request payload for `POST /api/v1/tier-overrides/step-up/challenge` (`#547`).
/// Field names match server `#[serde(deny_unknown_fields)]` contract strictly.
struct TierOverrideStepUpChallengeRequest: Codable, Equatable {
    let deviceId: String
    let actionBinding: TierOverrideActionBinding

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case actionBinding = "action_binding"
    }
}

/// Response payload for `POST /api/v1/tier-overrides/step-up/challenge` (`#547`).
struct TierOverrideStepUpChallengeResponse: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let stepUpKeyId: String
    let challenge: String
    let actionBinding: TierOverrideActionBinding
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case stepUpKeyId = "step_up_key_id"
        case challenge
        case actionBinding = "action_binding"
        case expiresAt = "expires_at"
    }
}

/// Canonical preimage 1 (`sentinel-gate-step-up-key-register-v1`, signed by enrolled legacy device key).
enum StepUpKeyRegisterCanonicalPayload {
    static let domainSeparator = "sentinel-gate-step-up-key-register-v1"

    static func buildPreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        rotationReason: StepUpKeyRotationReason,
        signedAt: String
    ) throws -> Data {
        try buildLineSeparatedPreimage(
            domain: domainSeparator,
            fields: [
                ("rp_id", rpId),
                ("device_id", deviceId),
                ("key_id", keyId),
                ("step_up_key_id", stepUpKeyId),
                ("step_up_public_key_x963_b64", stepUpPublicKeyX963B64),
                ("challenge", challenge),
                ("rotation_reason", rotationReason.rawValue),
                ("signed_at", signedAt)
            ]
        )
    }
}

/// Canonical preimage 2 (`sentinel-gate-step-up-key-pop-v1`, PoP signed by new step-up key).
enum StepUpKeyPopCanonicalPayload {
    static let domainSeparator = "sentinel-gate-step-up-key-pop-v1"

    static func buildPreimage(
        rpId: String,
        deviceId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        signedAt: String
    ) throws -> Data {
        try buildLineSeparatedPreimage(
            domain: domainSeparator,
            fields: [
                ("rp_id", rpId),
                ("device_id", deviceId),
                ("step_up_key_id", stepUpKeyId),
                ("step_up_public_key_x963_b64", stepUpPublicKeyX963B64),
                ("challenge", challenge),
                ("signed_at", signedAt)
            ]
        )
    }
}

/// Canonical preimage 3 (`sentinel-gate-step-up-key-rotate-prev-v1`, co-signed by old step-up key on voluntary rotation).
enum StepUpKeyRotatePrevCanonicalPayload {
    static let domainSeparator = "sentinel-gate-step-up-key-rotate-prev-v1"

    static func buildPreimage(
        rpId: String,
        deviceId: String,
        prevStepUpKeyId: String,
        stepUpKeyId: String,
        stepUpPublicKeyX963B64: String,
        challenge: String,
        signedAt: String
    ) throws -> Data {
        try buildLineSeparatedPreimage(
            domain: domainSeparator,
            fields: [
                ("rp_id", rpId),
                ("device_id", deviceId),
                ("prev_step_up_key_id", prevStepUpKeyId),
                ("step_up_key_id", stepUpKeyId),
                ("step_up_public_key_x963_b64", stepUpPublicKeyX963B64),
                ("challenge", challenge),
                ("signed_at", signedAt)
            ]
        )
    }
}

/// Canonical preimage 4 (`sentinel-gate-tier-override-step-up-v1`, signed by dedicated step-up key).
enum TierOverrideStepUpCanonicalPayload {
    static let domainSeparator = "sentinel-gate-tier-override-step-up-v1"

    static func buildPreimage(
        rpId: String,
        deviceId: String,
        stepUpKeyId: String,
        changeId: String,
        category: String,
        target: String,
        challenge: String
    ) throws -> Data {
        try buildLineSeparatedPreimage(
            domain: domainSeparator,
            fields: [
                ("rp_id", rpId),
                ("device_id", deviceId),
                ("step_up_key_id", stepUpKeyId),
                ("change_id", changeId),
                ("category", category),
                ("target", target),
                ("challenge", challenge)
            ]
        )
    }
}

private func buildLineSeparatedPreimage(
    domain: String,
    fields: [(String, String)]
) throws -> Data {
    for (name, value) in fields {
        if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            || value.utf8.contains(0x0A)
            || value.utf8.contains(0x0D)
        {
            throw SigningError.invalidPreimageField(name)
        }
    }
    let lines = [domain] + fields.map(\.1)
    return Data((lines.joined(separator: "\n") + "\n").utf8)
}

/// Errors specific to dedicated biometric-bound step-up key operations.
enum StepUpKeyError: LocalizedError, Equatable {
    /// Existing step-up key was invalidated (e.g., biometry enrollment changed) and must be rotated.
    case keyInvalidated(String)
    /// Server reported `403 step_up_key_not_registered`.
    case keyNotRegisteredOnServer
    case rpIdMismatch(expected: String, actual: String)
    case deviceIdMismatch(expected: String, actual: String)
    case stepUpKeyIdMismatch(expected: String, actual: String)
    case actionBindingMismatch(expected: TierOverrideActionBinding, actual: TierOverrideActionBinding)
    case invalidResponse(String)

    var errorDescription: String? {
        switch self {
        case .keyInvalidated(let reason):
            return "生物辨識金鑰已失效，需重新註冊：\(reason)"
        case .keyNotRegisteredOnServer:
            return "伺服器尚未註冊專屬生物辨識 step-up 金鑰。"
        case .rpIdMismatch(let expected, let actual):
            return "Step-up rp_id 不符（預期 \(expected)，實際 \(actual)）。"
        case .deviceIdMismatch(let expected, let actual):
            return "Step-up device_id 不符（預期 \(expected)，實際 \(actual)）。"
        case .stepUpKeyIdMismatch(let expected, let actual):
            return "Step-up key_id 不符（預期 \(expected)，實際 \(actual)）。"
        case .actionBindingMismatch(let expected, let actual):
            return "Step-up action_binding 不符（預期 \(expected.category)/\(expected.target)，實際 \(actual.category)/\(actual.target)）。"
        case .invalidResponse(let msg):
            return "Step-up 伺服器回應無效：\(msg)"
        }
    }
}

/// Dedicated biometric-bound step-up key storage interface.
/// Unlike `DeviceKeyStoring`, `sign(preimage:localizedReason:)` binds an `LAContext` directly
/// to the Secure Enclave signing operation so hardware enforces biometry on every signature.
protocol StepUpKeyStoring {
    /// Non-mutating existence check. Must never prompt for biometrics or generate a key.
    /// Returns `nil` only when no key is enrolled (`SigningError.keyNotEnrolled`); propagates all other errors.
    func peekExistingKeyInfo() throws -> DeviceKeyInfo?
    /// Loads existing public key metadata without prompting for biometrics.
    func loadExistingKeyInfo() throws -> DeviceKeyInfo
    /// Creates a new dedicated biometric-bound P-256 key (replacing any prior key with the same tag).
    @discardableResult
    func enrollNewKey() throws -> DeviceKeyInfo
    /// Produces an ECDSA-P256-SHA256 ASN.1 DER signature using a bound `LAContext`.
    func sign(preimage: Data, localizedReason: String) async throws -> Data
    /// Promotes a staged key store to become the active signing key after server acceptance.
    func promote(from stagedStore: StepUpKeyStoring) throws
    /// Explicitly deletes the dedicated step-up key material (used on unpair or rotation).
    func deleteKey() throws
}

/// Hardware Secure Enclave P-256 step-up key store persisted under a separate Keychain tag
/// from the legacy device signing key.
///
/// Enforces `[.privateKeyUsage, .biometryCurrentSet]` in `SecAccessControl` and passes
/// `kSecUseAuthenticationContext: laContext` on retrieval so `SecKeyCreateSignature` triggers
/// and verifies biometrics inside the Secure Enclave (never a detached UI-only check).
final class SecureEnclaveStepUpKeyStore: StepUpKeyStoring {
    static let defaultKeyTag = "com.ttmuse.sentinel.step-up-signing-key.v1"
    static let alternateKeyTag = "com.ttmuse.sentinel.step-up-signing-key.v2"
    static let activeKeyTagDefaultsKey = "com.ttmuse.sentinel.step-up-active-key-tag"
    private static let metadataService = "com.ttmuse.sentinel.step-up-key-meta"

    private let userDefaults: UserDefaults
    private let persistsActiveTag: Bool
    private(set) var activeKeyTagString: String
    private var keyTag: Data
    private var metadataAccount: String
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(
        keyTag: String? = nil,
        userDefaults: UserDefaults = .standard
    ) {
        self.userDefaults = userDefaults
        if let keyTag {
            self.persistsActiveTag = false
            self.activeKeyTagString = keyTag
        } else {
            self.persistsActiveTag = true
            let saved = userDefaults.string(forKey: Self.activeKeyTagDefaultsKey)
            self.activeKeyTagString = (saved?.isEmpty == false) ? saved! : Self.defaultKeyTag
        }
        self.keyTag = Data(self.activeKeyTagString.utf8)
        self.metadataAccount = Self.metadataAccount(for: self.activeKeyTagString)
    }

    static func metadataAccount(for keyTag: String) -> String {
        let digest = SHA256.hash(data: Data(keyTag.utf8))
        let hex = digest.prefix(12).map { String(format: "%02x", $0) }.joined()
        return "public_key_info_v1.\(hex)"
    }

    func nextStagingKeyTag() -> String {
        activeKeyTagString == Self.defaultKeyTag ? Self.alternateKeyTag : Self.defaultKeyTag
    }

    func promote(from stagedStore: StepUpKeyStoring) throws {
        guard let staged = stagedStore as? SecureEnclaveStepUpKeyStore else {
            throw StepUpKeyError.invalidResponse("Incompatible step-up key store type during promotion")
        }
        let newTag = staged.activeKeyTagString
        guard newTag != activeKeyTagString else {
            return
        }
        let oldTag = activeKeyTagString
        if persistsActiveTag {
            userDefaults.set(newTag, forKey: Self.activeKeyTagDefaultsKey)
        }
        self.activeKeyTagString = newTag
        self.keyTag = Data(newTag.utf8)
        self.metadataAccount = Self.metadataAccount(for: newTag)
        // Best-effort retire previous slot after active pointer swap.
        Self.deleteKeyMaterialAndMetadata(for: oldTag)
    }

    static func peekKeyInfo(lookup: () throws -> DeviceKeyInfo) throws -> DeviceKeyInfo? {
        do {
            return try lookup()
        } catch SigningError.keyNotEnrolled {
            return nil
        }
    }

    func peekExistingKeyInfo() throws -> DeviceKeyInfo? {
        if let cached = loadCachedKeyInfo() {
            return cached
        }
        return try Self.peekKeyInfo {
            let privateKey = try copyExistingPrivateKey(context: makeNonInteractiveContext())
            let info = try buildKeyInfo(from: privateKey)
            saveCachedKeyInfo(info)
            return info
        }
    }

    func loadExistingKeyInfo() throws -> DeviceKeyInfo {
        if let cached = loadCachedKeyInfo() {
            return cached
        }
        let privateKey = try copyExistingPrivateKey(context: makeNonInteractiveContext())
        let info = try buildKeyInfo(from: privateKey)
        saveCachedKeyInfo(info)
        return info
    }

    @discardableResult
    func enrollNewKey() throws -> DeviceKeyInfo {
        try deleteKey()

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .biometryCurrentSet],
            &accessError
        ) else {
            let reason = accessError?.takeRetainedValue().localizedDescription ?? "Failed to create step-up access control"
            throw SigningError.keyGenerationFailed(reason)
        }

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: keyTag,
                kSecAttrAccessControl as String: accessControl
            ]
        ]

        var keyError: Unmanaged<CFError>?
        guard let privateKey = SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) else {
            let reason = keyError?.takeRetainedValue().localizedDescription ?? "Secure Enclave step-up key generation failed"
            throw SigningError.keyGenerationFailed(reason)
        }
        let info = try buildKeyInfo(from: privateKey)
        saveCachedKeyInfo(info)
        return info
    }

    func sign(preimage: Data, localizedReason: String) async throws -> Data {
        let context = LAContext()
        context.localizedReason = localizedReason
        context.localizedCancelTitle = "Cancel"
        defer { context.invalidate() }

        let privateKey: SecKey
        do {
            privateKey = try copyExistingPrivateKey(context: context)
        } catch {
            throw error
        }

        return try await Task.detached(priority: .userInitiated) {
            var error: Unmanaged<CFError>?
            guard let signature = SecKeyCreateSignature(
                privateKey,
                .ecdsaSignatureMessageX962SHA256,
                preimage as CFData,
                &error
            ) else {
                let cfError = error?.takeRetainedValue()
                throw Self.mapSigningError(cfError)
            }
            return signature as Data
        }.value
    }

    func deleteKey() throws {
        clearCachedKeyInfo()
        let status = Self.deleteKeyMaterial(for: activeKeyTagString)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SigningError.signingFailed("Failed to delete step-up signing key (OSStatus \(status))")
        }
        if persistsActiveTag {
            // Also clean up any leftover alternate slot on unpair.
            Self.deleteKeyMaterialAndMetadata(for: nextStagingKeyTag())
        }
    }

    private static func deleteKeyMaterial(for tag: String) -> OSStatus {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Data(tag.utf8),
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
        ]
        return SecItemDelete(deleteQuery as CFDictionary)
    }

    private static func deleteKeyMaterialAndMetadata(for tag: String) {
        _ = deleteKeyMaterial(for: tag)
        let metaQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: metadataService,
            kSecAttrAccount as String: metadataAccount(for: tag)
        ]
        SecItemDelete(metaQuery as CFDictionary)
    }

    private func makeNonInteractiveContext() -> LAContext {
        let context = LAContext()
        context.interactionNotAllowed = true
        return context
    }

    private func copyExistingPrivateKey(context: LAContext) throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecUseAuthenticationContext as String: context,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let item else { throw SigningError.keyNotEnrolled }
            return (item as! SecKey)
        case errSecItemNotFound:
            throw SigningError.keyNotEnrolled
        case errSecUserCanceled, errSecAuthFailed:
            throw SigningError.ownerPresenceDenied("Biometric authentication cancelled or failed (OSStatus \(status)).")
        case errSecInteractionNotAllowed:
            throw SigningError.biometricsUnavailable("Biometric interaction is not allowed right now (OSStatus \(status)).")
        default:
            throw SigningError.signingFailed("Failed to load step-up signing key (OSStatus \(status)).")
        }
    }

    private func buildKeyInfo(from privateKey: SecKey) throws -> DeviceKeyInfo {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw SigningError.invalidPublicKey("Unable to derive public key from Secure Enclave step-up key")
        }
        var error: Unmanaged<CFError>?
        guard let external = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "Failed to export step-up public key"
            throw SigningError.invalidPublicKey(reason)
        }
        guard external.count == 65, external.first == 0x04 else {
            throw SigningError.invalidPublicKey("Expected 65-byte uncompressed X9.63 P-256 public key")
        }
        return DeviceKeyInfo(
            keyID: DecisionCanonicalPayload.deriveKeyID(fromX963: external),
            publicKeyX963Base64: external.base64EncodedString(),
            keySource: .secureEnclave
        )
    }

    static func mapSigningError(_ cfError: CFError?) -> Error {
        guard let cfError else {
            return SigningError.signingFailed("Secure Enclave step-up signing failed")
        }
        let nsError = cfError as Error as NSError
        return mapSigningError(
            domain: nsError.domain,
            code: nsError.code,
            description: nsError.localizedDescription
        )
    }

    /// Deterministic `(domain, code)` classification for Secure Enclave / LocalAuthentication errors.
    /// Never branches on localized error text. Only genuine missing/invalidated key codes trigger rotation;
    /// unknown `OSStatus`, `errSecAuthFailed`, `errSecInteractionNotAllowed`, and `biometryLockout` fail closed
    /// without rotating the key.
    static func mapSigningError(domain: String, code: Int, description: String) -> Error {
        if domain == LAError.errorDomain {
            switch LAError.Code(rawValue: code) {
            case .userCancel, .systemCancel, .appCancel, .userFallback, .authenticationFailed:
                return SigningError.ownerPresenceDenied(description)
            case .biometryLockout:
                return SigningError.biometricsUnavailable("Biometry is locked out: \(description)")
            case .biometryNotEnrolled, .biometryNotAvailable, .passcodeNotSet, .notInteractive:
                return SigningError.biometricsUnavailable(description)
            case .invalidContext:
                return SigningError.signingFailed("LAContext invalid: \(description)")
            default:
                return SigningError.signingFailed("LAError \(code): \(description)")
            }
        }
        if domain == NSOSStatusErrorDomain {
            switch OSStatus(code) {
            case errSecUserCanceled, errSecAuthFailed:
                return SigningError.ownerPresenceDenied(description)
            case errSecInteractionNotAllowed:
                return SigningError.biometricsUnavailable("Biometric interaction is not allowed (OSStatus \(code)): \(description)")
            case errSecItemNotFound:
                return StepUpKeyError.keyInvalidated(description)
            default:
                return SigningError.signingFailed("OSStatus \(code): \(description)")
            }
        }
        return SigningError.signingFailed("[\(domain):\(code)] \(description)")
    }

    private func loadCachedKeyInfo() -> DeviceKeyInfo? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.metadataService,
            kSecAttrAccount as String: metadataAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &result) == errSecSuccess,
              let data = result as? Data else {
            return nil
        }
        return try? decoder.decode(DeviceKeyInfo.self, from: data)
    }

    private func saveCachedKeyInfo(_ info: DeviceKeyInfo) {
        guard let data = try? encoder.encode(info) else { return }
        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.metadataService,
            kSecAttrAccount as String: metadataAccount
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecItemNotFound {
            var addQuery = matchQuery
            addQuery[kSecValueData as String] = data
            addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            SecItemAdd(addQuery as CFDictionary, nil)
        }
    }

    private func clearCachedKeyInfo() {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.metadataService,
            kSecAttrAccount as String: metadataAccount
        ]
        SecItemDelete(query as CFDictionary)
    }
}

#if DEBUG && targetEnvironment(simulator)
/// Explicit DEBUG+simulator-only software P-256 step-up key store for deterministic tests.
final class SoftwareStepUpKeyStore: StepUpKeyStoring {
    private var privateKey: P256.Signing.PrivateKey?
    var peekError: Error?
    var signError: Error?
    private(set) var enrollCallCount: Int = 0
    private(set) var signCallCount: Int = 0
    private(set) var deleteCallCount: Int = 0
    private(set) var lastLocalizedReason: String?

    init(privateKey: P256.Signing.PrivateKey? = nil) {
        self.privateKey = privateKey
    }

    func peekExistingKeyInfo() throws -> DeviceKeyInfo? {
        if let peekError {
            throw peekError
        }
        guard let privateKey else { return nil }
        return Self.keyInfo(for: privateKey)
    }

    func loadExistingKeyInfo() throws -> DeviceKeyInfo {
        guard let privateKey else { throw SigningError.keyNotEnrolled }
        return Self.keyInfo(for: privateKey)
    }

    @discardableResult
    func enrollNewKey() throws -> DeviceKeyInfo {
        enrollCallCount += 1
        let key = P256.Signing.PrivateKey()
        self.privateKey = key
        self.signError = nil
        return Self.keyInfo(for: key)
    }

    func sign(preimage: Data, localizedReason: String) async throws -> Data {
        signCallCount += 1
        lastLocalizedReason = localizedReason
        if let signError {
            throw signError
        }
        guard let privateKey else { throw SigningError.keyNotEnrolled }
        do {
            return try privateKey.signature(for: preimage).derRepresentation
        } catch {
            throw SigningError.signingFailed(error.localizedDescription)
        }
    }

    func promote(from stagedStore: StepUpKeyStoring) throws {
        guard let staged = stagedStore as? SoftwareStepUpKeyStore,
              let newKey = staged.privateKey else {
            throw StepUpKeyError.invalidResponse("Incompatible or empty staged software step-up key store")
        }
        self.privateKey = newKey
        self.signError = nil
        self.peekError = nil
        staged.privateKey = nil
    }

    func deleteKey() throws {
        deleteCallCount += 1
        self.privateKey = nil
    }

    static func keyInfo(for key: P256.Signing.PrivateKey) -> DeviceKeyInfo {
        let x963 = key.publicKey.x963Representation
        return DeviceKeyInfo(
            keyID: DecisionCanonicalPayload.deriveKeyID(fromX963: x963),
            publicKeyX963Base64: x963.base64EncodedString(),
            keySource: .simulatorSoftwareKey
        )
    }
}
#endif

/// Factory selecting the platform step-up key store without ever silently downgrading real devices.
enum DeviceKeyStepUpStore {
    static func defaultStore(
        arguments: [String] = ProcessInfo.processInfo.arguments
    ) -> StepUpKeyStoring {
        #if DEBUG && targetEnvironment(simulator)
        if arguments.contains(DeviceKeyStore.simulatorSoftwareKeyLaunchArgument) {
            return SoftwareStepUpKeyStore()
        }
        return SecureEnclaveStepUpKeyStore()
        #else
        return SecureEnclaveStepUpKeyStore()
        #endif
    }
}

/// HTTP client for dedicated step-up key registration and challenge issuance (`#547`).
protocol DeviceKeyStepUpClientProtocol {
    func requestKeyChallenge(
        _ request: StepUpKeyChallengeRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> StepUpKeyChallengeResponse

    func registerStepUpKey(
        _ request: RegisterStepUpKeyRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse

    func requestChallenge(
        _ request: TierOverrideStepUpChallengeRequest,
        endpointRaw: String,
        bearerToken: String?
    ) async throws -> TierOverrideStepUpChallengeResponse
}

final class DeviceKeyStepUpClient: DeviceKeyStepUpClientProtocol {
    private let session: URLSession
    private let redirectDelegate = RejectRedirectsDelegate()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(session: URLSession = SentinelTransport.makeEphemeralSession()) {
        self.session = session
    }

    func requestKeyChallenge(
        _ request: StepUpKeyChallengeRequest,
        endpointRaw: String,
        bearerToken: String? = nil
    ) async throws -> StepUpKeyChallengeResponse {
        let baseURL = try SentinelTransport.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/tier-overrides/step-up/key/challenge")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try encoder.encode(request)
        let (data, _) = try await SentinelTransport.performRequestWithResponse(
            req,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: 200...200,
            decoder: decoder
        )
        do {
            return try decoder.decode(StepUpKeyChallengeResponse.self, from: data)
        } catch {
            throw StepUpKeyError.invalidResponse(error.localizedDescription)
        }
    }

    func registerStepUpKey(
        _ request: RegisterStepUpKeyRequest,
        endpointRaw: String,
        bearerToken: String? = nil
    ) async throws -> RegisterStepUpKeyResponse {
        let baseURL = try SentinelTransport.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/tier-overrides/step-up/key")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try encoder.encode(request)
        let (data, _) = try await SentinelTransport.performRequestWithResponse(
            req,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: 200...201,
            decoder: decoder
        )
        do {
            return try decoder.decode(RegisterStepUpKeyResponse.self, from: data)
        } catch {
            throw StepUpKeyError.invalidResponse(error.localizedDescription)
        }
    }

    func requestChallenge(
        _ request: TierOverrideStepUpChallengeRequest,
        endpointRaw: String,
        bearerToken: String? = nil
    ) async throws -> TierOverrideStepUpChallengeResponse {
        let baseURL = try SentinelTransport.validateBaseURL(endpointRaw)
        let url = baseURL.appendingPathComponent("api/v1/tier-overrides/step-up/challenge")
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        if let bearerToken, !bearerToken.isEmpty {
            req.setValue("Bearer \(bearerToken)", forHTTPHeaderField: "Authorization")
        }
        req.httpBody = try encoder.encode(request)
        let (data, _) = try await SentinelTransport.performRequestWithResponse(
            req,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: 200...200,
            decoder: decoder
        )
        do {
            return try decoder.decode(TierOverrideStepUpChallengeResponse.self, from: data)
        } catch {
            throw StepUpKeyError.invalidResponse(error.localizedDescription)
        }
    }
}

/// Option 2 tier-override step-up provider backed by a dedicated biometric-bound
/// Secure Enclave P-256 key (`#547`).
///
/// Supports:
/// - One-time registration for existing paired devices lacking a step-up key locally or on server.
/// - Clean single-shot re-registration/rotation when `403 step_up_key_not_registered` or biometric
///   enrollment invalidates the Secure Enclave key.
/// - Fail-closed cancellation (never retries or regenerates keys when the user cancels Face ID).
/// Production management interface for user-initiated step-up key rotation and recovery (`#547`).
protocol TierOverrideStepUpKeyManaging {
    @discardableResult
    func recoverStepUpKey(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse

    @discardableResult
    func rotateStepUpKeyVoluntarily(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse
}

final class DeviceKeyStepUpProvider: TierOverrideStepUpProviding, TierOverrideStepUpKeyManaging {
    private let client: DeviceKeyStepUpClientProtocol
    private let legacyKeyStore: DeviceKeyStoring
    private let stepUpKeyStore: StepUpKeyStoring
    private let stagingKeyStoreFactory: () -> StepUpKeyStoring
    private let nowProvider: () -> Date
    private let bearerTokenProvider: () -> String?

    init(
        client: DeviceKeyStepUpClientProtocol = DeviceKeyStepUpClient(),
        legacyKeyStore: DeviceKeyStoring,
        stepUpKeyStore: StepUpKeyStoring,
        stagingKeyStoreFactory: (() -> StepUpKeyStoring)? = nil,
        nowProvider: @escaping () -> Date = Date.init,
        bearerTokenProvider: @escaping () -> String? = { nil }
    ) {
        self.client = client
        self.legacyKeyStore = legacyKeyStore
        self.stepUpKeyStore = stepUpKeyStore
        self.stagingKeyStoreFactory = stagingKeyStoreFactory ?? {
            if let seStore = stepUpKeyStore as? SecureEnclaveStepUpKeyStore {
                return SecureEnclaveStepUpKeyStore(keyTag: seStore.nextStagingKeyTag())
            }
            #if DEBUG && targetEnvironment(simulator)
            return SoftwareStepUpKeyStore()
            #else
            return SecureEnclaveStepUpKeyStore(keyTag: SecureEnclaveStepUpKeyStore.alternateKeyTag)
            #endif
        }
        self.nowProvider = nowProvider
        self.bearerTokenProvider = bearerTokenProvider
    }

    func obtainActionBoundAssertion(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverridePasskeyAssertion {
        throw SigningError.ownerPresenceDenied("Device-key step-up provider does not issue WebAuthn passkey assertions.")
    }

    func obtainStepUpProof(
        endpointRaw: String,
        rpId: String?,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverrideStepUpProof {
        let baseURL = try SentinelTransport.validateBaseURL(endpointRaw)
        guard let endpointHost = baseURL.host?.lowercased(), !endpointHost.isEmpty else {
            throw StepUpKeyError.invalidResponse("Missing endpoint host")
        }
        let trimmedRpId = rpId?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let expectedRpId = trimmedRpId.isEmpty ? endpointHost : trimmedRpId
        let bearerToken = bearerTokenProvider()

        // 1. Ensure a local dedicated step-up key exists and is registered (first-time upgrade).
        var localKeyInfo = try stepUpKeyStore.peekExistingKeyInfo()
        if localKeyInfo == nil {
            localKeyInfo = try await enrollAndRegisterStepUpKey(
                endpointRaw: endpointRaw,
                rpId: expectedRpId,
                deviceId: deviceId,
                rotationReason: .initial,
                bearerToken: bearerToken
            )
        }

        let binding = TierOverrideActionBinding(
            changeId: changeId,
            category: category,
            target: target
        )
        let challengeReq = TierOverrideStepUpChallengeRequest(
            deviceId: deviceId,
            actionBinding: binding
        )

        // 2. Request a single-use action-bound challenge; handle `403 step_up_key_not_registered` once.
        let challengeResp: TierOverrideStepUpChallengeResponse
        do {
            challengeResp = try await client.requestChallenge(
                challengeReq,
                endpointRaw: endpointRaw,
                bearerToken: bearerToken
            )
        } catch let error where Self.isStepUpKeyNotRegistered(error) {
            localKeyInfo = try await registerOrEnrollStepUpKey(
                endpointRaw: endpointRaw,
                rpId: expectedRpId,
                deviceId: deviceId,
                existingKeyInfo: localKeyInfo,
                bearerToken: bearerToken
            )
            challengeResp = try await client.requestChallenge(
                challengeReq,
                endpointRaw: endpointRaw,
                bearerToken: bearerToken
            )
        }

        try validateChallengeResponse(
            challengeResp,
            expectedRpId: expectedRpId,
            expectedDeviceId: deviceId,
            expectedActionBinding: binding
        )

        var activeKeyInfo = try requireMatchingKeyInfo(
            localKeyInfo: localKeyInfo,
            serverStepUpKeyId: challengeResp.stepUpKeyId
        )

        // 3. Sign canonical preimage 3 with bound `LAContext`.
        let reason = "確認生物辨識以調低「\(category)」層級至 \(target)"
        let preimage = try TierOverrideStepUpCanonicalPayload.buildPreimage(
            rpId: challengeResp.rpId,
            deviceId: deviceId,
            stepUpKeyId: activeKeyInfo.keyID,
            changeId: changeId,
            category: category,
            target: target,
            challenge: challengeResp.challenge
        )

        do {
            let sig = try await stepUpKeyStore.sign(preimage: preimage, localizedReason: reason)
            return .deviceKeyStepUp(
                TierOverrideDeviceKeyStepUp(
                    challenge: challengeResp.challenge,
                    signatureDerB64: sig.base64EncodedString()
                )
            )
        } catch let error where Self.isKeyInvalidated(error) {
            // Biometry enrollment changed and invalidated the Secure Enclave key: rotate once.
            activeKeyInfo = try await enrollAndRegisterStepUpKey(
                endpointRaw: endpointRaw,
                rpId: expectedRpId,
                deviceId: deviceId,
                rotationReason: .invalidationRecovery,
                bearerToken: bearerToken
            )
            let rotatedChallenge = try await client.requestChallenge(
                challengeReq,
                endpointRaw: endpointRaw,
                bearerToken: bearerToken
            )
            try validateChallengeResponse(
                rotatedChallenge,
                expectedRpId: expectedRpId,
                expectedDeviceId: deviceId,
                expectedActionBinding: binding
            )
            guard rotatedChallenge.stepUpKeyId == activeKeyInfo.keyID else {
                throw StepUpKeyError.stepUpKeyIdMismatch(
                    expected: activeKeyInfo.keyID,
                    actual: rotatedChallenge.stepUpKeyId
                )
            }
            let rotatedPreimage = try TierOverrideStepUpCanonicalPayload.buildPreimage(
                rpId: rotatedChallenge.rpId,
                deviceId: deviceId,
                stepUpKeyId: activeKeyInfo.keyID,
                changeId: changeId,
                category: category,
                target: target,
                challenge: rotatedChallenge.challenge
            )
            let sig = try await stepUpKeyStore.sign(preimage: rotatedPreimage, localizedReason: reason)
            return .deviceKeyStepUp(
                TierOverrideDeviceKeyStepUp(
                    challenge: rotatedChallenge.challenge,
                    signatureDerB64: sig.base64EncodedString()
                )
            )
        }
    }

    private func registerOrEnrollStepUpKey(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        existingKeyInfo: DeviceKeyInfo?,
        bearerToken: String?
    ) async throws -> DeviceKeyInfo {
        if let existingKeyInfo {
            do {
                try await registerExistingStepUpKey(
                    stepUpKeyInfo: existingKeyInfo,
                    endpointRaw: endpointRaw,
                    rpId: rpId,
                    deviceId: deviceId,
                    rotationReason: .initial,
                    previousStepUpKeyInfo: nil,
                    previousStepUpSigner: nil,
                    bearerToken: bearerToken
                )
                return existingKeyInfo
            } catch let error where Self.isKeyInvalidated(error) {
                return try await enrollAndRegisterStepUpKey(
                    endpointRaw: endpointRaw,
                    rpId: rpId,
                    deviceId: deviceId,
                    rotationReason: .invalidationRecovery,
                    bearerToken: bearerToken
                )
            }
        }
        return try await enrollAndRegisterStepUpKey(
            endpointRaw: endpointRaw,
            rpId: rpId,
            deviceId: deviceId,
            rotationReason: .initial,
            bearerToken: bearerToken
        )
    }

    /// User-initiated invalidation recovery (`rotation_reason == "invalidation_recovery"`).
    /// Replaces a dead/invalidated step-up key using enrolled legacy device key authorization
    /// and a new step-up key PoP signature; the server broadcasts a security alert.
    @discardableResult
    func recoverStepUpKey(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        bearerToken: String? = nil
    ) async throws -> RegisterStepUpKeyResponse {
        let newKeyInfo = try stepUpKeyStore.enrollNewKey()
        do {
            return try await registerExistingStepUpKey(
                stepUpKeyInfo: newKeyInfo,
                endpointRaw: endpointRaw,
                rpId: rpId,
                deviceId: deviceId,
                rotationReason: .invalidationRecovery,
                previousStepUpKeyInfo: nil,
                previousStepUpSigner: nil,
                bearerToken: bearerToken ?? bearerTokenProvider()
            )
        } catch {
            try? stepUpKeyStore.deleteKey()
            throw error
        }
    }

    /// Production user-initiated voluntary rotation (`rotation_reason == "voluntary"`).
    @discardableResult
    func rotateStepUpKeyVoluntarily(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        bearerToken: String? = nil
    ) async throws -> RegisterStepUpKeyResponse {
        let stagingStore = stagingKeyStoreFactory()
        return try await rotateStepUpKeyVoluntarily(
            endpointRaw: endpointRaw,
            rpId: rpId,
            deviceId: deviceId,
            newKeyStore: stagingStore,
            bearerToken: bearerToken
        )
    }

    /// Voluntarily rotates an active step-up key to `newKeyStore`, requiring a co-signature from
    /// the currently active `stepUpKeyStore` over `sentinel-gate-step-up-key-rotate-prev-v1`.
    @discardableResult
    func rotateStepUpKeyVoluntarily(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        newKeyStore: StepUpKeyStoring,
        bearerToken: String? = nil
    ) async throws -> RegisterStepUpKeyResponse {
        let prevKeyInfo = try stepUpKeyStore.loadExistingKeyInfo()
        let newKeyInfo = try newKeyStore.enrollNewKey()
        do {
            let resp = try await registerExistingStepUpKey(
                stepUpKeyInfo: newKeyInfo,
                signingStore: newKeyStore,
                endpointRaw: endpointRaw,
                rpId: rpId,
                deviceId: deviceId,
                rotationReason: .voluntary,
                previousStepUpKeyInfo: prevKeyInfo,
                previousStepUpSigner: { preimage, reason in
                    try await self.stepUpKeyStore.sign(preimage: preimage, localizedReason: reason)
                },
                bearerToken: bearerToken ?? bearerTokenProvider()
            )
            try stepUpKeyStore.promote(from: newKeyStore)
            return resp
        } catch {
            try? newKeyStore.deleteKey()
            throw error
        }
    }

    private func enrollAndRegisterStepUpKey(
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        rotationReason: StepUpKeyRotationReason,
        bearerToken: String?
    ) async throws -> DeviceKeyInfo {
        let newKeyInfo = try stepUpKeyStore.enrollNewKey()
        do {
            try await registerExistingStepUpKey(
                stepUpKeyInfo: newKeyInfo,
                endpointRaw: endpointRaw,
                rpId: rpId,
                deviceId: deviceId,
                rotationReason: rotationReason,
                previousStepUpKeyInfo: nil,
                previousStepUpSigner: nil,
                bearerToken: bearerToken
            )
            return newKeyInfo
        } catch {
            // Do not leave an unregistered orphan key behind on failure.
            try? stepUpKeyStore.deleteKey()
            throw error
        }
    }

    @discardableResult
    private func registerExistingStepUpKey(
        stepUpKeyInfo: DeviceKeyInfo,
        signingStore: StepUpKeyStoring? = nil,
        endpointRaw: String,
        rpId: String,
        deviceId: String,
        rotationReason: StepUpKeyRotationReason,
        previousStepUpKeyInfo: DeviceKeyInfo?,
        previousStepUpSigner: ((Data, String) async throws -> Data)?,
        bearerToken: String?
    ) async throws -> RegisterStepUpKeyResponse {
        let activeSigningStore = signingStore ?? stepUpKeyStore
        let legacyKeyInfo = try legacyKeyStore.loadExistingKeyInfo()
        let keyChallengeResp = try await client.requestKeyChallenge(
            StepUpKeyChallengeRequest(deviceId: deviceId),
            endpointRaw: endpointRaw,
            bearerToken: bearerToken
        )
        guard keyChallengeResp.deviceId == deviceId else {
            throw StepUpKeyError.deviceIdMismatch(expected: deviceId, actual: keyChallengeResp.deviceId)
        }
        guard !keyChallengeResp.rpId.isEmpty,
              keyChallengeResp.rpId.caseInsensitiveCompare(rpId) == .orderedSame else {
            throw StepUpKeyError.rpIdMismatch(expected: rpId, actual: keyChallengeResp.rpId)
        }

        let challenge = keyChallengeResp.challenge
        let signedAt = DecisionCanonicalPayload.formatRFC3339UTCSeconds(nowProvider())

        let devicePreimage = try StepUpKeyRegisterCanonicalPayload.buildPreimage(
            rpId: rpId,
            deviceId: deviceId,
            keyId: legacyKeyInfo.keyID,
            stepUpKeyId: stepUpKeyInfo.keyID,
            stepUpPublicKeyX963B64: stepUpKeyInfo.publicKeyX963Base64,
            challenge: challenge,
            rotationReason: rotationReason,
            signedAt: signedAt
        )
        let deviceSig = try legacyKeyStore.sign(preimage: devicePreimage)

        let popPreimage = try StepUpKeyPopCanonicalPayload.buildPreimage(
            rpId: rpId,
            deviceId: deviceId,
            stepUpKeyId: stepUpKeyInfo.keyID,
            stepUpPublicKeyX963B64: stepUpKeyInfo.publicKeyX963Base64,
            challenge: challenge,
            signedAt: signedAt
        )
        let popSig = try await activeSigningStore.sign(
            preimage: popPreimage,
            localizedReason: "註冊專屬生物辨識安全金鑰以保護層級調降"
        )

        var previousStepUpSigB64: String? = nil
        if rotationReason == .voluntary {
            guard let prevInfo = previousStepUpKeyInfo, let prevSigner = previousStepUpSigner else {
                throw StepUpKeyError.invalidResponse("Voluntary rotation requires previous step-up key signature")
            }
            let prevPreimage = try StepUpKeyRotatePrevCanonicalPayload.buildPreimage(
                rpId: rpId,
                deviceId: deviceId,
                prevStepUpKeyId: prevInfo.keyID,
                stepUpKeyId: stepUpKeyInfo.keyID,
                stepUpPublicKeyX963B64: stepUpKeyInfo.publicKeyX963Base64,
                challenge: challenge,
                signedAt: signedAt
            )
            let prevSig = try await prevSigner(
                prevPreimage,
                "確認生物辨識以授權輪替專屬安全金鑰"
            )
            previousStepUpSigB64 = prevSig.base64EncodedString()
        }

        let req = RegisterStepUpKeyRequest(
            rpId: rpId,
            deviceId: deviceId,
            keyId: legacyKeyInfo.keyID,
            stepUpKeyId: stepUpKeyInfo.keyID,
            stepUpPublicKeyX963B64: stepUpKeyInfo.publicKeyX963Base64,
            challenge: challenge,
            rotationReason: rotationReason,
            signedAt: signedAt,
            deviceSignatureDerB64: deviceSig.base64EncodedString(),
            stepUpPopSignatureDerB64: popSig.base64EncodedString(),
            previousStepUpSignatureDerB64: previousStepUpSigB64
        )
        let resp = try await client.registerStepUpKey(
            req,
            endpointRaw: endpointRaw,
            bearerToken: bearerToken
        )
        guard resp.deviceId == deviceId else {
            throw StepUpKeyError.deviceIdMismatch(expected: deviceId, actual: resp.deviceId)
        }
        guard resp.rpId.caseInsensitiveCompare(rpId) == .orderedSame else {
            throw StepUpKeyError.rpIdMismatch(expected: rpId, actual: resp.rpId)
        }
        guard resp.stepUpKeyId == stepUpKeyInfo.keyID else {
            throw StepUpKeyError.stepUpKeyIdMismatch(expected: stepUpKeyInfo.keyID, actual: resp.stepUpKeyId)
        }
        return resp
    }

    private func validateChallengeResponse(
        _ resp: TierOverrideStepUpChallengeResponse,
        expectedRpId: String,
        expectedDeviceId: String,
        expectedActionBinding: TierOverrideActionBinding
    ) throws {
        guard resp.deviceId == expectedDeviceId else {
            throw StepUpKeyError.deviceIdMismatch(expected: expectedDeviceId, actual: resp.deviceId)
        }
        guard !resp.rpId.isEmpty, resp.rpId.caseInsensitiveCompare(expectedRpId) == .orderedSame else {
            throw StepUpKeyError.rpIdMismatch(expected: expectedRpId, actual: resp.rpId)
        }
        guard resp.actionBinding == expectedActionBinding else {
            throw StepUpKeyError.actionBindingMismatch(
                expected: expectedActionBinding,
                actual: resp.actionBinding
            )
        }
    }

    private func requireMatchingKeyInfo(
        localKeyInfo: DeviceKeyInfo?,
        serverStepUpKeyId: String
    ) throws -> DeviceKeyInfo {
        guard let localKeyInfo else {
            throw SigningError.keyNotEnrolled
        }
        guard localKeyInfo.keyID == serverStepUpKeyId else {
            throw StepUpKeyError.stepUpKeyIdMismatch(expected: serverStepUpKeyId, actual: localKeyInfo.keyID)
        }
        return localKeyInfo
    }

    static func isStepUpKeyNotRegistered(_ error: Error) -> Bool {
        if case PairingError.httpError(let status, let code, _) = error {
            return status == 403 && code == "step_up_key_not_registered"
        }
        if case StepUpKeyError.keyNotRegisteredOnServer = error {
            return true
        }
        return false
    }

    static func isKeyInvalidated(_ error: Error) -> Bool {
        if case StepUpKeyError.keyInvalidated = error {
            return true
        }
        if case SigningError.keyNotEnrolled = error {
            return true
        }
        return false
    }
}
