import CryptoKit
import Foundation
import Security

/// Identifies where the device signing key resides.
/// Production real-device builds always use `.secureEnclave`.
enum DeviceKeySource: String, Codable, Equatable {
    case secureEnclave = "secure_enclave"
    case simulatorSoftwareKey = "simulator_software_key"
    case demoLocalKey = "demo_local_key"

    var displayLabel: String {
        switch self {
        case .secureEnclave:
            return "Secure Enclave"
        case .simulatorSoftwareKey:
            return "Simulator Software Key"
        case .demoLocalKey:
            return "Demo Key (Local Only)"
        }
    }
}

/// Public enrollment metadata for a device signing key.
/// Private key material is never exposed or exported.
struct DeviceKeyInfo: Codable, Equatable {
    let keyID: String
    /// Uncompressed ANSI X9.63 P-256 public key (65 bytes: 0x04 || X(32) || Y(32)), Base64-encoded.
    let publicKeyX963Base64: String
    let keySource: DeviceKeySource

    enum CodingKeys: String, CodingKey {
        case keyID = "key_id"
        case publicKeyX963Base64 = "public_key_x963_b64"
        case keySource = "key_source"
    }
}

/// Frozen #135 canonical decision preimage builder and RFC 3339 formatter.
enum DecisionCanonicalPayload {
    static let domainSeparator = "sentinel-gate-decision-v1"

    /// Formats a timestamp as RFC 3339 UTC with seconds precision (no fractional seconds, trailing `Z`).
    static func formatRFC3339UTCSeconds(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.string(from: date)
    }

    /// Builds the exact domain-separated UTF-8 preimage defined in openabdev/openab-sentinel#135:
    /// ```
    /// sentinel-gate-decision-v1\n
    /// {rp_id}\n
    /// {device_id}\n
    /// {key_id}\n
    /// {decision_id}\n
    /// {event_id}\n
    /// {decision}\n
    /// {signed_at}\n
    /// ```
    /// Rejects any field containing `\n` or `\r`.
    static func buildPreimage(
        rpId: String,
        deviceId: String,
        keyId: String,
        decisionId: String,
        eventId: String,
        decision: DecisionKind,
        signedAt: String
    ) throws -> Data {
        let fields: [(String, String)] = [
            ("rp_id", rpId),
            ("device_id", deviceId),
            ("key_id", keyId),
            ("decision_id", decisionId),
            ("event_id", eventId),
            ("decision", decision.rawValue),
            ("signed_at", signedAt)
        ]
        for (name, value) in fields {
            if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw SigningError.invalidPreimageField(name)
            }
            if value.utf8.contains(0x0A) || value.utf8.contains(0x0D) {
                throw SigningError.invalidPreimageField(name)
            }
        }
        let lines = [domainSeparator] + fields.map(\.1)
        let text = lines.joined(separator: "\n") + "\n"
        return Data(text.utf8)
    }

    /// Derives a stable, preimage-safe `key_id` from an uncompressed X9.63 P-256 public key.
    static func deriveKeyID(fromX963 x963Data: Data) -> String {
        let digest = SHA256.hash(data: x963Data)
        let prefix = digest.prefix(8).map { String(format: "%02x", $0) }.joined()
        return "pk_\(prefix)"
    }
}

/// Device signing key lifecycle interface (openabdev/openab-sentinel#136).
/// Loss or corruption of an enrolled key must fail closed (`SigningError.keyNotEnrolled`)
/// and never silently regenerate a replacement key.
protocol DeviceKeyStoring {
    /// Non-mutating existence check. Must never generate or enroll a key when none exists.
    func peekExistingKeyInfo() -> DeviceKeyInfo?
    func loadExistingKeyInfo() throws -> DeviceKeyInfo
    func enrollNewKey() throws -> DeviceKeyInfo
    /// Produces an ECDSA-P256-SHA256 ASN.1 DER signature over `preimage`.
    func sign(preimage: Data) throws -> Data
    /// Explicitly deletes enrolled key material (used on unpair).
    func deleteKey() throws
}

/// Hardware Secure Enclave P-256 device key store persisted by application tag in Keychain.
/// Private key material is non-exportable and bound to this device only.
final class SecureEnclaveDeviceKeyStore: DeviceKeyStoring {
    static let defaultKeyTag = "com.ttmuse.sentinel.device-signing-key.v1"

    private let keyTag: Data

    init(keyTag: String = SecureEnclaveDeviceKeyStore.defaultKeyTag) {
        self.keyTag = Data(keyTag.utf8)
    }

    func peekExistingKeyInfo() -> DeviceKeyInfo? {
        guard let privateKey = try? copyExistingPrivateKey() else {
            return nil
        }
        return try? buildKeyInfo(from: privateKey)
    }

    func loadExistingKeyInfo() throws -> DeviceKeyInfo {
        let privateKey = try copyExistingPrivateKey()
        return try buildKeyInfo(from: privateKey)
    }

    func deleteKey() throws {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
        ]
        let status = SecItemDelete(deleteQuery as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw SigningError.signingFailed("Failed to delete device signing key (OSStatus \(status))")
        }
    }

    func enrollNewKey() throws -> DeviceKeyInfo {
        // Explicit re-enrollment deletes any prior key with this tag before creating a new one.
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave
        ]
        SecItemDelete(deleteQuery as CFDictionary)

        var accessError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            &accessError
        ) else {
            let reason = accessError?.takeRetainedValue().localizedDescription ?? "Failed to create access control"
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
            let reason = keyError?.takeRetainedValue().localizedDescription ?? "Secure Enclave key generation failed"
            throw SigningError.keyGenerationFailed(reason)
        }
        return try buildKeyInfo(from: privateKey)
    }

    func sign(preimage: Data) throws -> Data {
        let privateKey = try copyExistingPrivateKey()
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            privateKey,
            .ecdsaSignatureMessageX962SHA256,
            preimage as CFData,
            &error
        ) else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "Secure Enclave signing failed"
            throw SigningError.signingFailed(reason)
        }
        return signature as Data
    }

    private func copyExistingPrivateKey() throws -> SecKey {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let item else {
            throw SigningError.keyNotEnrolled
        }
        return (item as! SecKey)
    }

    private func buildKeyInfo(from privateKey: SecKey) throws -> DeviceKeyInfo {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw SigningError.invalidPublicKey("Unable to derive public key from Secure Enclave key")
        }
        var error: Unmanaged<CFError>?
        guard let external = SecKeyCopyExternalRepresentation(publicKey, &error) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "Failed to export public key"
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
}

#if DEBUG && targetEnvironment(simulator)
/// Explicit DEBUG+simulator-only software P-256 key store.
/// Never compiled into real-device builds (including real-device DEBUG builds).
/// Never used as a silent fallback on real devices.
final class SoftwareDeviceKeyStore: DeviceKeyStoring {
    private var privateKey: P256.Signing.PrivateKey?
    private let autoEnrollOnFirstAccess: Bool

    init(
        privateKey: P256.Signing.PrivateKey? = nil,
        autoEnrollOnFirstAccess: Bool = false
    ) {
        self.privateKey = privateKey
        self.autoEnrollOnFirstAccess = autoEnrollOnFirstAccess
    }

    func peekExistingKeyInfo() -> DeviceKeyInfo? {
        guard let existing = privateKey else {
            return nil
        }
        return Self.keyInfo(for: existing)
    }

    func loadExistingKeyInfo() throws -> DeviceKeyInfo {
        let key = try requireKey()
        return Self.keyInfo(for: key)
    }

    @discardableResult
    func enrollNewKey() throws -> DeviceKeyInfo {
        let key = P256.Signing.PrivateKey()
        self.privateKey = key
        return Self.keyInfo(for: key)
    }

    func deleteKey() throws {
        self.privateKey = nil
    }

    func sign(preimage: Data) throws -> Data {
        let key = try requireKey()
        do {
            return try key.signature(for: preimage).derRepresentation
        } catch {
            throw SigningError.signingFailed(error.localizedDescription)
        }
    }

    private func requireKey() throws -> P256.Signing.PrivateKey {
        if let existing = privateKey {
            return existing
        }
        if autoEnrollOnFirstAccess {
            let generated = P256.Signing.PrivateKey()
            self.privateKey = generated
            return generated
        }
        throw SigningError.keyNotEnrolled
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

/// Factory selecting the platform device key store without ever silently downgrading real devices.
enum DeviceKeyStore {
    static let simulatorSoftwareKeyLaunchArgument = "--use-software-device-key"

    static func defaultStore(
        arguments: [String] = ProcessInfo.processInfo.arguments
    ) -> DeviceKeyStoring {
        #if DEBUG && targetEnvironment(simulator)
        if arguments.contains(simulatorSoftwareKeyLaunchArgument) {
            return SoftwareDeviceKeyStore(autoEnrollOnFirstAccess: true)
        }
        return SecureEnclaveDeviceKeyStore()
        #else
        return SecureEnclaveDeviceKeyStore()
        #endif
    }
}
