import AuthenticationServices
import CryptoKit
import Foundation
import Security
import UIKit

/// Canonical PoP preimage builder matching `sentinel_gate_core::crypto::canonical_passkey_register_preimage`.
/// Binds WebAuthn registration to the enrolled Secure Enclave device signing key.
enum PasskeyRegisterCanonicalPayload {
    static let domainSeparator = "sentinel-gate-passkey-register-v1"

    static func sha256Hex(_ data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    static func buildPreimage(
        rpId: String,
        tailnetIdentity: String,
        deviceId: String,
        keyId: String,
        challenge: String,
        attestationObjectSHA256Hex: String
    ) throws -> Data {
        let fields: [(String, String)] = [
            ("rp_id", rpId),
            ("tailnet_identity", tailnetIdentity),
            ("device_id", deviceId),
            ("key_id", keyId),
            ("challenge", challenge),
            ("attestation_object_sha256_hex", attestationObjectSHA256Hex)
        ]
        for (name, value) in fields {
            if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                || value.utf8.contains(0x0A)
                || value.utf8.contains(0x0D)
            {
                throw PasskeyError.invalidResponse("Invalid PoP field '\(name)'")
            }
        }
        let lines = [domainSeparator] + fields.map(\.1)
        return Data((lines.joined(separator: "\n") + "\n").utf8)
    }
}

/// Wire models matching `crates/sentinel-gate-core/src/types.rs` for Passkey owner-presence ceremonies.
struct PasskeyRegisterOptionsRequest: Codable, Equatable {
    let deviceId: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
    }
}

struct PasskeyRegisterOptionsResponse: Codable, Equatable {
    let rpId: String
    let rpName: String
    let deviceId: String
    let userId: String
    let userName: String
    let challenge: String
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case rpName = "rp_name"
        case deviceId = "device_id"
        case userId = "user_id"
        case userName = "user_name"
        case challenge
        case expiresAt = "expires_at"
    }
}

struct PasskeyRegisterCompleteRequest: Codable, Equatable {
    let deviceId: String
    let keyId: String
    let challenge: String
    let clientDataJSONB64: String
    let attestationObjectB64: String
    let deviceSignatureDerB64: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case keyId = "key_id"
        case challenge
        case clientDataJSONB64 = "client_data_json_b64"
        case attestationObjectB64 = "attestation_object_b64"
        case deviceSignatureDerB64 = "device_signature_der_b64"
    }
}

struct PasskeyCredentialRecord: Codable, Equatable {
    let credentialId: String
    let deviceId: String
    let tailnetIdentity: String
    let publicKeyX963B64: String
    let signCount: UInt32
    let registeredAt: String

    enum CodingKeys: String, CodingKey {
        case credentialId = "credential_id"
        case deviceId = "device_id"
        case tailnetIdentity = "tailnet_identity"
        case publicKeyX963B64 = "public_key_x963_b64"
        case signCount = "sign_count"
        case registeredAt = "registered_at"
    }
}

struct PasskeyAuthOptionsRequest: Codable, Equatable {
    let deviceId: String
    let actionBinding: TierOverrideActionBinding?

    init(deviceId: String, actionBinding: TierOverrideActionBinding? = nil) {
        self.deviceId = deviceId
        self.actionBinding = actionBinding
    }

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case actionBinding = "action_binding"
    }
}

/// Mutually exclusive step-up proof accepted by `PUT /api/v1/tier-overrides` on downgrades (`#460` / `#547`).
enum TierOverrideStepUpProof: Equatable {
    case passkey(TierOverridePasskeyAssertion)
    case deviceKeyStepUp(TierOverrideDeviceKeyStepUp)
}

/// Provides a fresh, single-use, action-bound step-up proof for tier downgrades (`#460` / `#547`).
protocol TierOverrideStepUpProviding {
    func obtainActionBoundAssertion(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverridePasskeyAssertion

    func obtainStepUpProof(
        endpointRaw: String,
        rpId: String?,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverrideStepUpProof
}

extension TierOverrideStepUpProviding {
    func obtainStepUpProof(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverrideStepUpProof {
        try await obtainStepUpProof(
            endpointRaw: endpointRaw,
            rpId: nil,
            deviceId: deviceId,
            changeId: changeId,
            category: category,
            target: target
        )
    }

    func obtainStepUpProof(
        endpointRaw: String,
        rpId: String?,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverrideStepUpProof {
        let assertion = try await obtainActionBoundAssertion(
            endpointRaw: endpointRaw,
            deviceId: deviceId,
            changeId: changeId,
            category: category,
            target: target
        )
        return .passkey(assertion)
    }
}

struct PasskeyAuthOptionsResponse: Codable, Equatable {
    let rpId: String
    let deviceId: String
    let challenge: String
    let allowCredentials: [String]
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case deviceId = "device_id"
        case challenge
        case allowCredentials = "allow_credentials"
        case expiresAt = "expires_at"
    }
}

struct PasskeyAuthCompleteRequest: Codable, Equatable {
    let deviceId: String
    let challenge: String
    let credentialId: String
    let clientDataJSONB64: String
    let authenticatorDataB64: String
    let signatureB64: String

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case challenge
        case credentialId = "credential_id"
        case clientDataJSONB64 = "client_data_json_b64"
        case authenticatorDataB64 = "authenticator_data_b64"
        case signatureB64 = "signature_b64"
    }
}

/// Short-lived feed/WS session bearer returned after successful Passkey assertion.
/// Held in Keychain only; never silently refreshed after expiry.
struct PasskeySession: Codable, Equatable {
    let sessionToken: String
    let expiresAt: String
    let ttlSecs: Int64
    let deviceId: String
    let rpId: String

    enum CodingKeys: String, CodingKey {
        case sessionToken = "session_token"
        case expiresAt = "expires_at"
        case ttlSecs = "ttl_secs"
        case deviceId = "device_id"
        case rpId = "rp_id"
    }

    var expiryDate: Date? {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let date = formatter.date(from: expiresAt) {
            return date
        }
        formatter.formatOptions = [.withInternetDateTime]
        return formatter.date(from: expiresAt)
    }

    func isExpired(at now: Date = Date()) -> Bool {
        guard let expiry = expiryDate else {
            return true
        }
        return now >= expiry
    }
}

enum PasskeyAuthState: Equatable {
    case notRegistered
    case ready(credentialId: String)
    case authenticated(expiresAt: Date)
    case expired
    case credentialLost(String)
    case failed(String)
}

struct PasskeyRegistrationResult: Equatable {
    let clientDataJSON: Data
    let attestationObject: Data
}

struct PasskeyAssertionResult: Equatable {
    let credentialId: Data
    let clientDataJSON: Data
    let authenticatorData: Data
    let signature: Data
}

enum PasskeyError: LocalizedError, Equatable {
    case notPaired
    case invalidEndpoint(String)
    case canceled
    case credentialLost(String)
    case sessionExpired
    case sessionRequired
    case counterRegression
    case rpIdMismatch(String)
    case rateLimited
    case redirectRejected(statusCode: Int)
    case transportError(String)
    case invalidResponse(String)
    case httpError(statusCode: Int, code: String?, message: String)
    case authorizationFailed(String)

    var errorDescription: String? {
        localizedDescription(for: .default)
    }

    func localizedDescription(for language: AppLanguage) -> String {
        switch self {
        case .notPaired:
            return L10n.t("passkey_err_not_paired", language)
        case .invalidEndpoint(let msg):
            return L10n.f("passkey_err_invalid_endpoint", language, msg)
        case .canceled:
            return L10n.t("passkey_err_canceled", language)
        case .credentialLost(let msg):
            return L10n.f("passkey_err_credential_lost", language, msg)
        case .sessionExpired:
            return L10n.t("passkey_err_session_expired", language)
        case .sessionRequired:
            return L10n.t("passkey_err_session_required", language)
        case .counterRegression:
            return L10n.t("passkey_err_counter_regression", language)
        case .rpIdMismatch(let msg):
            return L10n.f("passkey_err_rp_id_mismatch", language, msg)
        case .rateLimited:
            return L10n.t("passkey_err_rate_limited", language)
        case .redirectRejected(let status):
            return L10n.f("passkey_err_redirect_rejected", language, status)
        case .transportError(let msg):
            return L10n.f("passkey_err_transport", language, msg)
        case .invalidResponse(let msg):
            return L10n.f("passkey_err_invalid_response", language, msg)
        case .httpError(_, let code, let message):
            if let code, !code.isEmpty {
                return "\(message) (\(code))"
            }
            return message
        case .authorizationFailed(let msg):
            return L10n.f("passkey_err_auth_failed", language, msg)
        }
    }
}

enum Base64URL {
    static func encode(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func decode(_ string: String) -> Data? {
        var padded = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = padded.count % 4
        if remainder != 0 {
            padded += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: padded)
    }
}

protocol PasskeySessionStoring {
    func loadSession() -> PasskeySession?
    func saveSession(_ session: PasskeySession) throws
    func clearSession()
    func loadCredentialId() -> String?
    func saveCredentialId(_ credentialId: String) throws
    func clearCredentialId()
}

/// Keychain-backed storage with atomic updates (`SecItemUpdate` -> `SecItemAdd` fallback).
final class KeychainPasskeySessionStore: PasskeySessionStoring {
    private let service = "com.ttmuse.sentinel.passkey"
    private let sessionAccount = "short_lived_feed_session_v1"
    private let credentialIDAccount = "passkey_credential_id_v1"
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    func loadSession() -> PasskeySession? {
        guard let data = readItem(account: sessionAccount) else { return nil }
        return try? decoder.decode(PasskeySession.self, from: data)
    }

    func saveSession(_ session: PasskeySession) throws {
        let data = try encoder.encode(session)
        try writeItemAtomic(account: sessionAccount, data: data)
    }

    func clearSession() {
        deleteItem(account: sessionAccount)
    }

    func loadCredentialId() -> String? {
        guard let data = readItem(account: credentialIDAccount) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    func saveCredentialId(_ credentialId: String) throws {
        try writeItemAtomic(account: credentialIDAccount, data: Data(credentialId.utf8))
    }

    func clearCredentialId() {
        deleteItem(account: credentialIDAccount)
    }

    private func writeItemAtomic(account: String, data: Data) throws {
        let matchQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(matchQuery as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw PasskeyError.authorizationFailed("Keychain update failed (\(updateStatus))")
        }
        var addQuery = matchQuery
        addQuery[kSecValueData as String] = data
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw PasskeyError.authorizationFailed("Keychain add failed (\(addStatus))")
        }
    }

    private func readItem(account: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }

    private func deleteItem(account: String) {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(query as CFDictionary)
    }
}

final class InMemoryPasskeySessionStore: PasskeySessionStoring {
    private var session: PasskeySession?
    private var credentialId: String?

    func loadSession() -> PasskeySession? { session }
    func saveSession(_ session: PasskeySession) throws { self.session = session }
    func clearSession() { self.session = nil }
    func loadCredentialId() -> String? { credentialId }
    func saveCredentialId(_ credentialId: String) throws { self.credentialId = credentialId }
    func clearCredentialId() { self.credentialId = nil }
}

@MainActor
protocol PasskeyAuthorizing {
    func registerPasskey(
        rpId: String,
        userId: Data,
        userName: String,
        challenge: Data
    ) async throws -> PasskeyRegistrationResult

    func assertPasskey(
        rpId: String,
        challenge: Data,
        allowedCredentialIds: [Data]
    ) async throws -> PasskeyAssertionResult
}

/// Real Apple `ASAuthorization` platform authenticator implementation (Passkey + Face ID).
/// Guards continuations against concurrent requests and double-resume.
@MainActor
final class ASAuthorizationPasskeyAuthorizer: NSObject, PasskeyAuthorizing,
    ASAuthorizationControllerDelegate, ASAuthorizationControllerPresentationContextProviding
{
    private var registrationContinuation: CheckedContinuation<PasskeyRegistrationResult, Error>?
    private var assertionContinuation: CheckedContinuation<PasskeyAssertionResult, Error>?
    private var activeController: ASAuthorizationController?

    private var isBusy: Bool {
        registrationContinuation != nil || assertionContinuation != nil
    }

    func registerPasskey(
        rpId: String,
        userId: Data,
        userName: String,
        challenge: Data
    ) async throws -> PasskeyRegistrationResult {
        guard !isBusy else {
            throw PasskeyError.authorizationFailed("Another Passkey request is already in progress")
        }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialRegistrationRequest(
            challenge: challenge,
            name: userName,
            userID: userId
        )
        request.userVerificationPreference = .required

        return try await withCheckedThrowingContinuation { continuation in
            self.registrationContinuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            self.activeController = controller
            controller.performRequests()
        }
    }

    func assertPasskey(
        rpId: String,
        challenge: Data,
        allowedCredentialIds: [Data]
    ) async throws -> PasskeyAssertionResult {
        guard !isBusy else {
            throw PasskeyError.authorizationFailed("Another Passkey request is already in progress")
        }
        let provider = ASAuthorizationPlatformPublicKeyCredentialProvider(relyingPartyIdentifier: rpId)
        let request = provider.createCredentialAssertionRequest(challenge: challenge)
        request.userVerificationPreference = .required
        if !allowedCredentialIds.isEmpty {
            request.allowedCredentials = allowedCredentialIds.map {
                ASAuthorizationPlatformPublicKeyCredentialDescriptor(credentialID: $0)
            }
        }

        return try await withCheckedThrowingContinuation { continuation in
            self.assertionContinuation = continuation
            let controller = ASAuthorizationController(authorizationRequests: [request])
            controller.delegate = self
            controller.presentationContextProvider = self
            self.activeController = controller
            controller.performRequests()
        }
    }

    private func takeRegistrationContinuation() -> CheckedContinuation<PasskeyRegistrationResult, Error>? {
        let cont = registrationContinuation
        registrationContinuation = nil
        return cont
    }

    private func takeAssertionContinuation() -> CheckedContinuation<PasskeyAssertionResult, Error>? {
        let cont = assertionContinuation
        assertionContinuation = nil
        return cont
    }

    nonisolated func presentationAnchor(for controller: ASAuthorizationController) -> ASPresentationAnchor {
        MainActor.assumeIsolated {
            let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
            if let keyWindow = scenes.flatMap(\.windows).first(where: \.isKeyWindow) {
                return keyWindow
            }
            return scenes.first?.windows.first ?? ASPresentationAnchor()
        }
    }

    nonisolated func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithAuthorization authorization: ASAuthorization
    ) {
        Task { @MainActor in
            self.activeController = nil
            if let reg = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialRegistration {
                guard let cont = self.takeRegistrationContinuation() else { return }
                guard let attestation = reg.rawAttestationObject else {
                    cont.resume(throwing: PasskeyError.authorizationFailed("Missing rawAttestationObject"))
                    return
                }
                cont.resume(returning: PasskeyRegistrationResult(
                    clientDataJSON: reg.rawClientDataJSON,
                    attestationObject: attestation
                ))
            } else if let assertion = authorization.credential as? ASAuthorizationPlatformPublicKeyCredentialAssertion {
                guard let cont = self.takeAssertionContinuation() else { return }
                cont.resume(returning: PasskeyAssertionResult(
                    credentialId: assertion.credentialID,
                    clientDataJSON: assertion.rawClientDataJSON,
                    authenticatorData: assertion.rawAuthenticatorData,
                    signature: assertion.signature
                ))
            } else {
                let err = PasskeyError.authorizationFailed("Unsupported ASAuthorization credential type")
                self.takeRegistrationContinuation()?.resume(throwing: err)
                self.takeAssertionContinuation()?.resume(throwing: err)
            }
        }
    }

    nonisolated func authorizationController(
        controller: ASAuthorizationController,
        didCompleteWithError error: Error
    ) {
        Task { @MainActor in
            self.activeController = nil
            let mapped = Self.mapAuthorizationError(error)
            self.takeRegistrationContinuation()?.resume(throwing: mapped)
            self.takeAssertionContinuation()?.resume(throwing: mapped)
        }
    }

    static func mapAuthorizationError(_ error: Error) -> PasskeyError {
        let nsError = error as NSError
        if nsError.domain == ASAuthorizationError.errorDomain {
            switch ASAuthorizationError.Code(rawValue: nsError.code) {
            case .canceled:
                return .canceled
            case .notHandled, .failed:
                return .authorizationFailed(nsError.localizedDescription)
            case .invalidResponse:
                return .invalidResponse(nsError.localizedDescription)
            case .matchedExcludedCredential:
                return .authorizationFailed("Passkey credential already exists")
            default:
                return .authorizationFailed(nsError.localizedDescription)
            }
        }
        return .authorizationFailed(error.localizedDescription)
    }
}

private final class PasskeyNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping (URLRequest?) -> Void
    ) {
        completionHandler(nil)
    }
}

protocol PasskeyClientProtocol {
    func registerPasskey(endpoint: String, deviceId: String) async throws -> PasskeyCredentialRecord
    func authenticatePasskey(endpoint: String, deviceId: String) async throws -> PasskeySession
    func authorizedRequest(url: URL, session: PasskeySession) throws -> URLRequest
}

final class PasskeyClient: PasskeyClientProtocol {
    private let session: URLSession
    private let redirectDelegate = PasskeyNoRedirectDelegate()
    private let authorizer: PasskeyAuthorizing
    private let sessionStore: PasskeySessionStoring
    private let keyStore: DeviceKeyStoring
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()
    private let now: () -> Date

    init(
        urlSession: URLSession = .shared,
        authorizer: PasskeyAuthorizing,
        sessionStore: PasskeySessionStoring = KeychainPasskeySessionStore(),
        keyStore: DeviceKeyStoring = DeviceKeyStore.defaultStore(),
        now: @escaping () -> Date = Date.init
    ) {
        self.session = urlSession
        self.authorizer = authorizer
        self.sessionStore = sessionStore
        self.keyStore = keyStore
        self.now = now
    }

    func registerPasskey(endpoint: String, deviceId: String) async throws -> PasskeyCredentialRecord {
        let baseURL = try PairingClient.validateBaseURL(endpoint)
        let expectedHost = baseURL.host ?? ""
        let keyInfo = try keyStore.loadExistingKeyInfo()

        let options: PasskeyRegisterOptionsResponse = try await sendJSON(
            url: baseURL.appendingPathComponent("api/v1/passkey/register/options"),
            method: "POST",
            body: PasskeyRegisterOptionsRequest(deviceId: deviceId),
            expectedStatus: 200...200
        )

        guard options.deviceId == deviceId else {
            throw PasskeyError.invalidResponse("Server device_id mismatch on register/options")
        }
        guard !options.rpId.isEmpty, options.rpId.caseInsensitiveCompare(expectedHost) == .orderedSame else {
            throw PasskeyError.rpIdMismatch("expected \(expectedHost), got \(options.rpId)")
        }
        guard let challengeData = Base64URL.decode(options.challenge),
              let userIdData = Base64URL.decode(options.userId) else {
            throw PasskeyError.invalidResponse("Invalid base64url challenge or user_id")
        }

        let regResult = try await authorizer.registerPasskey(
            rpId: options.rpId,
            userId: userIdData,
            userName: options.userName,
            challenge: challengeData
        )

        // Sign B11 trust-root PoP binding registration to the enrolled Secure Enclave device key.
        let attSHA = PasskeyRegisterCanonicalPayload.sha256Hex(regResult.attestationObject)
        let popPreimage = try PasskeyRegisterCanonicalPayload.buildPreimage(
            rpId: options.rpId,
            tailnetIdentity: options.userName,
            deviceId: deviceId,
            keyId: keyInfo.keyID,
            challenge: options.challenge,
            attestationObjectSHA256Hex: attSHA
        )
        let deviceSigDER = try keyStore.sign(preimage: popPreimage)

        let completeReq = PasskeyRegisterCompleteRequest(
            deviceId: deviceId,
            keyId: keyInfo.keyID,
            challenge: options.challenge,
            clientDataJSONB64: Base64URL.encode(regResult.clientDataJSON),
            attestationObjectB64: Base64URL.encode(regResult.attestationObject),
            deviceSignatureDerB64: deviceSigDER.base64EncodedString()
        )

        let record: PasskeyCredentialRecord = try await sendJSON(
            url: baseURL.appendingPathComponent("api/v1/passkey/register/complete"),
            method: "POST",
            body: completeReq,
            expectedStatus: 201...201
        )
        guard record.deviceId == deviceId else {
            throw PasskeyError.invalidResponse("Server device_id mismatch on register/complete")
        }
        try sessionStore.saveCredentialId(record.credentialId)
        return record
    }

    func authenticatePasskey(endpoint: String, deviceId: String) async throws -> PasskeySession {
        let baseURL = try PairingClient.validateBaseURL(endpoint)
        let expectedHost = baseURL.host ?? ""

        let options: PasskeyAuthOptionsResponse = try await sendJSON(
            url: baseURL.appendingPathComponent("api/v1/passkey/auth/options"),
            method: "POST",
            body: PasskeyAuthOptionsRequest(deviceId: deviceId),
            expectedStatus: 200...200
        )

        guard options.deviceId == deviceId else {
            throw PasskeyError.invalidResponse("Server device_id mismatch on auth/options")
        }
        guard !options.rpId.isEmpty, options.rpId.caseInsensitiveCompare(expectedHost) == .orderedSame else {
            throw PasskeyError.rpIdMismatch("expected \(expectedHost), got \(options.rpId)")
        }
        guard let challengeData = Base64URL.decode(options.challenge) else {
            throw PasskeyError.invalidResponse("Invalid base64url challenge")
        }
        let allowed = options.allowCredentials.compactMap(Base64URL.decode)

        let assertion = try await authorizer.assertPasskey(
            rpId: options.rpId,
            challenge: challengeData,
            allowedCredentialIds: allowed
        )

        let completeReq = PasskeyAuthCompleteRequest(
            deviceId: deviceId,
            challenge: options.challenge,
            credentialId: Base64URL.encode(assertion.credentialId),
            clientDataJSONB64: Base64URL.encode(assertion.clientDataJSON),
            authenticatorDataB64: Base64URL.encode(assertion.authenticatorData),
            signatureB64: Base64URL.encode(assertion.signature)
        )

        let issued: PasskeySession = try await sendJSON(
            url: baseURL.appendingPathComponent("api/v1/passkey/auth/complete"),
            method: "POST",
            body: completeReq,
            expectedStatus: 200...200
        )
        guard issued.deviceId == deviceId else {
            throw PasskeyError.invalidResponse("Server device_id mismatch on auth/complete")
        }
        guard issued.rpId.caseInsensitiveCompare(options.rpId) == .orderedSame else {
            throw PasskeyError.rpIdMismatch("expected \(options.rpId), got \(issued.rpId)")
        }
        try sessionStore.saveSession(issued)
        return issued
    }

    func authorizedRequest(url: URL, session: PasskeySession) throws -> URLRequest {
        if session.isExpired(at: now()) {
            sessionStore.clearSession()
            throw PasskeyError.sessionExpired
        }
        var request = URLRequest(url: url)
        request.setValue("Bearer \(session.sessionToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        return request
    }

    private func sendJSON<Req: Encodable, Resp: Decodable>(
        url: URL,
        method: String,
        body: Req,
        expectedStatus: ClosedRange<Int>
    ) async throws -> Resp {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try encoder.encode(body)

        let data: Data
        let response: URLResponse
        do {
            (data, response) = try await session.data(for: request, delegate: redirectDelegate)
        } catch {
            throw PasskeyError.transportError(error.localizedDescription)
        }

        guard let http = response as? HTTPURLResponse else {
            throw PasskeyError.invalidResponse("Non-HTTP response")
        }
        if (300...399).contains(http.statusCode) {
            throw PasskeyError.redirectRejected(statusCode: http.statusCode)
        }
        guard expectedStatus.contains(http.statusCode) else {
            throw mapHTTPError(statusCode: http.statusCode, data: data)
        }
        do {
            return try decoder.decode(Resp.self, from: data)
        } catch {
            throw PasskeyError.invalidResponse(error.localizedDescription)
        }
    }

    private func mapHTTPError(statusCode: Int, data: Data) -> PasskeyError {
        if let env = try? decoder.decode(GateErrorEnvelope.self, from: data) {
            switch env.error.code {
            case "unknown_credential", "passkey_not_registered", "device_revoked":
                return .credentialLost(env.error.code)
            case "session_expired":
                sessionStore.clearSession()
                return .sessionExpired
            case "session_required":
                return .sessionRequired
            case "invalid_session":
                sessionStore.clearSession()
                return .sessionExpired
            case "counter_regression":
                return .counterRegression
            case "rp_id_mismatch":
                return .rpIdMismatch(env.error.message)
            case "rate_limited":
                return .rateLimited
            default:
                return .httpError(statusCode: statusCode, code: env.error.code, message: env.error.message)
            }
        }
        return .httpError(
            statusCode: statusCode,
            code: nil,
            message: HTTPURLResponse.localizedString(forStatusCode: statusCode)
        )
    }
}


extension PasskeyClient: TierOverrideStepUpProviding {
    func obtainActionBoundAssertion(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ) async throws -> TierOverridePasskeyAssertion {
        let baseURL = try PairingClient.validateBaseURL(endpointRaw)
        guard let expectedHost = baseURL.host?.lowercased(), !expectedHost.isEmpty else {
            throw PasskeyError.invalidEndpoint("Missing endpoint host")
        }
        let binding = TierOverrideActionBinding(
            changeId: changeId,
            category: category,
            target: target
        )
        let options: PasskeyAuthOptionsResponse = try await sendJSON(
            url: baseURL.appendingPathComponent("api/v1/passkey/auth/options"),
            method: "POST",
            body: PasskeyAuthOptionsRequest(deviceId: deviceId, actionBinding: binding),
            expectedStatus: 200...200
        )
        guard options.deviceId == deviceId else {
            throw PasskeyError.invalidResponse("Server device_id mismatch on auth/options")
        }
        guard !options.rpId.isEmpty, options.rpId.caseInsensitiveCompare(expectedHost) == .orderedSame else {
            throw PasskeyError.rpIdMismatch("expected \(expectedHost), got \(options.rpId)")
        }
        guard let challengeData = Base64URL.decode(options.challenge) else {
            throw PasskeyError.invalidResponse("Invalid base64url challenge")
        }
        let allowed = options.allowCredentials.compactMap(Base64URL.decode)
        let assertion = try await authorizer.assertPasskey(
            rpId: options.rpId,
            challenge: challengeData,
            allowedCredentialIds: allowed
        )
        return TierOverridePasskeyAssertion(
            challenge: options.challenge,
            credentialId: Base64URL.encode(assertion.credentialId),
            clientDataJsonB64: Base64URL.encode(assertion.clientDataJSON),
            authenticatorDataB64: Base64URL.encode(assertion.authenticatorData),
            signatureB64: Base64URL.encode(assertion.signature)
        )
    }
}
