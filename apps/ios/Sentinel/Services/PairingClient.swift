import Foundation

/// Frozen #138 canonical pairing proof-of-possession preimage builder.
/// Must match `crates/sentinel-gate-core/src/crypto.rs::canonical_pairing_preimage` byte-for-byte.
enum PairingCanonicalPayload {
    static let domainSeparator = "sentinel-gate-pairing-v1"

    /// Builds the exact domain-separated UTF-8 preimage:
    /// ```
    /// sentinel-gate-pairing-v1\n
    /// {rp_id}\n
    /// {tailnet_identity}\n
    /// {device_id}\n
    /// {key_id}\n
    /// {challenge}\n
    /// ```
    /// Rejects empty/whitespace-only fields and any `\n` (0x0A) or `\r` (0x0D) byte.
    static func buildPreimage(
        rpId: String,
        tailnetIdentity: String,
        deviceId: String,
        keyId: String,
        challenge: String
    ) throws -> Data {
        let fields: [(String, String)] = [
            ("rp_id", rpId),
            ("tailnet_identity", tailnetIdentity),
            ("device_id", deviceId),
            ("key_id", keyId),
            ("challenge", challenge)
        ]
        for (name, value) in fields {
            if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                throw PairingError.invalidPreimageField(name)
            }
            if value.utf8.contains(0x0A) || value.utf8.contains(0x0D) {
                throw PairingError.invalidPreimageField(name)
            }
        }
        let lines = [domainSeparator] + fields.map(\.1)
        let text = lines.joined(separator: "\n") + "\n"
        return Data(text.utf8)
    }
}

/// Request body for `POST /api/v1/pairing/options` (matches `sentinel_gate_core::types::PairingOptionsRequest`).
struct PairingOptionsRequest: Codable, Equatable {
    let deviceName: String?

    enum CodingKeys: String, CodingKey {
        case deviceName = "device_name"
    }
}

/// Response body for `POST /api/v1/pairing/options` (matches `sentinel_gate_core::types::PairingOptionsResponse`).
struct PairingOptionsResponse: Codable, Equatable {
    let rpId: String
    let rpName: String
    let challenge: String
    let tailnetIdentity: String
    let expiresAt: String

    enum CodingKeys: String, CodingKey {
        case rpId = "rp_id"
        case rpName = "rp_name"
        case challenge
        case tailnetIdentity = "tailnet_identity"
        case expiresAt = "expires_at"
    }
}

/// Request body for `POST /api/v1/pairing/complete` (matches `sentinel_gate_core::types::PairingCompleteRequest`).
struct PairingCompleteRequest: Codable, Equatable {
    let deviceId: String
    let keyId: String
    let publicKeyX963B64: String
    let challenge: String
    let challengeSignatureDerB64: String
    let passkeyCredentialId: String?
    let apnsToken: String?
    let apnsEnvironment: String?
    let simulated: Bool

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case keyId = "key_id"
        case publicKeyX963B64 = "public_key_x963_b64"
        case challenge
        case challengeSignatureDerB64 = "challenge_signature_der_b64"
        case passkeyCredentialId = "passkey_credential_id"
        case apnsToken = "apns_token"
        case apnsEnvironment = "apns_environment"
        case simulated
    }
}

/// Response body for `POST /api/v1/pairing/complete` (`201 Created`, matches `sentinel_gate_core::types::DeviceProfile`).
struct EnrolledDeviceProfile: Codable, Equatable {
    let deviceId: String
    let tailnetIdentity: String
    let keyId: String
    let publicKeyX963B64: String
    let passkeyCredentialId: String?
    let apnsToken: String?
    let apnsEnvironment: String?
    let enrolledAt: String
    let revoked: Bool

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case tailnetIdentity = "tailnet_identity"
        case keyId = "key_id"
        case publicKeyX963B64 = "public_key_x963_b64"
        case passkeyCredentialId = "passkey_credential_id"
        case apnsToken = "apns_token"
        case apnsEnvironment = "apns_environment"
        case enrolledAt = "enrolled_at"
        case revoked
    }
}

/// Response body for `DELETE /api/v1/devices/{device_id}` (matches `sentinel_gate_core::types::RevokeDeviceResponse`).
struct RevokeDeviceResponse: Codable, Equatable {
    let deviceId: String
    let revoked: Bool

    enum CodingKeys: String, CodingKey {
        case deviceId = "device_id"
        case revoked
    }
}

/// Standard JSON error envelope returned by all `sentinel-gate-core` endpoints.
struct GateErrorEnvelope: Codable, Equatable {
    struct Body: Codable, Equatable {
        let code: String
        let message: String
    }

    let error: Body
}

/// Result of a completed live pairing round-trip.
struct PairingResult: Equatable {
    let profile: EnrolledDeviceProfile
    let rpId: String
    let rpName: String
    let keySource: DeviceKeySource
    let pairedAt: Date
}

enum PairingError: LocalizedError, Equatable {
    case invalidEndpoint(String)
    case insecureScheme(String)
    case redirectRejected(statusCode: Int, location: String?)
    case invalidPreimageField(String)
    case httpError(statusCode: Int, code: String?, message: String)
    case invalidResponse(String)
    case missingRequiredField(String)
    case deviceRevoked
    case keyAlreadyEnrolled(String)
    case enrollmentMismatch(String)
    case transportError(String)

    /// Returns `true` when the server rejected a decision because the hold event has already expired
    /// (`HTTP 410 Gone` or error envelope code `event_expired`).
    var isEventExpiredError: Bool {
        guard case .httpError(let statusCode, let code, _) = self else {
            return false
        }
        return statusCode == 410 || code?.lowercased() == "event_expired"
    }

    /// Returns `true` when the server rejected a decision because the event was already resolved
    /// by another device or autopilot (`HTTP 409 Conflict` with error envelope code `already_resolved`).
    var isAlreadyResolvedError: Bool {
        guard case .httpError(let statusCode, let code, _) = self else {
            return false
        }
        return statusCode == 409 && code == "already_resolved"
    }

    /// Returns `true` when the server rejected a decision because the event no longer exists
    /// (`HTTP 404 Not Found` with exact error envelope code `event_not_found`).
    var isEventNotFoundError: Bool {
        guard case .httpError(let statusCode, let code, _) = self else {
            return false
        }
        return statusCode == 404 && code == "event_not_found"
    }

    var errorDescription: String? {
        switch self {
        case .invalidEndpoint(let raw):
            return "Sentinel endpoint URL 無效：\(raw)"
        case .insecureScheme(let scheme):
            return "Sentinel endpoint 必須使用 HTTPS（目前為 \(scheme)）。"
        case .redirectRejected(let statusCode, let location):
            if let location, !location.isEmpty {
                return "伺服器回傳非預期的重新導向（HTTP \(statusCode) → \(location)），已基於安全考量拒絕。"
            }
            return "伺服器回傳非預期的重新導向（HTTP \(statusCode)），已基於安全考量拒絕。"
        case .invalidPreimageField(let field):
            return "配對簽章欄位 '\(field)' 為空或包含不允許的換行字元。"
        case .httpError(let statusCode, let code, let message):
            if let code, !code.isEmpty {
                return "伺服器拒絕配對（HTTP \(statusCode) \(code)）：\(message)"
            }
            return "伺服器拒絕配對（HTTP \(statusCode)）：\(message)"
        case .invalidResponse(let detail):
            return "伺服器回應格式無效：\(detail)"
        case .missingRequiredField(let field):
            return "伺服器回應缺少必要欄位：\(field)"
        case .deviceRevoked:
            return "配對回應顯示此裝置已被撤銷。"
        case .keyAlreadyEnrolled(let keyId):
            return "本機已存在註冊金鑰（\(keyId)），請先解除配對並清除金鑰後再重新配對。"
        case .enrollmentMismatch(let detail):
            return "配對回應與送出資料不一致：\(detail)"
        case .transportError(let detail):
            return "網路連線失敗：\(detail)"
        }
    }
}

/// Protocol for pairing / unpairing against the frozen `#138` `/api/v1/pairing/*` API.
protocol PairingClientProtocol {
    func pair(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult

    /// Re-pairs against `endpoint` while reusing the existing local device key non-destructively.
    func repairExistingKey(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult

    func revokeDevice(endpoint: String, deviceId: String) async throws
}

extension PairingClientProtocol {
    func pair(endpoint: String, deviceName: String? = nil) async throws -> PairingResult {
        try await pair(
            endpoint: endpoint,
            deviceName: deviceName,
            passkeyCredentialId: nil,
            apnsToken: nil,
            apnsEnvironment: nil
        )
    }

    func repairExistingKey(
        endpoint: String,
        deviceName: String? = nil
    ) async throws -> PairingResult {
        try await repairExistingKey(
            endpoint: endpoint,
            deviceName: deviceName,
            passkeyCredentialId: nil,
            apnsToken: nil,
            apnsEnvironment: nil
        )
    }

    func repairExistingKey(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?
    ) async throws -> PairingResult {
        try await pair(
            endpoint: endpoint,
            deviceName: deviceName,
            passkeyCredentialId: passkeyCredentialId,
            apnsToken: apnsToken,
            apnsEnvironment: apnsEnvironment
        )
    }
}

/// Live HTTP client implementing `#138` `/api/v1/pairing/options`, PoP signing (`sentinel-gate-pairing-v1`),
/// `/api/v1/pairing/complete`, and `DELETE /api/v1/devices/{device_id}`.
/// Strictly fail-closed on malformed URLs, non-HTTPS endpoints (except loopback in DEBUG),
/// 3xx redirects, HTTP errors (including non-201 on complete), malformed JSON, missing fields,
/// or mismatched enrollment/revoke responses.
final class PairingClient: PairingClientProtocol {
    let keyStore: DeviceKeyStoring
    private let session: URLSession
    private let redirectDelegate = RejectRedirectsDelegate()
    private let deviceIdGenerator: () -> String
    private let now: () -> Date
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(
        session: URLSession = .shared,
        keyStore: DeviceKeyStoring = DeviceKeyStore.defaultStore(),
        deviceIdGenerator: @escaping () -> String = {
            let suffix = UUID().uuidString.replacingOccurrences(of: "-", with: "").prefix(12).lowercased()
            return "ios_\(suffix)"
        },
        now: @escaping () -> Date = { Date() }
    ) {
        self.session = session
        self.keyStore = keyStore
        self.deviceIdGenerator = deviceIdGenerator
        self.now = now
    }

    static func validateBaseURL(_ rawEndpoint: String) throws -> URL {
        try SentinelTransport.validateBaseURL(rawEndpoint)
    }

    private static func normalizeTailnetIdentity(_ identity: String) -> String {
        identity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    func pair(
        endpoint: String,
        deviceName: String? = nil,
        passkeyCredentialId: String? = nil,
        apnsToken: String? = nil,
        apnsEnvironment: String? = nil
    ) async throws -> PairingResult {
        try await performPairing(
            endpoint: endpoint,
            deviceName: deviceName,
            passkeyCredentialId: passkeyCredentialId,
            apnsToken: apnsToken,
            apnsEnvironment: apnsEnvironment,
            reuseExistingKey: false
        )
    }

    func repairExistingKey(
        endpoint: String,
        deviceName: String? = nil,
        passkeyCredentialId: String? = nil,
        apnsToken: String? = nil,
        apnsEnvironment: String? = nil
    ) async throws -> PairingResult {
        try await performPairing(
            endpoint: endpoint,
            deviceName: deviceName,
            passkeyCredentialId: passkeyCredentialId,
            apnsToken: apnsToken,
            apnsEnvironment: apnsEnvironment,
            reuseExistingKey: true
        )
    }

    private func performPairing(
        endpoint: String,
        deviceName: String?,
        passkeyCredentialId: String?,
        apnsToken: String?,
        apnsEnvironment: String?,
        reuseExistingKey: Bool
    ) async throws -> PairingResult {
        let baseURL = try Self.validateBaseURL(endpoint)

        // R2-F3 / R3-F1: non-mutating probe so auto-enroll simulator stores never fail first pairing.
        let existingKey = keyStore.peekExistingKeyInfo()
        if !reuseExistingKey, let existingKey {
            throw PairingError.keyAlreadyEnrolled(existingKey.keyID)
        }

        // Step 1: POST /api/v1/pairing/options
        let optionsURL = baseURL.appendingPathComponent("api/v1/pairing/options")
        let optionsReq = PairingOptionsRequest(deviceName: deviceName)
        let options: PairingOptionsResponse = try await sendJSON(
            url: optionsURL,
            method: "POST",
            body: optionsReq,
            expectedStatusCodes: 200...200
        )

        try requireNonEmpty("rp_id", options.rpId)
        try requireNonEmpty("challenge", options.challenge)
        try requireNonEmpty("tailnet_identity", options.tailnetIdentity)
        try requireNonEmpty("expires_at", options.expiresAt)

        // Step 2: Reuse the existing device key on non-destructive re-pair, or enroll a new key on fresh pairing.
        let deviceId = deviceIdGenerator()
        try requireNonEmpty("device_id", deviceId)
        let keyInfo: DeviceKeyInfo
        let enrolledNewKey: Bool
        if reuseExistingKey, let existingKey {
            keyInfo = existingKey
            enrolledNewKey = false
        } else {
            keyInfo = try keyStore.enrollNewKey()
            enrolledNewKey = true
        }

        // Roll back only a newly enrolled, not-yet-accepted key. Never delete a reused existing key.
        do {
            // Step 3: Build canonical sentinel-gate-pairing-v1 PoP preimage and sign (ASN.1 DER, Base64).
            let preimage = try PairingCanonicalPayload.buildPreimage(
                rpId: options.rpId,
                tailnetIdentity: options.tailnetIdentity,
                deviceId: deviceId,
                keyId: keyInfo.keyID,
                challenge: options.challenge
            )
            let signatureDER = try keyStore.sign(preimage: preimage)
            let simulated = keyInfo.keySource != .secureEnclave

            // Step 4: POST /api/v1/pairing/complete (strict HTTP 201 Created required).
            let completeURL = baseURL.appendingPathComponent("api/v1/pairing/complete")
            let completeReq = PairingCompleteRequest(
                deviceId: deviceId,
                keyId: keyInfo.keyID,
                publicKeyX963B64: keyInfo.publicKeyX963Base64,
                challenge: options.challenge,
                challengeSignatureDerB64: signatureDER.base64EncodedString(),
                passkeyCredentialId: passkeyCredentialId,
                apnsToken: apnsToken,
                apnsEnvironment: apnsEnvironment,
                simulated: simulated
            )
            let profile: EnrolledDeviceProfile = try await sendJSON(
                url: completeURL,
                method: "POST",
                body: completeReq,
                expectedStatusCodes: 201...201
            )

            try requireNonEmpty("device_id", profile.deviceId)
            try requireNonEmpty("key_id", profile.keyId)
            try requireNonEmpty("tailnet_identity", profile.tailnetIdentity)
            try requireNonEmpty("public_key_x963_b64", profile.publicKeyX963B64)
            guard !profile.revoked else {
                throw PairingError.deviceRevoked
            }
            guard profile.deviceId == deviceId else {
                throw PairingError.enrollmentMismatch("device_id mismatch")
            }
            guard profile.keyId == keyInfo.keyID else {
                throw PairingError.enrollmentMismatch("key_id mismatch")
            }
            guard Self.normalizeTailnetIdentity(profile.tailnetIdentity)
                    == Self.normalizeTailnetIdentity(options.tailnetIdentity) else {
                throw PairingError.enrollmentMismatch("tailnet_identity mismatch")
            }
            guard profile.publicKeyX963B64.trimmingCharacters(in: .whitespacesAndNewlines)
                    == keyInfo.publicKeyX963Base64.trimmingCharacters(in: .whitespacesAndNewlines) else {
                throw PairingError.enrollmentMismatch("public_key_x963_b64 mismatch")
            }

            return PairingResult(
                profile: profile,
                rpId: options.rpId,
                rpName: options.rpName,
                keySource: keyInfo.keySource,
                pairedAt: now()
            )
        } catch {
            if enrolledNewKey {
                try? keyStore.deleteKey()
            }
            throw error
        }
    }

    func revokeDevice(endpoint: String, deviceId: String) async throws {
        let baseURL = try Self.validateBaseURL(endpoint)
        try requireNonEmpty("device_id", deviceId)
        let url = baseURL
            .appendingPathComponent("api/v1/devices")
            .appendingPathComponent(deviceId)

        var request = URLRequest(url: url)
        request.httpMethod = "DELETE"
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let data = try await performRequest(request, expectedStatusCodes: 200...200)
        let revokeResponse: RevokeDeviceResponse
        do {
            revokeResponse = try decoder.decode(RevokeDeviceResponse.self, from: data)
        } catch {
            throw PairingError.invalidResponse(error.localizedDescription)
        }
        guard revokeResponse.deviceId == deviceId else {
            throw PairingError.enrollmentMismatch("revoke device_id mismatch")
        }
        guard revokeResponse.revoked else {
            throw PairingError.enrollmentMismatch("server did not confirm revoked=true")
        }
    }

    private func sendJSON<Req: Encodable, Resp: Decodable>(
        url: URL,
        method: String,
        body: Req,
        expectedStatusCodes: ClosedRange<Int>
    ) async throws -> Resp {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        request.httpBody = try encoder.encode(body)

        let data = try await performRequest(request, expectedStatusCodes: expectedStatusCodes)
        do {
            return try decoder.decode(Resp.self, from: data)
        } catch {
            throw PairingError.invalidResponse(error.localizedDescription)
        }
    }

    private func performRequest(
        _ request: URLRequest,
        expectedStatusCodes: ClosedRange<Int>
    ) async throws -> Data {
        try await SentinelTransport.performRequest(
            request,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: expectedStatusCodes,
            decoder: decoder
        )
    }

    private func requireNonEmpty(_ field: String, _ value: String) throws {
        if value.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            throw PairingError.missingRequiredField(field)
        }
    }
}
