import Foundation
import OSLog
import UIKit
import UserNotifications

private let apnsLogger = Logger(subsystem: "com.ttmuse.sentinel", category: "APNs")

/// Minimal APNs wake-up payload: contains only routing metadata (`eventId`, `action`, `target`).
/// Sensitive body/diff content is NEVER sent through Apple Push Notification service.
struct APNsWakePayload: Codable, Equatable {
    let eventId: String
    let action: String
    let target: String
    let finalTier: String?

    init(
        eventId: String,
        action: String = "",
        target: String = "",
        finalTier: String? = nil
    ) {
        self.eventId = eventId
        self.action = action
        self.target = target
        self.finalTier = finalTier
    }

    enum CodingKeys: String, CodingKey {
        case eventId = "event_id"
        case action
        case target
        case finalTier = "final_tier"
    }
}

/// APNs environment reported to the daemon alongside the hex-encoded device token.
enum APNsEnvironment: String, Codable, Equatable {
    case sandbox
    case production

    static var current: APNsEnvironment {
        #if DEBUG
        return .sandbox
        #else
        return .production
        #endif
    }
}

/// Request body for `PATCH /api/v1/devices/{device_id}/apns`
/// (matches `crates/sentinel-gate-core/src/types.rs::UpdateApnsRequest`).
struct UpdateApnsTokenRequest: Codable, Equatable {
    let apnsToken: String
    let apnsEnvironment: String?

    enum CodingKeys: String, CodingKey {
        case apnsToken = "apns_token"
        case apnsEnvironment = "apns_environment"
    }
}

/// Non-blocking lifecycle state for OS APNs registration.
/// `.denied` and `.failed` never block or degrade foreground usage.
/// Transient daemon upload failures are tracked separately in `APNsTokenSyncState`
/// so they never overwrite `.registered(tokenHex:)`.
enum APNsRegistrationState: Equatable {
    case idle
    case denied
    case registered(tokenHex: String)
    case failed(String)
}

/// Separate lifecycle state for best-effort daemon token upload (`PATCH /api/v1/devices/{device_id}/apns`).
enum APNsTokenSyncState: Equatable {
    case idle
    case synced(tokenHex: String)
    case failed(String)
}

/// Target key scoping APNs sync state to `(endpoint, deviceId, tokenHex)`.
struct APNsSyncTarget: Equatable {
    let endpoint: String
    let deviceId: String
    let tokenHex: String
}

/// Per-target APNs token sync success metadata scoped to `(endpoint, deviceId, tokenHex)`.
struct APNsSyncRecord: Equatable {
    let endpoint: String
    let deviceId: String
    let tokenHex: String
    let syncedAt: Date
}

/// Per-target APNs token sync failure metadata scoped to `(endpoint, deviceId, tokenHex)`.
struct APNsSyncFailureRecord: Equatable {
    let endpoint: String
    let deviceId: String
    let tokenHex: String?
    let message: String
}

/// Mockable client for registering/clearing the device APNs token with the paired daemon.
protocol APNsTokenClientProtocol: AnyObject {
    func uploadToken(
        _ tokenHex: String,
        environment: APNsEnvironment,
        endpointRaw: String,
        deviceId: String
    ) async throws

    func unregisterToken(
        endpointRaw: String,
        deviceId: String
    ) async throws
}

/// Live HTTPS client using `SentinelTransport` against `/api/v1/devices/{device_id}/apns`.
/// - Upload/rotate: `PATCH /api/v1/devices/{device_id}/apns` with `UpdateApnsTokenRequest`.
/// - Unregister: `DELETE /api/v1/devices/{device_id}/apns` with empty body (matches PR #161).
final class LiveAPNsTokenClient: APNsTokenClientProtocol {
    private let session: URLSession
    private let redirectDelegate = RejectRedirectsDelegate()
    private let encoder = JSONEncoder()
    private let decoder = JSONDecoder()

    init(session: URLSession? = nil) {
        if let session {
            self.session = session
        } else {
            self.session = SentinelTransport.makeEphemeralSession(delegate: redirectDelegate)
        }
    }

    func uploadToken(
        _ tokenHex: String,
        environment: APNsEnvironment,
        endpointRaw: String,
        deviceId: String
    ) async throws {
        try await patchToken(
            UpdateApnsTokenRequest(
                apnsToken: tokenHex,
                apnsEnvironment: environment.rawValue
            ),
            endpointRaw: endpointRaw,
            deviceId: deviceId
        )
    }

    func unregisterToken(
        endpointRaw: String,
        deviceId: String
    ) async throws {
        let trimmedEndpoint = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDeviceId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty, !trimmedDeviceId.isEmpty else {
            return
        }

        let baseURL = try SentinelTransport.validateBaseURL(trimmedEndpoint)
        let url = baseURL
            .appendingPathComponent("api/v1/devices")
            .appendingPathComponent(trimmedDeviceId)
            .appendingPathComponent("apns")

        var req = URLRequest(url: url)
        req.httpMethod = "DELETE"
        req.setValue("application/json", forHTTPHeaderField: "Accept")

        _ = try await SentinelTransport.performRequest(
            req,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: 200...204,
            decoder: decoder
        )
    }

    private func patchToken(
        _ body: UpdateApnsTokenRequest,
        endpointRaw: String,
        deviceId: String
    ) async throws {
        let trimmedEndpoint = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDeviceId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty, !trimmedDeviceId.isEmpty else {
            return
        }

        let baseURL = try SentinelTransport.validateBaseURL(trimmedEndpoint)
        let url = baseURL
            .appendingPathComponent("api/v1/devices")
            .appendingPathComponent(trimmedDeviceId)
            .appendingPathComponent("apns")

        var req = URLRequest(url: url)
        req.httpMethod = "PATCH"
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        req.setValue("application/json", forHTTPHeaderField: "Accept")
        req.httpBody = try encoder.encode(body)

        _ = try await SentinelTransport.performRequest(
            req,
            session: session,
            delegate: redirectDelegate,
            expectedStatusCodes: 200...200,
            decoder: decoder
        )
    }
}

/// Abstracts `UNUserNotificationCenter.requestAuthorization` and category registration for unit testing.
protocol NotificationCenterAuthorizing {
    func requestAuthorization(options: UNAuthorizationOptions) async -> Bool
    func registerNotificationCategories(language: AppLanguage) async
}

extension NotificationCenterAuthorizing {
    func registerNotificationCategories(language: AppLanguage) async {}
}

struct SystemNotificationCenterAuthorizer: NotificationCenterAuthorizing {
    func requestAuthorization(options: UNAuthorizationOptions) async -> Bool {
        do {
            return try await UNUserNotificationCenter.current().requestAuthorization(options: options)
        } catch {
            return false
        }
    }

    func registerNotificationCategories(language: AppLanguage) async {
        let center = UNUserNotificationCenter.current()
        let existing = await center.notificationCategories()
        let merged = WakeupNotificationBuilder.mergingCategory(into: existing, language: language)
        center.setNotificationCategories(merged)
    }
}

/// Abstracts `UIApplication.shared.registerForRemoteNotifications()` for unit testing.
protocol RemoteNotificationRegistering {
    @MainActor func registerForRemoteNotifications()
}

struct UIApplicationRemoteNotificationRegistrar: RemoteNotificationRegistering {
    @MainActor func registerForRemoteNotifications() {
        UIApplication.shared.registerForRemoteNotifications()
    }
}

/// Contract for APNs registration, token upload, notification tap deep-link routing,
/// and silent push wake-to-fetch coordination.
///
/// Decision safety invariant: APNs is strictly a wake-up signal. This service MUST NEVER
/// approve, deny, or sign any gate decision.
protocol APNsServiceProtocol: AnyObject {
    var currentTokenHex: String? { get }
    var registrationState: APNsRegistrationState { get }
    var tokenSyncState: APNsTokenSyncState { get }
    var lastSyncRecord: APNsSyncRecord? { get }
    var lastSyncFailure: APNsSyncFailureRecord? { get }
    var lastUnregisterError: String? { get }
    var onOpenEvent: ((String) -> Void)? { get set }
    var onSilentPushWakeup: (() async -> UIBackgroundFetchResult)? { get set }
    var onRegistrationStateChanged: ((APNsRegistrationState) -> Void)? { get set }

    func registerForRemoteNotifications() async -> String?
    func didRegisterForRemoteNotifications(deviceToken: Data)
    func didFailToRegisterForRemoteNotifications(error: Error)
    func handleNotificationTap(payload: APNsWakePayload)
    func handleRemoteNotification(
        userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    )
    func syncToken(endpointRaw: String, deviceId: String) async
    func unregisterToken(endpointRaw: String, deviceId: String) async throws
}

extension APNsServiceProtocol {
    var lastSyncRecord: APNsSyncRecord? { nil }
    var lastSyncFailure: APNsSyncFailureRecord? { nil }
}

/// Default hex encoder for APNs device token `Data`.
enum APNsTokenEncoder {
    static func hexString(from deviceToken: Data) -> String {
        deviceToken.map { String(format: "%02x", $0) }.joined()
    }
}

/// Production APNs coordinator.
/// Gracefully handles denied permissions, simulator/missing-entitlement registration errors,
/// and offline/unconfigured daemon endpoints without disrupting foreground usage.
final class APNsService: APNsServiceProtocol {
    private(set) var currentTokenHex: String?
    private(set) var registrationState: APNsRegistrationState = .idle {
        didSet {
            onRegistrationStateChanged?(registrationState)
        }
    }
    private(set) var tokenSyncState: APNsTokenSyncState = .idle
    private(set) var lastSyncRecord: APNsSyncRecord?
    private(set) var lastSyncFailure: APNsSyncFailureRecord?
    private(set) var lastUnregisterError: String?

    var onOpenEvent: ((String) -> Void)?
    var onSilentPushWakeup: (() async -> UIBackgroundFetchResult)?
    var onRegistrationStateChanged: ((APNsRegistrationState) -> Void)?

    private let authorizer: NotificationCenterAuthorizing
    private let registrar: RemoteNotificationRegistering
    private let tokenClient: APNsTokenClientProtocol
    private let environment: APNsEnvironment
    private let languageProvider: () -> AppLanguage
    private let activeCredentialsProvider: (() -> (endpoint: String, deviceId: String)?)?

    init(
        authorizer: NotificationCenterAuthorizing = SystemNotificationCenterAuthorizer(),
        registrar: RemoteNotificationRegistering? = nil,
        tokenClient: APNsTokenClientProtocol = LiveAPNsTokenClient(),
        environment: APNsEnvironment = .current,
        languageProvider: @escaping () -> AppLanguage = { .default },
        activeCredentialsProvider: (() -> (endpoint: String, deviceId: String)?)? = nil
    ) {
        self.authorizer = authorizer
        self.registrar = registrar ?? UIApplicationRemoteNotificationRegistrar()
        self.tokenClient = tokenClient
        self.environment = environment
        self.languageProvider = languageProvider
        self.activeCredentialsProvider = activeCredentialsProvider
    }

    func registerForRemoteNotifications() async -> String? {
        await authorizer.registerNotificationCategories(language: languageProvider())
        let granted = await authorizer.requestAuthorization(options: [.alert, .badge, .sound])
        guard granted else {
            registrationState = .denied
            return nil
        }

        await MainActor.run {
            registrar.registerForRemoteNotifications()
        }
        return currentTokenHex
    }

    func didRegisterForRemoteNotifications(deviceToken: Data) {
        let hex = APNsTokenEncoder.hexString(from: deviceToken)
        currentTokenHex = hex
        registrationState = .registered(tokenHex: hex)

        if let creds = activeCredentialsProvider?() {
            Task { [weak self] in
                await self?.syncToken(endpointRaw: creds.endpoint, deviceId: creds.deviceId)
            }
        }
    }

    func didFailToRegisterForRemoteNotifications(error: Error) {
        registrationState = .failed(error.localizedDescription)
    }

    func handleNotificationTap(payload: APNsWakePayload) {
        onOpenEvent?(payload.eventId)
    }

    func handleRemoteNotification(
        userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        guard let wakeup = onSilentPushWakeup else {
            completionHandler(.noData)
            return
        }

        Task {
            let result = await wakeup()
            completionHandler(result)
        }
    }

    func syncToken(endpointRaw: String, deviceId: String) async {
        guard let tokenHex = currentTokenHex, !tokenHex.isEmpty else { return }
        let trimmedEndpoint = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDeviceId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty, !trimmedDeviceId.isEmpty else { return }

        do {
            try await tokenClient.uploadToken(
                tokenHex,
                environment: environment,
                endpointRaw: trimmedEndpoint,
                deviceId: trimmedDeviceId
            )
            lastSyncRecord = APNsSyncRecord(
                endpoint: trimmedEndpoint,
                deviceId: trimmedDeviceId,
                tokenHex: tokenHex,
                syncedAt: Date()
            )
            lastSyncFailure = nil
            tokenSyncState = .synced(tokenHex: tokenHex)
        } catch {
            // Best-effort sync: record upload error separately without clobbering OS registrationState.
            if let existing = lastSyncRecord,
               existing.endpoint == trimmedEndpoint,
               existing.deviceId == trimmedDeviceId {
                lastSyncRecord = nil
            }
            lastSyncFailure = APNsSyncFailureRecord(
                endpoint: trimmedEndpoint,
                deviceId: trimmedDeviceId,
                tokenHex: tokenHex,
                message: error.localizedDescription
            )
            tokenSyncState = .failed(error.localizedDescription)
            apnsLogger.error("APNs token sync failed for device \(trimmedDeviceId, privacy: .public): \(error.localizedDescription, privacy: .public)")
        }
    }

    func unregisterToken(endpointRaw: String, deviceId: String) async throws {
        let trimmedEndpoint = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDeviceId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty, !trimmedDeviceId.isEmpty else { return }

        do {
            try await tokenClient.unregisterToken(
                endpointRaw: trimmedEndpoint,
                deviceId: trimmedDeviceId
            )
            lastUnregisterError = nil
        } catch {
            lastUnregisterError = error.localizedDescription
            apnsLogger.error("APNs token unregister failed for device \(trimmedDeviceId, privacy: .public): \(error.localizedDescription, privacy: .public)")
            throw error
        }
    }
}

/// Stub mock APNs service for previews and unit tests.
final class MockAPNsService: APNsServiceProtocol {
    private(set) var currentTokenHex: String?
    private(set) var registrationState: APNsRegistrationState = .idle {
        didSet {
            onRegistrationStateChanged?(registrationState)
        }
    }
    private(set) var tokenSyncState: APNsTokenSyncState = .idle
    private(set) var lastSyncRecord: APNsSyncRecord?
    private(set) var lastSyncFailure: APNsSyncFailureRecord?
    private(set) var lastUnregisterError: String?

    var onOpenEvent: ((String) -> Void)?
    var onSilentPushWakeup: (() async -> UIBackgroundFetchResult)?
    var onRegistrationStateChanged: ((APNsRegistrationState) -> Void)?

    private(set) var syncedTokens: [(endpoint: String, deviceId: String, tokenHex: String)] = []
    private(set) var unregisteredDevices: [(endpoint: String, deviceId: String)] = []

    func registerForRemoteNotifications() async -> String? {
        let token = "apns-stub-token-disabled-pilot"
        currentTokenHex = token
        registrationState = .registered(tokenHex: token)
        return token
    }

    func didRegisterForRemoteNotifications(deviceToken: Data) {
        let hex = APNsTokenEncoder.hexString(from: deviceToken)
        currentTokenHex = hex
        registrationState = .registered(tokenHex: hex)
    }

    func didFailToRegisterForRemoteNotifications(error: Error) {
        registrationState = .failed(error.localizedDescription)
    }

    func handleNotificationTap(payload: APNsWakePayload) {
        onOpenEvent?(payload.eventId)
    }

    func handleRemoteNotification(
        userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        guard let wakeup = onSilentPushWakeup else {
            completionHandler(.noData)
            return
        }
        Task {
            let result = await wakeup()
            completionHandler(result)
        }
    }

    func syncToken(endpointRaw: String, deviceId: String) async {
        guard let tokenHex = currentTokenHex, !tokenHex.isEmpty else { return }
        let trimmedEndpoint = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedDeviceId = deviceId.trimmingCharacters(in: .whitespacesAndNewlines)
        syncedTokens.append((endpoint: endpointRaw, deviceId: deviceId, tokenHex: tokenHex))
        lastSyncRecord = APNsSyncRecord(
            endpoint: trimmedEndpoint,
            deviceId: trimmedDeviceId,
            tokenHex: tokenHex,
            syncedAt: Date()
        )
        lastSyncFailure = nil
        tokenSyncState = .synced(tokenHex: tokenHex)
    }

    func unregisterToken(endpointRaw: String, deviceId: String) async throws {
        unregisteredDevices.append((endpoint: endpointRaw, deviceId: deviceId))
        lastUnregisterError = nil
    }
}
