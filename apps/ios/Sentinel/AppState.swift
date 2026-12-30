import Foundation
import Combine
import os
import SwiftUI
import UIKit

/// Persisted metadata for a paired Sentinel device enrollment.
struct PairingRecord: Equatable {
    let deviceId: String
    let rpId: String
    let keyId: String?
    let pairedAt: Date
}

/// Live pairing lifecycle state shown in `SettingsView`.
enum PairingState: Equatable {
    case unpaired
    case pairing
    case paired(PairingRecord)
    case pendingRevoke(PairingRecord, reason: String)
    case pendingLocalCleanup(keyId: String, reason: String)
    case failed(String)
}

/// Central observable state for the Sentinel iOS hybrid prototype.
/// Persists settings (`endpoint`, `themeId`, `connectionMode`) and pairing metadata in `UserDefaults`,
/// and signed decision history via `OfflineDecisionQueue`.
@MainActor
final class AppState: ObservableObject {
    private static let logger = Logger(subsystem: "com.ttmuse.sentinel", category: "AppState")
    private enum DefaultsKeys {
        static let endpoint = "sentinel.endpoint"
        static let themeID = "sentinel.theme_id"
        static let connectionMode = "sentinel.connection_mode"
        static let swapSwipeDirection = "sentinel.swap_swipe_direction"
        static let faceIDPolicy = "sentinel.faceid_policy"
        static let appLanguage = "sentinel.app_language"
        static let demoRatePerHour = "sentinel.demo_rate_per_hour"
        static let pairedDeviceID = "sentinel.paired_device_id"
        static let pairedRPID = "sentinel.paired_rp_id"
        static let pairedKeyID = "sentinel.paired_key_id"
        static let pairedAt = "sentinel.paired_at"
        static let pendingRevoke = "sentinel.pending_revoke"
        static let pendingRevokeReason = "sentinel.pending_revoke_reason"
        static let cursorState = "sentinel.cursor_state"
        static let repairKeyID = "sentinel.repair_key_id"
    }

    private struct PersistedCursorState: Codable, Equatable {
        let endpoint: String
        let lastCursor: Int64
        let lastInstanceId: String?
        let syncEpoch: String?
        let lastSeenSeq: UInt64?

        enum CodingKeys: String, CodingKey {
            case endpoint
            case lastCursor = "last_cursor"
            case lastInstanceId = "last_instance_id"
            case syncEpoch = "sync_epoch"
            case lastSeenSeq = "last_seen_seq"
        }

        init(
            endpoint: String,
            lastCursor: Int64,
            lastInstanceId: String?,
            syncEpoch: String? = nil,
            lastSeenSeq: UInt64? = nil
        ) {
            self.endpoint = endpoint
            self.lastCursor = lastCursor
            self.lastInstanceId = lastInstanceId
            self.syncEpoch = syncEpoch
            self.lastSeenSeq = lastSeenSeq
        }
    }

    private struct RealProfileSnapshot {
        let isAuthenticated: Bool
        let lastAuthMethod: String?
        let statusBanner: String?
        let statusBannerIsError: Bool
        let selectedEventForDetail: GateEvent?
        let pairingState: PairingState
        let endpoint: String
        let themeID: ThemeID
        let connectionMode: ConnectionMode
        let swapSwipeDirection: Bool
        let faceIDPolicy: FaceIDPolicy
        let events: [GateEvent]
        let decisionHistory: [SignedDecision]
        let identityStatus: IdentityLayerStatus
        let simulatedCounter: Int
    }

    @Published private(set) var isDemoMode: Bool = false
    @Published var demoRequestsPerHour: Int = DemoEventGenerator.defaultRatePerHour {
        didSet {
            let clamped = DemoEventGenerator.clampRatePerHour(demoRequestsPerHour)
            if clamped != demoRequestsPerHour {
                demoRequestsPerHour = clamped
                return
            }
            if !isSwitchingProfile {
                demoPreferences.set(clamped, forKey: DefaultsKeys.demoRatePerHour)
                if isDemoMode {
                    startDemoGenerator()
                }
            }
        }
    }
    @Published private(set) var activePairingMutationCount: Int = 0

    var isPairingMutationInFlight: Bool {
        activePairingMutationCount > 0
    }
    @Published var isAuthenticated: Bool = false
    @Published var lastAuthMethod: String?
    @Published private(set) var statusBanner: String?
    @Published private(set) var statusBannerIsError: Bool = false
    @Published var selectedEventForDetail: GateEvent?
    @Published private(set) var pairingState: PairingState = .unpaired
    @Published private(set) var passkeySession: PasskeySession?
    @Published private(set) var passkeyState: PasskeyAuthState = .notRegistered
    @Published private(set) var apnsRegistrationState: APNsRegistrationState = .idle
    @Published private(set) var apnsTokenSyncState: APNsTokenSyncState = .idle
    @Published private(set) var apnsLastSyncRecord: APNsSyncRecord?
    @Published private(set) var apnsLastSyncFailure: APNsSyncFailureRecord?
    @Published private(set) var apnsSyncInFlightTarget: APNsSyncTarget?
    @Published private(set) var apnsLastUnregisterError: String?
    @Published private(set) var wsConnected: Bool = false
    @Published private(set) var wsConnecting: Bool = false
    @Published private(set) var wsHasConnectedInSession: Bool = false
    @Published var wsReconnectExhausted: Bool = false
    @Published private(set) var wsLastConnectedAt: Date?
    @Published private(set) var wsDisconnectDetail: String?
    /// Diagnostic state for sync-protocol resync triggers (B11-F1).
    @Published private(set) var lastSyncResync: SyncResyncDiagnostic? = nil
    @Published private(set) var syncResyncCount: Int = 0

    var hasActiveProfileKey: Bool {
        guard case .paired(let record) = pairingState,
              let expectedKeyId = record.keyId,
              !expectedKeyId.isEmpty,
              let existing = keyStore.peekExistingKeyInfo() else {
            return false
        }
        return existing.keyID == expectedKeyId
    }

    var connectionStatusPresentation: ConnectionStatusPresentation {
        let deviceId = activePairedDeviceId
        let isPaired = deviceId != nil
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        let transportBound = !trimmedEndpoint.isEmpty && eventSocketEndpoint == trimmedEndpoint

        var apnsSyncMatchesTarget = false
        var apnsLastConnectedAt: Date?
        if case .registered(let regToken) = apnsRegistrationState,
           case .synced(let syncToken) = apnsTokenSyncState,
           let record = apnsLastSyncRecord,
           let activeDeviceId = deviceId,
           !trimmedEndpoint.isEmpty,
           record.endpoint == trimmedEndpoint,
           record.deviceId == activeDeviceId,
           record.tokenHex == regToken,
           syncToken == regToken {
            apnsSyncMatchesTarget = true
            apnsLastConnectedAt = record.syncedAt
        }

        var apnsFailureMatchesTarget = false
        if let failure = apnsLastSyncFailure,
           let activeDeviceId = deviceId,
           !trimmedEndpoint.isEmpty,
           failure.endpoint == trimmedEndpoint,
           failure.deviceId == activeDeviceId {
            apnsFailureMatchesTarget = true
        }

        var apnsSyncInFlightMatchesTarget = false
        if case .registered(let regToken) = apnsRegistrationState,
           let inFlight = apnsSyncInFlightTarget,
           let activeDeviceId = deviceId,
           !trimmedEndpoint.isEmpty,
           inFlight.endpoint == trimmedEndpoint,
           inFlight.deviceId == activeDeviceId,
           inFlight.tokenHex == regToken {
            apnsSyncInFlightMatchesTarget = true
        }

        let resolved = ConnectionStatusFormatter.resolvePhase(
            isDemoMode: isDemoMode,
            isPaired: isPaired,
            keyPresent: hasActiveProfileKey,
            connectionMode: connectionMode,
            transportBoundToActiveEndpoint: transportBound,
            wsConnected: wsConnected,
            wsConnecting: wsConnecting,
            wsHasConnectedInSession: wsHasConnectedInSession,
            wsReconnectExhausted: wsReconnectExhausted,
            wsDisconnectDetail: wsDisconnectDetail,
            apnsRegistrationState: apnsRegistrationState,
            apnsTokenSyncState: apnsTokenSyncState,
            apnsSyncMatchesActiveTarget: apnsSyncMatchesTarget,
            apnsFailureMatchesActiveTarget: apnsFailureMatchesTarget,
            apnsSyncInFlightMatchesActiveTarget: apnsSyncInFlightMatchesTarget
        )
        let transport: ConnectionTransportMode
        if isDemoMode {
            transport = .demo
        } else {
            transport = (connectionMode == .apns) ? .apns : .websocket
        }
        let lastConnected = (connectionMode == .apns) ? apnsLastConnectedAt : wsLastConnectedAt
        return ConnectionStatusFormatter.present(
            ConnectionStatusSnapshot(
                phase: resolved.phase,
                transportMode: transport,
                endpointURL: isDemoMode || trimmedEndpoint.isEmpty ? nil : trimmedEndpoint,
                profileLabel: nil,
                lastConnectedAt: lastConnected,
                lastError: resolved.lastError
            )
        )
    }

    @Published var endpoint: String {
        didSet {
            guard !isSwitchingProfile else { return }
            activePreferences.set(endpoint, forKey: DefaultsKeys.endpoint)
            if oldValue != endpoint {
                clearPendingOpenEvent()
                disconnectEventFeed()
                if !isDemoMode, isAuthenticated {
                    connectEventFeedIfNeeded()
                }
                if !isDemoMode, connectionMode == .apns, activePairedDeviceId != nil {
                    Task { @MainActor [weak self] in
                        await self?.syncAPNsTokenIfAvailable()
                    }
                }
            }
        }
    }

    @Published var themeID: ThemeID {
        didSet {
            guard !isSwitchingProfile else { return }
            activePreferences.set(themeID.rawValue, forKey: DefaultsKeys.themeID)
        }
    }

    /// Shared 6-theme palette persisted device-wide (`AppTheme.prefKey = "app_theme"`, default `.warmSun`).
    @Published var appTheme: AppTheme {
        didSet {
            userDefaults.set(appTheme.rawValue, forKey: AppTheme.prefKey)
        }
    }

    /// 3-way appearance toggle persisted device-wide (`AppearanceMode.prefKey = "app_appearance"`, default `.system`).
    @Published var appearanceMode: AppearanceMode {
        didSet {
            userDefaults.set(appearanceMode.rawValue, forKey: AppearanceMode.prefKey)
        }
    }

    func resolvedPalette(systemIsDark: Bool) -> CanonicalPalette {
        appTheme.palette(isDark: appearanceMode.isDark(systemIsDark: systemIsDark))
    }

    @Published var connectionMode: ConnectionMode {
        didSet {
            guard !isSwitchingProfile else { return }
            activePreferences.set(connectionMode.rawValue, forKey: DefaultsKeys.connectionMode)
            connectEventFeedIfNeeded()
            if connectionMode == .apns, !isDemoMode, activePairedDeviceId != nil {
                Task { @MainActor [weak self] in
                    await self?.syncAPNsTokenIfAvailable()
                }
            }
        }
    }

    /// `false` (default): Left swipe = Go (`准` / approve), Right swipe = No Go (`駁` / deny).
    /// `true`: Right swipe = Go (`准` / approve), Left swipe = No Go (`駁` / deny).
    @Published var swapSwipeDirection: Bool {
        didSet {
            guard !isSwitchingProfile else { return }
            activePreferences.set(swapSwipeDirection, forKey: DefaultsKeys.swapSwipeDirection)
        }
    }

    @Published var faceIDPolicy: FaceIDPolicy {
        didSet {
            guard !isSwitchingProfile else { return }
            activePreferences.set(faceIDPolicy.rawValue, forKey: DefaultsKeys.faceIDPolicy)
        }
    }

    /// Global UI language preference shared across Real and Demo modes (`#297`).
    /// Defaults to Traditional Chinese (`.zhHant`).
    @Published var appLanguage: AppLanguage {
        didSet {
            userDefaults.set(appLanguage.rawValue, forKey: DefaultsKeys.appLanguage)
        }
    }

    @Published var events: [GateEvent] = []
    @Published private(set) var retainedExpiredCards: [RetainedExpiredCard] = []

    var retainedExpiredEvents: [GateEvent] {
        retainedExpiredCards.map(\.event)
    }

    var displayEvents: [GateEvent] {
        events + retainedExpiredEvents
    }

    private func syncRetainedExpiredFromLiveFeed() {
        if !isDemoMode {
            retainedExpiredCards = liveFeedState.retainedExpiredCards
        }
    }

    private func retainExpiredCard(_ event: GateEvent, now: Date) {
        if !isDemoMode {
            liveFeedState.discardExpiredEvent(eventId: event.id, fallbackEvent: event, now: now)
            retainedExpiredCards = liveFeedState.retainedExpiredCards
            return
        }
        if retainedExpiredCards.contains(where: { $0.event.id == event.id }) {
            pruneRetainedExpiredCards(now: now)
            return
        }
        let anchor = LiveFeedState.effectiveExpiredAt(for: event, now: now)
        retainedExpiredCards.insert(
            RetainedExpiredCard(event: event.markedExpired(), expiredAt: anchor),
            at: 0
        )
        retainedExpiredCards.sort { $0.expiredAt > $1.expiredAt }
        pruneRetainedExpiredCards(now: now)
    }

    @discardableResult
    func pruneRetainedExpiredCards(now: Date? = nil) -> Int {
        let effectiveNow = now ?? nowProvider()
        if !isDemoMode {
            let evicted = liveFeedState.pruneRetainedExpired(now: effectiveNow)
            retainedExpiredCards = liveFeedState.retainedExpiredCards
            if evicted > 0 {
                cardRenderRevision &+= 1
            }
            return evicted
        }
        let before = retainedExpiredCards.count
        retainedExpiredCards.removeAll { effectiveNow.timeIntervalSince($0.expiredAt) >= GateEvent.expiredRetentionInterval }
        if retainedExpiredCards.count > GateEvent.maxRetainedExpiredCards {
            retainedExpiredCards = Array(retainedExpiredCards.prefix(GateEvent.maxRetainedExpiredCards))
        }
        let evicted = before - retainedExpiredCards.count
        if evicted > 0 {
            cardRenderRevision &+= 1
        }
        return evicted
    }

    /// Permanently discards a retained expired grey card from local display state (#337).
    /// Handles the pre-prune expiry-boundary race atomically via `LiveFeedState.dismissRetainedExpired`
    /// when an already-expired event is still in `events`/`currentEvents`.
    /// Never signs, never enqueues a decision, never touches the network, and never removes
    /// an active unexpired pending card.
    @discardableResult
    func dismissRetainedExpired(eventId: String) -> Bool {
        let now = nowProvider()
        if events.contains(where: { $0.id == eventId && $0.status != .expired && !$0.isExpired(at: now) }) {
            return false
        }
        let removed: Bool
        if !isDemoMode {
            removed = liveFeedState.dismissRetainedExpired(eventId: eventId, now: now)
            if removed {
                events.removeAll { $0.id == eventId }
                expiredEventIds.insert(eventId)
            }
            retainedExpiredCards = liveFeedState.retainedExpiredCards
        } else {
            let beforeEvents = events.count
            events.removeAll { $0.id == eventId && ($0.status == .expired || $0.isExpired(at: now)) }
            let removedFromEvents = events.count != beforeEvents
            let beforeRetained = retainedExpiredCards.count
            retainedExpiredCards.removeAll { $0.event.id == eventId }
            let removedFromRetained = retainedExpiredCards.count != beforeRetained
            removed = removedFromEvents || removedFromRetained
            if removed {
                expiredEventIds.insert(eventId)
            }
        }
        if removed {
            cardRenderRevision &+= 1
            ensureExpiryTicker()
        }
        return removed
    }

    /// Clears all retained expired grey cards (e.g. cold launch / session reset).
    func clearRetainedExpiredCards() {
        if !isDemoMode {
            liveFeedState.clearRetainedExpired()
        }
        retainedExpiredCards.removeAll()
        cardRenderRevision &+= 1
    }
    /// Monotonically incremented when signing fails or is canceled so `SentinelWebView`
    /// forces a re-push and restores any swiped-off card back into view for retry.
    @Published private(set) var cardRenderRevision: Int = 0
    @Published var decisionHistory: [SignedDecision] = []
    @Published var autopilotStatus: AutopilotStatusResponse?
    @Published var autopilotIsLoading: Bool = false
    @Published var autopilotIsUpdating: Bool = false
    @Published var autopilotErrorMessage: String?
    @Published var tierOverridesResponse: TierOverridesResponse?
    @Published var tierOverridesIsLoading: Bool = false
    @Published var tierOverridesUpdatingCategory: String?
    @Published var tierOverridesErrorMessage: String?
    @Published var tierOverridesStepUpStatusMessage: String?
    @Published var tierOverridesIsRotatingStepUpKey: Bool = false
    private let tierOverrideStepUpProvider: TierOverrideStepUpProviding?
    private let stepUpKeyStore: StepUpKeyStoring
    @Published var identityStatus: IdentityLayerStatus = IdentityLayerStatus(
        deviceLayerTailnetConnected: false,
        deviceLayerEnrolledKey: false,
        ownerPresencePasskeyEnrolled: false,
        ownerPresenceFaceIDReady: true
    )

    private(set) var signingService: SigningServiceProtocol
    private let realPairingClient: PairingClientProtocol
    let passkeyClient: PasskeyClientProtocol
    let passkeySessionStore: PasskeySessionStoring
    let keyStore: DeviceKeyStoring
    let apnsService: APNsServiceProtocol
    let gateClient: GateDiscoveryAndDecisionClientProtocol
    let decisionQueue: OfflineDecisionQueue
    private let userDefaults: UserDefaults
    private let demoSigningService: SigningServiceProtocol
    private let demoPairingClient: PairingClientProtocol = DemoPairingClient()
    private let demoDecisionQueue: OfflineDecisionQueue
    private let demoPreferences: PreferencesStoring
    private var realProfileSnapshot: RealProfileSnapshot?
    private var isSwitchingProfile = false
    private var profileGeneration: UInt64 = 0
    private var simulatedCounter = 1
    private var bannerDismissTask: Task<Void, Never>?
    private(set) var pendingOpenEventId: String?
    private var pendingOpenEventTask: Task<Void, Never>?
    private var demoGeneratorTask: Task<Void, Never>?
    private let demoEventGenerator = DemoEventGenerator()
    private var expiryTickerTask: Task<Void, Never>?
    private var expiredEventIds: Set<String> = []
    private var inFlightDecisionEventTokens: [String: UInt64] = [:]
    private var decisionSubmissionSeq: UInt64 = 0
    var nowProvider: () -> Date = { Date() }
    let liveFeedState = LiveFeedState()
    let newCardTracker = NewCardTracker()
    var hapticPlayer: CardHapticsPlaying = SystemCardHapticsPlayer()
    var callStateChecker: CallStateChecking = SystemCallStateChecker()
    var wakeupNotificationScheduler: WakeupNotificationScheduling = SystemWakeupNotificationScheduler()
    private(set) var isAppInForeground: Bool = true

    func triggerNewCardHapticsIfNeeded(for newlyArrived: [GateEvent]) {
        guard !newlyArrived.isEmpty else { return }
        guard HapticPolicy.shouldVibrate(
            isInCall: callStateChecker.isInCall,
            isForeground: isAppInForeground
        ) else { return }
        guard let risk = NewCardHaptics.highestRisk(in: newlyArrived) else { return }
        hapticPlayer.play(for: risk)
    }

    /// Mirrors server-side Green push suppression (`#541`): suppress background local wakeup
    /// notifications for Green (`risk == .none`) cards strictly when Autopilot is enabled AND
    /// `ignore_green_notifications` is ON.
    var shouldSuppressGreenWakeupNotifications: Bool {
        guard let status = autopilotStatus else { return false }
        return status.mode != .off && status.ignoreGreenNotifications
    }

    func scheduleGenericWakeupNotifications(for newlyArrived: [GateEvent]) {
        guard !newlyArrived.isEmpty else { return }
        let suppressGreen = shouldSuppressGreenWakeupNotifications
        for evt in newlyArrived {
            if suppressGreen && evt.risk == .none {
                continue
            }
            let identifier = WakeupNotificationBuilder.notificationIdentifier(for: evt.id)
            let content = WakeupNotificationBuilder.makeContent(language: appLanguage, eventId: evt.id, risk: evt.risk)
            wakeupNotificationScheduler.schedule(identifier: identifier, content: content)
        }
    }

    /// Best-effort silent refresh of `autopilotStatus` (does not touch loading/error UI banners)
    /// so background notification filtering reflects cross-device setting changes (`#541`).
    func refreshAutopilotStatusSilently() async {
        guard !isDemoMode else { return }
        let capturedGeneration = profileGeneration
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty, activeEnrollmentRecord != nil else { return }
        if let status = try? await gateClient.getAutopilotStatus(
            endpointRaw: trimmedEndpoint,
            bearerToken: passkeySession?.sessionToken
        ) {
            guard !isDemoMode,
                  profileGeneration == capturedGeneration,
                  endpoint.trimmingCharacters(in: .whitespacesAndNewlines) == trimmedEndpoint
            else { return }
            autopilotStatus = status
        }
    }

    func isEventKnownExpired(id: String) -> Bool {
        expiredEventIds.contains(id) || liveFeedState.isKnownExpired(eventId: id)
    }

    func refreshAutopilotStatus() async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, activeEnrollmentRecord != nil else {
            autopilotErrorMessage = "請先配對 Sentinel endpoint 以讀取 Autopilot 狀態。"
            return
        }
        autopilotIsLoading = true
        autopilotErrorMessage = nil
        defer { autopilotIsLoading = false }
        do {
            let status = try await gateClient.getAutopilotStatus(
                endpointRaw: trimmed,
                bearerToken: passkeySession?.sessionToken
            )
            autopilotStatus = status
        } catch {
            autopilotErrorMessage = "無法取得 Autopilot 狀態：\(error.localizedDescription)"
        }
    }

    func toggleAutopilotMode(to targetMode: AutopilotMode) async {
        guard !isDemoMode else { return }
        if targetMode == .orange {
            autopilotErrorMessage = "Orange 模式於 MVP 階段鎖定關閉。"
            return
        }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let record = activeEnrollmentRecord, let keyId = record.keyId else {
            autopilotErrorMessage = "請先配對裝置後再切換 Autopilot 模式。"
            return
        }
        autopilotIsUpdating = true
        autopilotErrorMessage = nil
        defer { autopilotIsUpdating = false }
        do {
            guard let localSigner = signingService as? LocalAuthSigningService else {
                throw SigningError.ownerPresenceDenied("Biometric signing service unavailable.")
            }
            let auth = try await localSigner.authenticateOwnerPresenceWithVerification(
                reason: "確認機主在場以將 Autopilot 切換為 \(targetMode.displayLabel)"
            )
            guard auth.verified else {
                throw SigningError.ownerPresenceDenied("切換 Autopilot 需要真實生物辨識驗證。")
            }
            let changeId = UUID().uuidString.lowercased()
            let signedAt = DecisionCanonicalPayload.formatRFC3339UTCSeconds(nowProvider())
            let preimage = try AutopilotCanonicalPayload.buildPreimage(
                rpId: record.rpId,
                deviceId: record.deviceId,
                keyId: keyId,
                changeId: changeId,
                mode: targetMode,
                signedAt: signedAt
            )
            let sigData = try keyStore.sign(preimage: preimage)
            let req = SignedAutopilotToggleRequest(
                rpId: record.rpId,
                deviceId: record.deviceId,
                keyId: keyId,
                changeId: changeId,
                mode: targetMode,
                signedAt: signedAt,
                signatureDerB64: sigData.base64EncodedString(),
                ownerPresenceVerified: true
            )
            _ = try await gateClient.setAutopilotMode(req, endpointRaw: trimmed)
            let refreshed = try await gateClient.getAutopilotStatus(
                endpointRaw: trimmed,
                bearerToken: passkeySession?.sessionToken
            )
            autopilotStatus = refreshed
        } catch {
            autopilotErrorMessage = "切換 Autopilot 失敗：\(error.localizedDescription)"
        }
    }

    func updateIgnoreGreenNotifications(_ enabled: Bool) async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, activeEnrollmentRecord != nil else {
            autopilotErrorMessage = "請先配對裝置後再調整綠卡通知設定。"
            return
        }
        autopilotIsUpdating = true
        autopilotErrorMessage = nil
        defer { autopilotIsUpdating = false }
        do {
            let updated = try await gateClient.updateAutopilotPreferences(
                UpdateAutopilotPreferencesRequest(ignoreGreenNotifications: enabled),
                endpointRaw: trimmed,
                bearerToken: passkeySession?.sessionToken
            )
            autopilotStatus = updated
        } catch {
            autopilotErrorMessage = "更新綠卡通知設定失敗：\(error.localizedDescription)"
        }
    }

    func refreshTierOverrides() async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, activeEnrollmentRecord != nil else {
            tierOverridesErrorMessage = "請先配對 Sentinel endpoint 以管理動作層級覆寫。"
            return
        }
        tierOverridesIsLoading = true
        tierOverridesErrorMessage = nil
        defer { tierOverridesIsLoading = false }
        do {
            let resp = try await gateClient.getTierOverrides(
                endpointRaw: trimmed,
                bearerToken: passkeySession?.sessionToken
            )
            tierOverridesResponse = resp
        } catch {
            tierOverridesErrorMessage = "無法取得動作層級覆寫：\(error.localizedDescription)"
        }
    }

    func updateTierOverride(
        category: String,
        targetTier: TierOverrideLevel,
        resetToDefault: Bool = false
    ) async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let record = activeEnrollmentRecord, let keyId = record.keyId else {
            tierOverridesErrorMessage = "請先配對裝置後再修改動作層級覆寫。"
            return
        }
        guard tierOverridesUpdatingCategory == nil else { return }
        let currentTier = tierOverridesResponse?.categories.first(where: { $0.category == category })?.effectiveTier
            ?? tierOverridesResponse?.effective[category]
            ?? targetTier
        tierOverridesUpdatingCategory = category
        tierOverridesErrorMessage = nil
        defer { tierOverridesUpdatingCategory = nil }
        do {
            let changeId = UUID().uuidString.lowercased()
            let signedAt = DecisionCanonicalPayload.formatRFC3339UTCSeconds(nowProvider())
            let targetStr = resetToDefault ? "default" : targetTier.rawValue
            var assertion: TierOverridePasskeyAssertion? = nil
            var deviceKeyStepUp: TierOverrideDeviceKeyStepUp? = nil
            if currentTier.isDowngrade(to: targetTier) {
                guard let stepUp = tierOverrideStepUpProvider else {
                    throw SigningError.ownerPresenceDenied("需要生物辨識驗證以調低層級。")
                }
                let proof = try await stepUp.obtainStepUpProof(
                    endpointRaw: trimmed,
                    rpId: record.rpId,
                    deviceId: record.deviceId,
                    changeId: changeId,
                    category: category,
                    target: targetStr
                )
                switch proof {
                case .passkey(let passkeyProof):
                    assertion = passkeyProof
                case .deviceKeyStepUp(let stepUpProof):
                    deviceKeyStepUp = stepUpProof
                }
            }
            let preimage = try TierOverrideCanonicalPayload.buildPreimage(
                rpId: record.rpId,
                deviceId: record.deviceId,
                keyId: keyId,
                changeId: changeId,
                category: category,
                target: targetStr,
                signedAt: signedAt
            )
            let sigData = try keyStore.sign(preimage: preimage)
            let req = UpdateTierOverrideRequest(
                rpId: record.rpId,
                deviceId: record.deviceId,
                keyId: keyId,
                changeId: changeId,
                category: category,
                tier: resetToDefault ? nil : targetTier,
                resetToDefault: resetToDefault,
                signedAt: signedAt,
                signatureDerB64: sigData.base64EncodedString(),
                passkeyAssertion: assertion,
                deviceKeyStepUp: deviceKeyStepUp
            )
            let updated = try await gateClient.updateTierOverride(
                req,
                endpointRaw: trimmed,
                bearerToken: passkeySession?.sessionToken
            )
            tierOverridesResponse = updated
        } catch {
            tierOverridesErrorMessage = "更新層級覆寫失敗：\(error.localizedDescription)"
        }
    }

    /// User-initiated voluntary rotation of the dedicated biometric-bound step-up key (`#547`).
    /// Requires the current active step-up key to co-sign `sentinel-gate-step-up-key-rotate-prev-v1`.
    func rotateStepUpKeyVoluntarily() async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let record = activeEnrollmentRecord else {
            tierOverridesErrorMessage = "請先配對裝置後再輪替生物辨識金鑰。"
            return
        }
        guard !tierOverridesIsRotatingStepUpKey else { return }
        guard let manager = tierOverrideStepUpProvider as? TierOverrideStepUpKeyManaging else {
            tierOverridesErrorMessage = "目前環境不支援生物辨識金鑰輪替。"
            return
        }
        tierOverridesIsRotatingStepUpKey = true
        tierOverridesErrorMessage = nil
        tierOverridesStepUpStatusMessage = nil
        defer { tierOverridesIsRotatingStepUpKey = false }
        do {
            let resp = try await manager.rotateStepUpKeyVoluntarily(
                endpointRaw: trimmed,
                rpId: record.rpId,
                deviceId: record.deviceId,
                bearerToken: passkeySession?.sessionToken
            )
            tierOverridesStepUpStatusMessage = "已完成生物辨識金鑰輪替（\(resp.stepUpKeyId)）。"
        } catch {
            tierOverridesErrorMessage = "輪替生物辨識金鑰失敗：\(error.localizedDescription)"
        }
    }

    /// User-initiated recovery for an invalidated biometric-bound step-up key (`#547`).
    /// Uses `rotation_reason: invalidation_recovery` authorized by the enrolled legacy device key.
    func recoverStepUpKey() async {
        guard !isDemoMode else { return }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, let record = activeEnrollmentRecord else {
            tierOverridesErrorMessage = "請先配對裝置後再重設生物辨識金鑰。"
            return
        }
        guard !tierOverridesIsRotatingStepUpKey else { return }
        guard let manager = tierOverrideStepUpProvider as? TierOverrideStepUpKeyManaging else {
            tierOverridesErrorMessage = "目前環境不支援生物辨識金鑰重設。"
            return
        }
        tierOverridesIsRotatingStepUpKey = true
        tierOverridesErrorMessage = nil
        tierOverridesStepUpStatusMessage = nil
        defer { tierOverridesIsRotatingStepUpKey = false }
        do {
            let resp = try await manager.recoverStepUpKey(
                endpointRaw: trimmed,
                rpId: record.rpId,
                deviceId: record.deviceId,
                bearerToken: passkeySession?.sessionToken
            )
            tierOverridesStepUpStatusMessage = "已重設並註冊新的生物辨識金鑰（\(resp.stepUpKeyId)）。"
        } catch {
            tierOverridesErrorMessage = "重設生物辨識金鑰失敗：\(error.localizedDescription)"
        }
    }
    private(set) var eventSocket: EventFeedSocket?
    private var eventSocketEndpoint: String?
    private let wsTransportFactory: () -> EventFeedTransport
    nonisolated private let networkPathMonitor: NetworkPathMonitoring
    private var isNetworkPathMonitorActive = false
    private var networkPathMonitorGeneration: UInt64 = 0
    private var lastAppliedNetworkPathEventSequence: UInt64 = 0

    /// Profile-scoped pairing client: Demo Mode can ONLY ever obtain `DemoPairingClient`.
    var pairingClient: PairingClientProtocol {
        isDemoMode ? demoPairingClient : realPairingClient
    }

    private var activePreferences: PreferencesStoring {
        isDemoMode ? demoPreferences : userDefaults
    }

    private var activeDecisionQueue: OfflineDecisionQueue {
        isDemoMode ? demoDecisionQueue : decisionQueue
    }

    private var activeSigningService: SigningServiceProtocol {
        isDemoMode ? demoSigningService : signingService
    }

    var activeProfileDisplayName: String {
        isDemoMode ? DemoFixtures.profileName : "Sentinel"
    }

    var pairedRecord: PairingRecord? {
        if case .paired(let record) = pairingState {
            return record
        }
        return nil
    }

    var pendingRevokeRecord: PairingRecord? {
        if case .pendingRevoke(let record, _) = pairingState {
            return record
        }
        return nil
    }

    var pendingCleanupKeyId: String? {
        if case .pendingLocalCleanup(let keyId, _) = pairingState {
            return keyId
        }
        return nil
    }

    var needsLocalCleanup: Bool {
        !isDemoMode && pendingCleanupKeyId != nil
    }

    func setPairingStateForTesting(_ next: PairingState) {
        self.pairingState = next
    }

    var activeEnrollmentRecord: PairingRecord? {
        if isDemoMode { return nil }
        return pairedRecord ?? pendingRevokeRecord
    }

    var activePairedDeviceId: String? {
        if isDemoMode { return nil }
        if let id = activeEnrollmentRecord?.deviceId, !id.isEmpty, id != LocalAuthSigningService.unpairedDeviceID {
            return id
        }
        if let saved = userDefaults.string(forKey: DefaultsKeys.pairedDeviceID),
           !saved.isEmpty,
           saved != LocalAuthSigningService.unpairedDeviceID {
            return saved
        }
        return nil
    }

    var canUnpair: Bool {
        !isDemoMode && activePairedDeviceId != nil
    }

    var hasSavedEndpoint: Bool {
        !endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
    }

    init(
        signingService: SigningServiceProtocol? = nil,
        pairingClient: PairingClientProtocol? = nil,
        passkeyClient: PasskeyClientProtocol? = nil,
        passkeySessionStore: PasskeySessionStoring? = nil,
        tierOverrideStepUpProvider: TierOverrideStepUpProviding? = nil,
        stepUpKeyStore: StepUpKeyStoring? = nil,
        keyStore: DeviceKeyStoring? = nil,
        gateClient: GateDiscoveryAndDecisionClientProtocol = GateDiscoveryAndDecisionClient(),
        apnsService: APNsServiceProtocol? = nil,
        decisionQueue: OfflineDecisionQueue = OfflineDecisionQueue(),
        userDefaults: UserDefaults = .standard,
        demoSigningService: SigningServiceProtocol? = nil,
        demoDecisionQueue: OfflineDecisionQueue = OfflineDecisionQueue(fileURL: DemoFixtures.defaultQueueURL()),
        demoUserDefaults: UserDefaults? = nil,
        demoPreferences: PreferencesStoring? = nil,
        wsTransportFactory: (() -> EventFeedTransport)? = nil,
        networkPathMonitor: NetworkPathMonitoring? = nil
    ) {
        let resolvedKeyStore: DeviceKeyStoring = keyStore
            ?? (signingService as? LocalAuthSigningService)?.keyStore
            ?? (pairingClient as? PairingClient)?.keyStore
            ?? DeviceKeyStore.defaultStore()
        self.keyStore = resolvedKeyStore
        let resolvedSigning = signingService ?? LocalAuthSigningService(keyStore: resolvedKeyStore)
        self.signingService = resolvedSigning
        self.realPairingClient = pairingClient ?? PairingClient(keyStore: resolvedKeyStore)
        let resolvedStepUpKeyStore: StepUpKeyStoring
        if let stepUpKeyStore {
            resolvedStepUpKeyStore = stepUpKeyStore
        } else {
            #if DEBUG && targetEnvironment(simulator)
            if !(resolvedKeyStore is SecureEnclaveDeviceKeyStore) {
                resolvedStepUpKeyStore = SoftwareStepUpKeyStore()
            } else {
                resolvedStepUpKeyStore = DeviceKeyStepUpStore.defaultStore()
            }
            #else
            resolvedStepUpKeyStore = DeviceKeyStepUpStore.defaultStore()
            #endif
        }
        self.stepUpKeyStore = resolvedStepUpKeyStore
        let resolvedPasskeyStore = passkeySessionStore ?? KeychainPasskeySessionStore()
        self.passkeySessionStore = resolvedPasskeyStore
        let resolvedPasskeyClient = passkeyClient ?? PasskeyClient(
            authorizer: ASAuthorizationPasskeyAuthorizer(),
            sessionStore: resolvedPasskeyStore,
            keyStore: resolvedKeyStore
        )
        self.passkeyClient = resolvedPasskeyClient
        self.tierOverrideStepUpProvider = tierOverrideStepUpProvider ?? DeviceKeyStepUpProvider(
            legacyKeyStore: resolvedKeyStore,
            stepUpKeyStore: resolvedStepUpKeyStore,
            bearerTokenProvider: {
                resolvedPasskeyStore.loadSession()?.sessionToken
            }
        )
        self.gateClient = gateClient
        self.apnsService = apnsService ?? APNsService(
            languageProvider: { AppLanguage.fromWire(userDefaults.string(forKey: DefaultsKeys.appLanguage)) }
        )
        self.decisionQueue = decisionQueue
        self.userDefaults = userDefaults
        self.wsTransportFactory = wsTransportFactory ?? { URLSessionWebSocketTransport() }
        self.networkPathMonitor = networkPathMonitor ?? LiveNetworkPathMonitor()
        let fallbackFlag = (resolvedSigning as? LocalAuthSigningService)?.allowUnavailableFallback ?? false
        self.demoSigningService = demoSigningService ?? DemoSigningService(allowUnavailableFallback: fallbackFlag)
        self.demoDecisionQueue = demoDecisionQueue
        // Fail closed to an isolated in-memory store; never fall back to UserDefaults.standard.
        if let demoPreferences {
            self.demoPreferences = demoPreferences
        } else if let demoUserDefaults {
            self.demoPreferences = demoUserDefaults
        } else if let suite = UserDefaults(suiteName: DemoFixtures.demoDefaultsSuiteName) {
            self.demoPreferences = suite
        } else {
            self.demoPreferences = InMemoryPreferencesStore()
        }

        self.endpoint = userDefaults.string(forKey: DefaultsKeys.endpoint) ?? ""
        if let rawTheme = userDefaults.string(forKey: DefaultsKeys.themeID),
           let parsedTheme = ThemeID(rawValue: rawTheme) {
            self.themeID = parsedTheme
        } else {
            self.themeID = .default
        }
        self.appTheme = AppTheme.from(storageKey: userDefaults.string(forKey: AppTheme.prefKey))
        self.appearanceMode = AppearanceMode.from(storageKey: userDefaults.string(forKey: AppearanceMode.prefKey))
        if let rawMode = userDefaults.string(forKey: DefaultsKeys.connectionMode),
           let parsedMode = ConnectionMode(rawValue: rawMode) {
            self.connectionMode = parsedMode
        } else {
            self.connectionMode = .default
        }
        self.swapSwipeDirection = userDefaults.bool(forKey: DefaultsKeys.swapSwipeDirection)
        if let rawPolicy = userDefaults.string(forKey: DefaultsKeys.faceIDPolicy),
           let parsedPolicy = FaceIDPolicy(rawValue: rawPolicy) {
            self.faceIDPolicy = parsedPolicy
        } else {
            self.faceIDPolicy = .default
        }
        self.appLanguage = AppLanguage.fromWire(userDefaults.string(forKey: DefaultsKeys.appLanguage))

        if let savedDeviceId = userDefaults.string(forKey: DefaultsKeys.pairedDeviceID),
           !savedDeviceId.isEmpty,
           savedDeviceId != LocalAuthSigningService.unpairedDeviceID,
           let savedRPId = userDefaults.string(forKey: DefaultsKeys.pairedRPID),
           !savedRPId.isEmpty {
            let savedKeyId = userDefaults.string(forKey: DefaultsKeys.pairedKeyID)
            let savedTimestamp = userDefaults.object(forKey: DefaultsKeys.pairedAt) as? TimeInterval
            let pairedAt = savedTimestamp.map(Date.init(timeIntervalSince1970:)) ?? Date()
            let record = PairingRecord(deviceId: savedDeviceId, rpId: savedRPId, keyId: savedKeyId, pairedAt: pairedAt)
            let isPendingRevoke = userDefaults.bool(forKey: DefaultsKeys.pendingRevoke)

            if isPendingRevoke {
                let reason = userDefaults.string(forKey: DefaultsKeys.pendingRevokeReason)
                    ?? "尚有待撤銷的舊裝置紀錄，請先完成遠端撤銷後再重新配對。"
                self.pairingState = .pendingRevoke(record, reason: reason)
                self.identityStatus.deviceLayerEnrolledKey = false
                self.identityStatus.deviceLayerTailnetConnected = false
                self.statusBanner = reason
                self.statusBannerIsError = true
            } else if let savedKeyId,
                      !savedKeyId.isEmpty,
                      let actualKey = try? resolvedKeyStore.loadExistingKeyInfo(),
                      actualKey.keyID == savedKeyId {
                self.pairingState = .paired(record)
                self.identityStatus.deviceLayerEnrolledKey = true
                self.identityStatus.deviceLayerTailnetConnected = true
                if let localSigning = self.signingService as? LocalAuthSigningService, !localSigning.isPaired {
                    self.signingService = localSigning.withPairing(
                        deviceId: savedDeviceId,
                        rpId: savedRPId,
                        expectedKeyId: savedKeyId
                    )
                }
            } else {
                // R2-F1: Keep signing fail-closed, but preserve device_id/key_id as a tombstone so
                // the user can revoke the stale enrollment on the server instead of wedging on 409.
                let reason = "本機配對金鑰遺失或與紀錄不一致，簽章已鎖定，請解除配對（撤銷舊裝置）後再重新配對。"
                persistPendingRevoke(record, reason: reason)
                self.pairingState = .pendingRevoke(record, reason: reason)
                self.identityStatus.deviceLayerEnrolledKey = false
                self.identityStatus.deviceLayerTailnetConnected = false
                self.statusBanner = reason
                self.statusBannerIsError = true
            }
        } else if let orphanKey = resolvedKeyStore.peekExistingKeyInfo() {
            if userDefaults.string(forKey: DefaultsKeys.repairKeyID) == orphanKey.keyID {
                // Non-destructive 403 repair preserved this key; keep app in unpaired repair state.
                self.pairingState = .unpaired
                self.identityStatus.deviceLayerEnrolledKey = false
                self.identityStatus.deviceLayerTailnetConnected = false
                self.statusBanner = "配對已失效（HTTP 403），請點擊「重新配對」。"
                self.statusBannerIsError = true
            } else {
                // R3-F2: Orphan key exists without any pairing record (e.g. crash between enroll and complete,
                // or prior revoke succeeded while local key deletion failed). Expose explicit cleanup recovery.
                let reason = "偵測到未綁定的本機金鑰（\(orphanKey.keyID)），簽章已鎖定，請先清除本機金鑰後再重新配對。"
                self.pairingState = .pendingLocalCleanup(keyId: orphanKey.keyID, reason: reason)
                self.identityStatus.deviceLayerEnrolledKey = false
                self.identityStatus.deviceLayerTailnetConnected = false
                self.statusBanner = reason
                self.statusBannerIsError = true
            }
        }

        self.events = []
        self.decisionHistory = (try? decisionQueue.load().reversed()) ?? []

        if let savedCredId = resolvedPasskeyStore.loadCredentialId(), !savedCredId.isEmpty {
            self.identityStatus.ownerPresencePasskeyEnrolled = true
            if let existingSession = resolvedPasskeyStore.loadSession() {
                if existingSession.isExpired() {
                    resolvedPasskeyStore.clearSession()
                    self.passkeySession = nil
                    self.passkeyState = .expired
                } else if let expiry = existingSession.expiryDate {
                    self.passkeySession = existingSession
                    self.passkeyState = .authenticated(expiresAt: expiry)
                } else {
                    self.passkeyState = .ready(credentialId: savedCredId)
                }
            } else {
                self.passkeyState = .ready(credentialId: savedCredId)
            }
        }

        #if DEBUG && targetEnvironment(simulator)
        let launchArgs = ProcessInfo.processInfo.arguments
        if launchArgs.contains("--uitest-passkey-expired") {
            self.passkeySession = nil
            self.passkeyState = .expired
            self.identityStatus.ownerPresencePasskeyEnrolled = true
        } else if launchArgs.contains("--uitest-passkey-credential-lost") {
            self.passkeySession = nil
            self.passkeyState = .credentialLost("unknown_credential")
            self.identityStatus.ownerPresencePasskeyEnrolled = false
        } else if launchArgs.contains("--uitest-passkey-ready") {
            self.passkeyState = .ready(credentialId: "uitest-cred-01")
            self.identityStatus.ownerPresencePasskeyEnrolled = true
        }
        if launchArgs.contains("--uitest-seed-cards") {
            self.events = Self.uiTestSeedEvents()
        }
        if launchArgs.contains("--uitest-reset-swipe-direction") {
            self.swapSwipeDirection = false
            userDefaults.set(false, forKey: DefaultsKeys.swapSwipeDirection)
        }
        #endif

        self.apnsRegistrationState = self.apnsService.registrationState
        self.apnsTokenSyncState = self.apnsService.tokenSyncState
        self.apnsLastSyncRecord = self.apnsService.lastSyncRecord
        self.apnsLastSyncFailure = self.apnsService.lastSyncFailure
        self.apnsLastUnregisterError = self.apnsService.lastUnregisterError
        self.apnsService.onRegistrationStateChanged = { [weak self] newState in
            Task { @MainActor in
                guard let self else { return }
                self.apnsRegistrationState = newState
                if case .registered = newState {
                    await self.syncAPNsTokenIfAvailable()
                }
            }
        }
        self.apnsService.onSilentPushWakeup = { [weak self] in
            guard let self else { return .noData }
            return await self.refreshPendingEvents(scheduleWakeupNotifications: true)
        }
        self.apnsService.onOpenEvent = { [weak self] eventId in
            Task { @MainActor in
                self?.openEvent(id: eventId)
            }
        }
    }

    func enterDemoMode() {
        guard !isDemoMode else { return }
        guard !isPairingMutationInFlight else {
            setStatusBanner(L10n.t("banner_demo_pairing_busy", appLanguage), isError: true)
            return
        }
        profileGeneration &+= 1
        clearPendingOpenEvent()
        inFlightDecisionEventTokens.removeAll()
        disconnectEventFeed()
        newCardTracker.reset()
        realProfileSnapshot = RealProfileSnapshot(
            isAuthenticated: isAuthenticated,
            lastAuthMethod: lastAuthMethod,
            statusBanner: statusBanner,
            statusBannerIsError: statusBannerIsError,
            selectedEventForDetail: selectedEventForDetail,
            pairingState: pairingState,
            endpoint: endpoint,
            themeID: themeID,
            connectionMode: connectionMode,
            swapSwipeDirection: swapSwipeDirection,
            faceIDPolicy: faceIDPolicy,
            events: events,
            decisionHistory: decisionHistory,
            identityStatus: identityStatus,
            simulatedCounter: simulatedCounter
        )

        bannerDismissTask?.cancel()
        bannerDismissTask = nil
        isSwitchingProfile = true
        defer { isSwitchingProfile = false }
        isDemoMode = true
        endpoint = ""
        themeID = demoPreferences.string(forKey: DefaultsKeys.themeID).flatMap(ThemeID.init(rawValue:)) ?? .default
        connectionMode = demoPreferences.string(forKey: DefaultsKeys.connectionMode).flatMap(ConnectionMode.init(rawValue:)) ?? .default
        swapSwipeDirection = demoPreferences.bool(forKey: DefaultsKeys.swapSwipeDirection)
        faceIDPolicy = demoPreferences.string(forKey: DefaultsKeys.faceIDPolicy).flatMap(FaceIDPolicy.init(rawValue:)) ?? .default
        let storedRate = demoPreferences.integer(forKey: DefaultsKeys.demoRatePerHour)
        demoRequestsPerHour = storedRate == 0 ? DemoEventGenerator.defaultRatePerHour : DemoEventGenerator.clampRatePerHour(storedRate)
        pairingState = .unpaired
        identityStatus = DemoFixtures.identityStatus
        events = DemoFixtures.events()
        decisionHistory = (try? demoDecisionQueue.load().reversed()) ?? []
        selectedEventForDetail = nil
        isAuthenticated = true
        lastAuthMethod = "Demo (Offline)"
        simulatedCounter = 1
        cardRenderRevision &+= 1
        startDemoGenerator()
        setStatusBanner(L10n.t("banner_demo_entered", appLanguage), isError: false)
    }

    private func startDemoGenerator() {
        demoGeneratorTask?.cancel()
        let rate = demoRequestsPerHour
        demoGeneratorTask = Task { @MainActor [weak self] in
            guard let self else { return }
            while !Task.isCancelled && self.isDemoMode {
                let delay = self.demoEventGenerator.nextDelaySeconds(ratePerHour: rate)
                try? await Task.sleep(nanoseconds: UInt64(delay * 1_000_000_000))
                guard !Task.isCancelled && self.isDemoMode else { break }
                let event = self.demoEventGenerator.nextEvent()
                self.events.insert(event, at: 0)
                self.cardRenderRevision &+= 1
                DemoHaptics.play(for: event.risk)
            }
        }
    }

    private func stopDemoGenerator() {
        demoGeneratorTask?.cancel()
        demoGeneratorTask = nil
    }

    #if DEBUG
    func dropRealProfileSnapshotForTesting() {
        realProfileSnapshot = nil
    }
    #endif

    func exitDemoMode() {
        guard isDemoMode else { return }
        profileGeneration &+= 1
        clearPendingOpenEvent()
        inFlightDecisionEventTokens.removeAll()
        bannerDismissTask?.cancel()
        bannerDismissTask = nil
        apnsSyncInFlightTarget = nil
        isSwitchingProfile = true
        defer { isSwitchingProfile = false }
        stopDemoGenerator()
        newCardTracker.reset()
        events.removeAll { $0.id.hasPrefix("evt_demo_") }
        isDemoMode = false
        if let snapshot = realProfileSnapshot {
            isAuthenticated = snapshot.isAuthenticated
            lastAuthMethod = snapshot.lastAuthMethod
            statusBanner = snapshot.statusBanner
            statusBannerIsError = snapshot.statusBannerIsError
            selectedEventForDetail = snapshot.selectedEventForDetail
            pairingState = snapshot.pairingState
            endpoint = snapshot.endpoint
            themeID = snapshot.themeID
            connectionMode = snapshot.connectionMode
            swapSwipeDirection = snapshot.swapSwipeDirection
            faceIDPolicy = snapshot.faceIDPolicy
            events = snapshot.events
            decisionHistory = snapshot.decisionHistory
            identityStatus = snapshot.identityStatus
            simulatedCounter = snapshot.simulatedCounter
            realProfileSnapshot = nil
        } else {
            // Fail closed: reload from real stores so Demo data never remains under isDemoMode == false.
            isAuthenticated = false
            lastAuthMethod = nil
            selectedEventForDetail = nil
            statusBanner = nil
            statusBannerIsError = false
            endpoint = userDefaults.string(forKey: DefaultsKeys.endpoint) ?? ""
            themeID = userDefaults.string(forKey: DefaultsKeys.themeID).flatMap(ThemeID.init(rawValue:)) ?? .default
            connectionMode = userDefaults.string(forKey: DefaultsKeys.connectionMode).flatMap(ConnectionMode.init(rawValue:)) ?? .default
            swapSwipeDirection = userDefaults.bool(forKey: DefaultsKeys.swapSwipeDirection)
            faceIDPolicy = userDefaults.string(forKey: DefaultsKeys.faceIDPolicy).flatMap(FaceIDPolicy.init(rawValue:)) ?? .default
            events = []
            decisionHistory = (try? decisionQueue.load().reversed()) ?? []
            pairingState = .unpaired
            identityStatus = IdentityLayerStatus(
                deviceLayerTailnetConnected: false,
                deviceLayerEnrolledKey: false,
                ownerPresencePasskeyEnrolled: false,
                ownerPresenceFaceIDReady: true
            )
        }
        cardRenderRevision &+= 1
        if isAuthenticated {
            bootstrapForegroundFeedIfNeeded()
        }
        if activePairedDeviceId != nil {
            let capturedGeneration = profileGeneration
            Task { @MainActor [weak self] in
                guard let self, self.profileGeneration == capturedGeneration else { return }
                await self.registerForPushIfNeeded()
            }
        }
    }

    func pairDevice(deviceName: String? = nil) async {
        if isDemoMode {
            setStatusBanner(DemoModeError.networkDisabled.localizedDescription, isError: true)
            return
        }
        // F1: Never silently overwrite or delete an active paired key. Require explicit unpair first.
        if activePairedDeviceId != nil {
            let message = L10n.t("banner_already_paired", appLanguage)
            setStatusBanner(message, isError: true)
            return
        }
        if needsLocalCleanup {
            let message = L10n.t("banner_orphan_key_cleanup", appLanguage)
            setStatusBanner(message, isError: true)
            return
        }

        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            pairingState = .failed(L10n.t("settings_pair_empty_error", appLanguage))
            return
        }

        activePairingMutationCount += 1
        var mutationLockHeld = true
        defer {
            if mutationLockHeld {
                activePairingMutationCount -= 1
            }
        }
        let capturedGeneration = profileGeneration
        let capturedClient = pairingClient
        pairingState = .pairing
        do {
            let result: PairingResult
            if let repairKeyId = userDefaults.string(forKey: DefaultsKeys.repairKeyID),
               !repairKeyId.isEmpty,
               keyStore.peekExistingKeyInfo()?.keyID == repairKeyId {
                result = try await capturedClient.repairExistingKey(endpoint: trimmed, deviceName: deviceName)
            } else {
                result = try await capturedClient.pair(endpoint: trimmed, deviceName: deviceName)
            }
            guard profileGeneration == capturedGeneration else { return }
            let record = PairingRecord(
                deviceId: result.profile.deviceId,
                rpId: result.rpId,
                keyId: result.profile.keyId,
                pairedAt: result.pairedAt
            )
            persistPairingRecord(record)
            if let localSigning = signingService as? LocalAuthSigningService {
                signingService = localSigning.withPairing(
                    deviceId: record.deviceId,
                    rpId: record.rpId,
                    expectedKeyId: record.keyId
                )
            }
            pairingState = .paired(record)
            identityStatus.deviceLayerEnrolledKey = true
            identityStatus.deviceLayerTailnetConnected = true
            setStatusBanner(L10n.f("banner_paired_device", appLanguage, record.deviceId), isError: false)
            // Release the pairing mutation lock before awaiting the OS notification prompt.
            activePairingMutationCount -= 1
            mutationLockHeld = false
            bootstrapForegroundFeedIfNeeded()
            await registerForPushIfNeeded()
        } catch {
            guard profileGeneration == capturedGeneration else { return }
            // Fail-closed: do not persist a half-paired state on error.
            let message = error.localizedDescription
            pairingState = .failed(message)
            setStatusBanner(L10n.f("settings_pair_failed", appLanguage, message), isError: true)
        }
    }

    func clearOrphanLocalKey() async {
        if isDemoMode {
            setStatusBanner(DemoModeError.networkDisabled.localizedDescription, isError: true)
            return
        }
        activePairingMutationCount += 1
        defer { activePairingMutationCount -= 1 }
        let fallbackKeyId = pendingCleanupKeyId
            ?? keyStore.peekExistingKeyInfo()?.keyID
            ?? (try? stepUpKeyStore.peekExistingKeyInfo())?.keyID
            ?? "unknown"
        let keyDeleteErrors = deleteLocalDeviceAndStepUpKeys()
        if !keyDeleteErrors.isEmpty {
            let message = "本機金鑰清除失敗：\(keyDeleteErrors.joined(separator: "；"))"
            pairingState = .pendingLocalCleanup(keyId: fallbackKeyId, reason: message)
            setStatusBanner(message, isError: true)
            return
        }

        clearPairingRecord()
        if let localSigning = signingService as? LocalAuthSigningService {
            signingService = localSigning.withPairing(
                deviceId: LocalAuthSigningService.unpairedDeviceID,
                rpId: LocalAuthSigningService.defaultRPID,
                expectedKeyId: nil
            )
        }
        pairingState = .unpaired
        identityStatus.deviceLayerEnrolledKey = false
        identityStatus.deviceLayerTailnetConnected = false
        setStatusBanner(L10n.t("banner_orphan_cleared", appLanguage), isError: false)
    }

    func unpairDevice() async {
        if isDemoMode {
            setStatusBanner(DemoModeError.networkDisabled.localizedDescription, isError: true)
            return
        }
        if needsLocalCleanup {
            await clearOrphanLocalKey()
            return
        }

        activePairingMutationCount += 1
        defer { activePairingMutationCount -= 1 }
        guard let existingDeviceId = activePairedDeviceId else {
            let fallbackKeyId = pendingCleanupKeyId
                ?? keyStore.peekExistingKeyInfo()?.keyID
                ?? (try? stepUpKeyStore.peekExistingKeyInfo())?.keyID
                ?? "unknown"
            let keyDeleteErrors = deleteLocalDeviceAndStepUpKeys()
            clearPairingRecord()
            identityStatus.deviceLayerEnrolledKey = false
            identityStatus.deviceLayerTailnetConnected = false
            if !keyDeleteErrors.isEmpty {
                let message = "本機金鑰清除失敗：\(keyDeleteErrors.joined(separator: "；"))"
                pairingState = .pendingLocalCleanup(keyId: fallbackKeyId, reason: message)
                setStatusBanner(message, isError: true)
            } else {
                pairingState = .unpaired
            }
            return
        }

        let retainedRecord = activeEnrollmentRecord ?? PairingRecord(
            deviceId: existingDeviceId,
            rpId: userDefaults.string(forKey: DefaultsKeys.pairedRPID) ?? LocalAuthSigningService.defaultRPID,
            keyId: userDefaults.string(forKey: DefaultsKeys.pairedKeyID),
            pairedAt: (userDefaults.object(forKey: DefaultsKeys.pairedAt) as? TimeInterval)
                .map(Date.init(timeIntervalSince1970:)) ?? Date()
        )
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)

        // Always lock signing and delete local key material immediately (legacy + step-up tracked separately).
        let keyDeleteErrors = deleteLocalDeviceAndStepUpKeys()
        let keyDeleteErrorSummary = keyDeleteErrors.isEmpty ? nil : keyDeleteErrors.joined(separator: "；")

        if let localSigning = signingService as? LocalAuthSigningService {
            signingService = localSigning.withPairing(
                deviceId: LocalAuthSigningService.unpairedDeviceID,
                rpId: LocalAuthSigningService.defaultRPID,
                expectedKeyId: nil
            )
        }
        identityStatus.deviceLayerEnrolledKey = false
        identityStatus.deviceLayerTailnetConnected = false

        // R2-F2: Never claim remote revocation happened when endpoint is empty.
        if trimmedEndpoint.isEmpty {
            var details = ["未執行遠端撤銷：endpoint 為空"]
            if let keyDeleteErrorSummary {
                details.append("本機金鑰清除失敗：\(keyDeleteErrorSummary)")
            }
            let message = details.joined(separator: "；")
            persistPendingRevoke(retainedRecord, reason: message)
            pairingState = .pendingRevoke(retainedRecord, reason: message)
            setStatusBanner(message, isError: true)
            return
        }

        // Best-effort APNs token unregister before remote device revocation.
        // Errors are propagated by APNsService and recorded visibly without blocking unpair when offline.
        do {
            try await apnsService.unregisterToken(endpointRaw: trimmedEndpoint, deviceId: existingDeviceId)
            apnsLastUnregisterError = nil
        } catch {
            apnsLastUnregisterError = error.localizedDescription
        }

        // Attempt remote revoke; retain tombstone until server confirms revoked=true.
        let capturedGeneration = profileGeneration
        let capturedClient = pairingClient
        do {
            try await capturedClient.revokeDevice(endpoint: trimmedEndpoint, deviceId: existingDeviceId)
        } catch {
            guard profileGeneration == capturedGeneration else { return }
            var details = ["遠端撤銷失敗：\(error.localizedDescription)"]
            if let keyDeleteErrorSummary {
                details.append("本機金鑰清除失敗：\(keyDeleteErrorSummary)")
            }
            let message = "已鎖定本機簽章並保留撤銷紀錄，但" + details.joined(separator: "；")
            persistPendingRevoke(retainedRecord, reason: message)
            pairingState = .pendingRevoke(retainedRecord, reason: message)
            setStatusBanner(message, isError: true)
            return
        }

        guard profileGeneration == capturedGeneration else { return }
        clearPairingRecord()

        if let keyDeleteErrorSummary {
            // R3-F2: Remote revoke succeeded, but local key deletion failed — enter recoverable cleanup state.
            let remainingKeyId = keyStore.peekExistingKeyInfo()?.keyID
                ?? (try? stepUpKeyStore.peekExistingKeyInfo())?.keyID
                ?? retainedRecord.keyId
                ?? existingDeviceId
            let message = "遠端已撤銷，但本機金鑰清除失敗：\(keyDeleteErrorSummary)。請重試清除本機金鑰。"
            pairingState = .pendingLocalCleanup(keyId: remainingKeyId, reason: message)
            setStatusBanner(message, isError: true)
        } else {
            pairingState = .unpaired
            setStatusBanner(L10n.t("banner_unpaired", appLanguage), isError: false)
        }
    }

    private func deleteLocalDeviceAndStepUpKeys() -> [String] {
        var errors: [String] = []
        do {
            try keyStore.deleteKey()
        } catch {
            errors.append("裝置金鑰：\(error.localizedDescription)")
        }
        do {
            try stepUpKeyStore.deleteKey()
        } catch {
            errors.append("step-up 金鑰：\(error.localizedDescription)")
        }
        return errors
    }

    private func persistPairingRecord(_ record: PairingRecord) {
        userDefaults.set(record.deviceId, forKey: DefaultsKeys.pairedDeviceID)
        userDefaults.set(record.rpId, forKey: DefaultsKeys.pairedRPID)
        userDefaults.set(record.keyId, forKey: DefaultsKeys.pairedKeyID)
        userDefaults.set(record.pairedAt.timeIntervalSince1970, forKey: DefaultsKeys.pairedAt)
        userDefaults.removeObject(forKey: DefaultsKeys.pendingRevoke)
        userDefaults.removeObject(forKey: DefaultsKeys.pendingRevokeReason)
        userDefaults.removeObject(forKey: DefaultsKeys.repairKeyID)
    }

    private func persistPendingRevoke(_ record: PairingRecord, reason: String) {
        userDefaults.set(record.deviceId, forKey: DefaultsKeys.pairedDeviceID)
        userDefaults.set(record.rpId, forKey: DefaultsKeys.pairedRPID)
        userDefaults.set(record.keyId, forKey: DefaultsKeys.pairedKeyID)
        userDefaults.set(record.pairedAt.timeIntervalSince1970, forKey: DefaultsKeys.pairedAt)
        userDefaults.set(true, forKey: DefaultsKeys.pendingRevoke)
        userDefaults.set(reason, forKey: DefaultsKeys.pendingRevokeReason)
        userDefaults.removeObject(forKey: DefaultsKeys.repairKeyID)
    }

    private func persistedCursorState(for endpointRaw: String) -> PersistedCursorState? {
        let normalized = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty,
              let data = userDefaults.data(forKey: DefaultsKeys.cursorState),
              let state = try? JSONDecoder().decode(PersistedCursorState.self, from: data),
              state.endpoint == normalized else {
            return nil
        }
        return state
    }

    private func persistLiveCursorAdvance(
        endpoint endpointRaw: String,
        cursor: Int64
    ) {
        let normalized = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty, cursor > 0 else { return }
        let existing = persistedCursorState(for: normalized)
        guard cursor > (existing?.lastCursor ?? 0) else { return }
        let updated = PersistedCursorState(
            endpoint: normalized,
            lastCursor: cursor,
            lastInstanceId: existing?.lastInstanceId,
            syncEpoch: existing?.syncEpoch,
            lastSeenSeq: existing?.lastSeenSeq
        )
        if let data = try? JSONEncoder().encode(updated) {
            userDefaults.set(data, forKey: DefaultsKeys.cursorState)
        }
    }

    private func persistSnapshotCursorAndInstanceId(
        endpoint endpointRaw: String,
        cursor: Int64,
        instanceId: String?
    ) {
        let normalized = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty else { return }
        let existing = persistedCursorState(for: normalized)
        let normalizedCursor = max(0, cursor)
        let normalizedInstanceId = LiveFeedState.normalizeInstanceId(instanceId)
            ?? existing?.lastInstanceId
        let updated = PersistedCursorState(
            endpoint: normalized,
            lastCursor: normalizedCursor,
            lastInstanceId: normalizedInstanceId,
            syncEpoch: existing?.syncEpoch,
            lastSeenSeq: existing?.lastSeenSeq
        )
        if updated != existing,
           let data = try? JSONEncoder().encode(updated) {
            userDefaults.set(data, forKey: DefaultsKeys.cursorState)
        }
    }

    private func persistSyncCursor(
        endpoint endpointRaw: String,
        syncEpoch: String,
        lastSeenSeq: UInt64
    ) {
        let normalized = endpointRaw.trimmingCharacters(in: .whitespacesAndNewlines)
        let normalizedEpoch = syncEpoch.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalized.isEmpty, !normalizedEpoch.isEmpty else { return }
        let existing = persistedCursorState(for: normalized)
        let updated = PersistedCursorState(
            endpoint: normalized,
            lastCursor: max(existing?.lastCursor ?? 0, Int64(clamping: lastSeenSeq)),
            lastInstanceId: existing?.lastInstanceId,
            syncEpoch: normalizedEpoch,
            lastSeenSeq: lastSeenSeq
        )
        if updated != existing,
           let data = try? JSONEncoder().encode(updated) {
            userDefaults.set(data, forKey: DefaultsKeys.cursorState)
        }
    }

    private func clearPersistedCursorState() {
        userDefaults.removeObject(forKey: DefaultsKeys.cursorState)
    }

    private func clearPairingRecord() {
        profileGeneration &+= 1
        clearPendingOpenEvent()
        inFlightDecisionEventTokens.removeAll()
        disconnectEventFeed()
        clearPasskeyState()
        clearPersistedCursorState()
        liveFeedState.reset(
            endpoint: "",
            epoch: profileGeneration,
            initialCursor: 0,
            initialInstanceId: nil
        )
        events = []
        retainedExpiredCards = []
        selectedEventForDetail = nil
        userDefaults.removeObject(forKey: DefaultsKeys.pairedDeviceID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedRPID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedKeyID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedAt)
        userDefaults.removeObject(forKey: DefaultsKeys.pendingRevoke)
        userDefaults.removeObject(forKey: DefaultsKeys.pendingRevokeReason)
        userDefaults.removeObject(forKey: DefaultsKeys.repairKeyID)
    }

    #if DEBUG && targetEnvironment(simulator)
    /// Explicit UI-test-only card fixture seeded strictly when `--uitest-seed-cards` is passed
    /// on the iOS Simulator (never compiled into Release or device builds; `#539`).
    private static func uiTestSeedEvents() -> [GateEvent] {
        [
            GateEvent(
                id: "evt_proto_1730",
                caller: "ttmuse",
                target: "openab",
                action: "開 issue",
                title: "P1 storage 營運改善計劃",
                reason: "記錄容量盤點與改善方向（此為去識別化範例，不含真實主機/磁碟/IP 細節）。",
                bodyRef: "stub://events/evt_proto_1730/body",
                scan: .init(hits: [
                    "node_name": 2,
                    "internal_path": 1,
                    "infra_ip_placeholder": 1
                ], escalated: false),
                risk: .orange,
                expiry: Date().addingTimeInterval(3600),
                visibility: "public",
                source: .localSimulated
            ),
            GateEvent(
                id: "evt_proto_1731",
                caller: "agent-runner",
                target: "openab-sentinel",
                action: "開 PR",
                title: "新增測試憑證範例設定（紅色鎖定）",
                reason: "偵測到疑似憑證特徵，禁止直接滑動或點擊核准，須先檢視詳情。",
                bodyRef: "stub://events/evt_proto_1731/body",
                scan: .init(hits: [
                    "credential_pattern": 1
                ], escalated: true),
                risk: .red,
                expiry: Date().addingTimeInterval(1800),
                source: .localSimulated
            ),
            GateEvent(
                id: "evt_proto_1732",
                caller: "ttmuse",
                target: "openab",
                action: "編輯 issue",
                title: "更新每週例行檢查清單",
                reason: "例行文件整理，未偵測到任何敏感項目。",
                bodyRef: "stub://events/evt_proto_1732/body",
                scan: .init(),
                risk: .none,
                expiry: Date().addingTimeInterval(5400),
                source: .localSimulated
            )
        ]
    }
    #endif

    static func samplePrimaryEvent() -> GateEvent {
        GateEvent(
            id: "evt_proto_1730",
            caller: "ttmuse",
            target: "openab",
            action: "開 issue",
            title: "P1 storage 營運改善計劃",
            reason: "記錄容量盤點與改善方向（此為去識別化範例，不含真實主機/磁碟/IP 細節）。",
            bodyRef: "stub://events/evt_proto_1730/body",
            scan: .init(hits: [
                "node_name": 2,
                "internal_path": 1,
                "infra_ip_placeholder": 1
            ], escalated: false),
            risk: .orange,
            expiry: Date().addingTimeInterval(3600),
            visibility: "public"
        )
    }

    func simulateIncomingGateEvent() {
        guard !isDemoMode else { return }
        simulatedCounter += 1
        let isRed = simulatedCounter % 3 == 0
        let newEvent = GateEvent(
            id: String(format: "evt_sim_%03d", simulatedCounter),
            caller: isRed ? "agent-runner" : "ttmuse",
            target: isRed ? "openab-sentinel" : "openab",
            action: isRed ? "開 PR" : "編輯 issue",
            title: isRed ? "新增測試憑證範例設定（模擬紅色鎖定）" : "更新營運檢查清單（模擬事件 #\(simulatedCounter)）",
            reason: isRed
                ? "模擬偵測到疑似 credential pattern，卡片自動鎖定「准」按鈕。"
                : "透過選單「模擬事件」注入，未連線至任何線上 Sentinel。",
            bodyRef: "stub://events/sim_\(simulatedCounter)/body",
            scan: isRed
                ? .init(hits: ["credential_pattern": 1], escalated: true)
                : .init(hits: ["node_name": 1], escalated: false),
            risk: isRed ? .red : .orange,
            expiry: Date().addingTimeInterval(1800),
            source: .localSimulated
        )
        events.insert(newEvent, at: 0)
        setStatusBanner(L10n.f("banner_simulated_event", appLanguage, newEvent.id), isError: false)
    }

    func registerPasskey() async {
        guard let deviceId = activePairedDeviceId else {
            let msg = PasskeyError.notPaired.localizedDescription(for: appLanguage)
            passkeyState = .failed(msg)
            setStatusBanner(msg, isError: true)
            return
        }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let msg = PasskeyError.invalidEndpoint(L10n.t("passkey_endpoint_required", appLanguage)).localizedDescription(for: appLanguage)
            passkeyState = .failed(msg)
            setStatusBanner(msg, isError: true)
            return
        }
        do {
            let record = try await passkeyClient.registerPasskey(endpoint: trimmed, deviceId: deviceId)
            passkeyState = .ready(credentialId: record.credentialId)
            identityStatus.ownerPresencePasskeyEnrolled = true
            setStatusBanner(L10n.t("passkey_registered", appLanguage), isError: false)
        } catch let error as PasskeyError {
            handlePasskeyError(error)
        } catch {
            let msg = error.localizedDescription
            passkeyState = .failed(msg)
            setStatusBanner(L10n.f("passkey_register_failed", appLanguage, msg), isError: true)
        }
    }

    func authenticateWithPasskey() async {
        guard let deviceId = activePairedDeviceId else {
            let msg = PasskeyError.notPaired.localizedDescription(for: appLanguage)
            passkeyState = .failed(msg)
            setStatusBanner(msg, isError: true)
            return
        }
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            let msg = PasskeyError.invalidEndpoint(L10n.t("passkey_endpoint_required", appLanguage)).localizedDescription(for: appLanguage)
            passkeyState = .failed(msg)
            setStatusBanner(msg, isError: true)
            return
        }
        do {
            let session = try await passkeyClient.authenticatePasskey(endpoint: trimmed, deviceId: deviceId)
            passkeySession = session
            let expiry = session.expiryDate ?? Date().addingTimeInterval(TimeInterval(session.ttlSecs))
            passkeyState = .authenticated(expiresAt: expiry)
            identityStatus.ownerPresencePasskeyEnrolled = true
            lastAuthMethod = "Passkey + Face ID"
            isAuthenticated = true
            bootstrapForegroundFeedIfNeeded()
            setStatusBanner(L10n.t("passkey_auth_success", appLanguage), isError: false)
        } catch let error as PasskeyError {
            handlePasskeyError(error)
        } catch {
            let msg = error.localizedDescription
            passkeyState = .failed(msg)
            setStatusBanner(L10n.f("passkey_auth_failed", appLanguage, msg), isError: true)
        }
    }

    func handleFeedSessionExpired() {
        disconnectEventFeed()
        passkeySessionStore.clearSession()
        passkeySession = nil
        passkeyState = .expired
        isAuthenticated = false
        setStatusBanner(PasskeyError.sessionExpired.localizedDescription(for: appLanguage), isError: true)
    }

    func handlePairingRejected(detail: String) {
        disconnectEventFeed()
        let preservedKeyId = keyStore.peekExistingKeyInfo()?.keyID
        // Clear stale pairing credentials while preserving `endpoint` and the local hardware key
        // so the user can immediately re-pair non-destructively with one tap.
        clearPairingRecord()
        if let preservedKeyId {
            userDefaults.set(preservedKeyId, forKey: DefaultsKeys.repairKeyID)
        }
        passkeySessionStore.clearSession()
        passkeySession = nil
        if let localSigning = signingService as? LocalAuthSigningService {
            signingService = localSigning.withPairing(
                deviceId: LocalAuthSigningService.unpairedDeviceID,
                rpId: LocalAuthSigningService.defaultRPID,
                expectedKeyId: nil
            )
        }
        identityStatus.deviceLayerEnrolledKey = false
        identityStatus.deviceLayerTailnetConnected = false
        pairingState = .unpaired
        isAuthenticated = false
        wsDisconnectDetail = detail
        setStatusBanner("配對已失效（HTTP 403），請點擊「重新配對」。", isError: true)
    }

    func handlePasskeyCredentialLost(_ reason: String) {
        disconnectEventFeed()
        passkeySessionStore.clearSession()
        passkeySessionStore.clearCredentialId()
        passkeySession = nil
        identityStatus.ownerPresencePasskeyEnrolled = false
        passkeyState = .credentialLost(reason)
        isAuthenticated = false
        setStatusBanner(PasskeyError.credentialLost(reason).localizedDescription(for: appLanguage), isError: true)
    }

    func clearPasskeyState() {
        disconnectEventFeed()
        passkeySessionStore.clearSession()
        passkeySessionStore.clearCredentialId()
        passkeySession = nil
        passkeyState = .notRegistered
        identityStatus.ownerPresencePasskeyEnrolled = false
    }

    private func handlePasskeyError(_ error: PasskeyError) {
        switch error {
        case .credentialLost(let reason):
            handlePasskeyCredentialLost(reason)
        case .sessionExpired:
            handleFeedSessionExpired()
        default:
            let msg = error.localizedDescription(for: appLanguage)
            passkeyState = .failed(msg)
            setStatusBanner(msg, isError: true)
        }
    }

    func authenticateWithFaceID() async {
        do {
            let label = try await signingService.authenticateOwnerPresence(
                reason: "Verify owner presence to unlock Sentinel prototype"
            )
            lastAuthMethod = label
            isAuthenticated = true
            setStatusBanner(L10n.f("banner_auth_success", appLanguage, label), isError: false)
            bootstrapForegroundFeedIfNeeded()
        } catch {
            setStatusBanner(L10n.f("banner_auth_failed", appLanguage, error.localizedDescription), isError: true)
        }
    }

    func signDecision(request: SignDecisionRequest) async {
        // Prevent duplicate concurrent submissions for the same eventId.
        guard inFlightDecisionEventTokens[request.eventId] == nil else { return }

        let capturedGeneration = profileGeneration
        let capturedDemoMode = isDemoMode
        let capturedSigner = activeSigningService
        let capturedQueue = activeDecisionQueue
        let capturedGateClient = gateClient
        let capturedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)

        // Authoritative check (#220, B11 R2-F1): an event must be present in the current pending
        // deck (`events`), not tombstoned as expired, and unexpired. Never fall back to a stale
        // `selectedEventForDetail` copy.
        if isEventKnownExpired(id: request.eventId) {
            discardExpiredEvent(eventId: request.eventId)
            return
        }
        guard let initialEvent = events.first(where: { $0.id == request.eventId }) else {
            discardRemotelyClosedEvent(eventId: request.eventId, showBanner: true)
            return
        }
        if initialEvent.isExpired(at: nowProvider()) {
            discardExpiredEvent(eventId: request.eventId)
            return
        }
        if !capturedDemoMode, !initialEvent.isLocalSimulated, capturedEndpoint.isEmpty {
            cardRenderRevision &+= 1
            setStatusBanner(L10n.t("banner_submit_endpoint_missing", appLanguage), isError: true)
            return
        }

        decisionSubmissionSeq &+= 1
        let submissionToken = decisionSubmissionSeq
        inFlightDecisionEventTokens[request.eventId] = submissionToken
        defer {
            if inFlightDecisionEventTokens[request.eventId] == submissionToken {
                inFlightDecisionEventTokens.removeValue(forKey: request.eventId)
            }
        }

        let eventRisk = initialEvent.risk
        // Owner rule (openabdev/openab-sentinel#130): Face ID policy only governs approve; deny never runs Face ID.
        let requiresFaceID = (request.decision == .approve) && faceIDPolicy.requiresFaceID(for: eventRisk)

        let signed: SignedDecision
        do {
            signed = try await capturedSigner.signDecision(
                eventId: request.eventId,
                decision: request.decision,
                requireOwnerPresence: requiresFaceID
            )
        } catch {
            guard profileGeneration == capturedGeneration else { return }
            handleDecisionSubmissionError(error, eventId: request.eventId, isDeliveryPhase: false)
            return
        }

        guard profileGeneration == capturedGeneration else { return }
        if !capturedDemoMode, endpoint.trimmingCharacters(in: .whitespacesAndNewlines) != capturedEndpoint {
            return
        }
        // Fresh post-await authoritative check so a card retired/omitted by a snapshot or
        // expired during signing is never submitted or recorded in history (#220, B11 R2-F1).
        if isEventKnownExpired(id: request.eventId) {
            discardExpiredEvent(eventId: request.eventId)
            return
        }
        guard let latestEvent = events.first(where: { $0.id == request.eventId }) else {
            discardRemotelyClosedEvent(eventId: request.eventId, showBanner: true)
            return
        }
        if latestEvent.isExpired(at: nowProvider()) {
            discardExpiredEvent(eventId: request.eventId)
            return
        }

        let decisionLabel = request.decision == .approve
            ? L10n.t("decision_approve_short", appLanguage)
            : L10n.t("decision_deny_short", appLanguage)

        if capturedDemoMode || latestEvent.isLocalSimulated {
            // Demo Mode and locally simulated events (#414) are strictly local-only and never invoke network delivery.
            do {
                try capturedQueue.enqueue(signed)
            } catch {
                handleDecisionSubmissionError(error, eventId: request.eventId, isDeliveryPhase: false)
                return
            }
            decisionHistory.insert(signed, at: 0)
            events.removeAll { $0.id == request.eventId }
            if selectedEventForDetail?.id == request.eventId {
                selectedEventForDetail = nil
            }
            ensureExpiryTicker()
            setStatusBanner(
                L10n.f("banner_decision_recorded", appLanguage, decisionLabel, request.eventId, signed.authMethodLabel, signed.keySource.displayLabel),
                isError: false
            )
            return
        }

        // Live Mode: deliver signed decision to POST /api/v1/decisions and only dismiss the card
        // after server acceptance (#380).
        do {
            _ = try await capturedGateClient.submitDecision(signed.wireRequest, endpointRaw: capturedEndpoint)
        } catch {
            guard profileGeneration == capturedGeneration,
                  endpoint.trimmingCharacters(in: .whitespacesAndNewlines) == capturedEndpoint else {
                return
            }
            handleDecisionSubmissionError(error, eventId: request.eventId, isDeliveryPhase: true)
            return
        }

        guard profileGeneration == capturedGeneration,
              endpoint.trimmingCharacters(in: .whitespacesAndNewlines) == capturedEndpoint else {
            return
        }
        // Best-effort local audit history persistence after server acceptance.
        try? capturedQueue.enqueue(signed)
        decisionHistory.insert(signed, at: 0)
        liveFeedState.removeEvent(eventId: request.eventId)
        events.removeAll { $0.id == request.eventId }
        if selectedEventForDetail?.id == request.eventId {
            selectedEventForDetail = nil
        }
        ensureExpiryTicker()
        setStatusBanner(
            L10n.f("banner_decision_submitted", appLanguage, decisionLabel, request.eventId, signed.authMethodLabel, signed.keySource.displayLabel),
            isError: false
        )
    }

    /// Locally transitions an expired card to the inert grey `"已過期"` retained list without
    /// recording a deny decision or hitting the network (#304).
    func discardExpiredEvent(eventId: String, showBanner: Bool = true) {
        let effectiveNow = nowProvider()
        let fallback = events.first(where: { $0.id == eventId })
        expiredEventIds.insert(eventId)
        if !isDemoMode {
            liveFeedState.discardExpiredEvent(eventId: eventId, fallbackEvent: fallback, now: effectiveNow)
            retainedExpiredCards = liveFeedState.retainedExpiredCards
        } else if let fallback {
            retainExpiredCard(fallback, now: effectiveNow)
        } else {
            pruneRetainedExpiredCards(now: effectiveNow)
        }
        events.removeAll { $0.id == eventId }
        cardRenderRevision &+= 1
        ensureExpiryTicker()
        if showBanner {
            setStatusBanner(L10n.t("detail_expired_banner", appLanguage), isError: true)
        }
    }

    /// Locally discards a card whose decision returned `409 already_resolved` (#411) or
    /// `404 event_not_found` (#414) so it disappears immediately without a blocking error
    /// banner and won't resurface from stale frames.
    private func discardRemotelyClosedEvent(eventId: String, showBanner: Bool = false) {
        liveFeedState.removeEvent(eventId: eventId)
        events.removeAll { $0.id == eventId }
        if selectedEventForDetail?.id == eventId {
            selectedEventForDetail = nil
        }
        cardRenderRevision &+= 1
        ensureExpiryTicker()
        if showBanner {
            setStatusBanner(L10n.t("detail_removed_remotely_banner", appLanguage), isError: false)
        } else if statusBannerIsError {
            dismissStatusBanner()
        }
    }

    /// Handles errors thrown during decision signing or submission.
    /// When the server responds `410` / `event_expired`, retires the card locally to an inert grey
    /// `"已過期"` card and displays the explicit expired message instead of a generic failure banner (#220, #304).
    /// When the server responds `409` / `already_resolved` (#411) or `404` / `event_not_found` (#414),
    /// discards the card locally without a blocking error banner.
    func handleDecisionSubmissionError(_ error: Error, eventId: String, isDeliveryPhase: Bool = false) {
        if let pairingError = error as? PairingError {
            if pairingError.isEventExpiredError {
                discardExpiredEvent(eventId: eventId, showBanner: true)
                return
            }
            if pairingError.isAlreadyResolvedError || pairingError.isEventNotFoundError {
                discardRemotelyClosedEvent(eventId: eventId)
                return
            }
            if case .httpError(let statusCode, let code, let message) = pairingError {
                cardRenderRevision &+= 1
                switch statusCode {
                case 401:
                    handleFeedSessionExpired()
                case 409:
                    setStatusBanner(L10n.t("banner_submit_conflict", appLanguage), isError: true)
                case 404:
                    setStatusBanner(L10n.t("banner_submit_not_found", appLanguage), isError: true)
                default:
                    let detail = (code?.isEmpty == false) ? "\(code!) \(message)" : message
                    setStatusBanner(L10n.f("banner_submit_http_error", appLanguage, statusCode, detail), isError: true)
                }
                return
            }
        }
        cardRenderRevision &+= 1
        let key = isDeliveryPhase ? "banner_submit_failed" : "banner_sign_failed"
        setStatusBanner(L10n.f(key, appLanguage, error.localizedDescription), isError: true)
    }

    /// Proactively transitions any expired hold cards from `liveFeedState` and `events` into the
    /// inert grey `"已過期"` retained list (#304), and prunes retained cards past 24h / 20-card cap.
    /// Never writes a deny record to `decisionHistory`.
    @discardableResult
    func pruneExpiredEvents(now: Date? = nil) -> [GateEvent] {
        let effectiveNow = now ?? nowProvider()
        var pruned: [GateEvent] = []
        if !isDemoMode {
            pruned.append(contentsOf: liveFeedState.pruneExpired(now: effectiveNow))
        }
        let expiredInDeck = events.filter { $0.isExpired(at: effectiveNow) }
        if !expiredInDeck.isEmpty {
            let expiredIds = Set(expiredInDeck.map(\.id))
            expiredEventIds.formUnion(expiredIds)
            for evt in expiredInDeck {
                if !isDemoMode {
                    liveFeedState.discardExpiredEvent(eventId: evt.id, fallbackEvent: evt, now: effectiveNow)
                } else {
                    retainExpiredCard(evt, now: effectiveNow)
                }
            }
            events.removeAll { expiredIds.contains($0.id) }
            let existingIds = Set(pruned.map(\.id))
            pruned.append(contentsOf: expiredInDeck.filter { !existingIds.contains($0.id) })
            cardRenderRevision &+= 1
        }
        if !isDemoMode {
            _ = liveFeedState.pruneRetainedExpired(now: effectiveNow)
            let updatedRetained = liveFeedState.retainedExpiredCards
            if updatedRetained != retainedExpiredCards {
                retainedExpiredCards = updatedRetained
                cardRenderRevision &+= 1
            }
        } else {
            _ = pruneRetainedExpiredCards(now: effectiveNow)
        }
        expiredEventIds.formUnion(pruned.map(\.id))
        ensureExpiryTicker()
        return pruned
    }

    func ensureExpiryTicker() {
        guard !events.isEmpty || !retainedExpiredCards.isEmpty else {
            expiryTickerTask?.cancel()
            expiryTickerTask = nil
            return
        }
        guard expiryTickerTask == nil else { return }
        expiryTickerTask = Task { @MainActor [weak self] in
            while let self, !Task.isCancelled, (!self.events.isEmpty || !self.retainedExpiredCards.isEmpty) {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled else { break }
                _ = self.pruneExpiredEvents()
            }
            self?.expiryTickerTask = nil
        }
    }

    private func stopExpiryTicker() {
        expiryTickerTask?.cancel()
        expiryTickerTask = nil
    }

    /// Requests APNs permission and registration without blocking or failing foreground usage.
    /// Deferred until the device is paired so fresh unpaired launches do not prompt prematurely.
    func registerForPushIfNeeded() async {
        guard !isDemoMode, activePairedDeviceId != nil else { return }
        _ = await apnsService.registerForRemoteNotifications()
        apnsRegistrationState = apnsService.registrationState
        await syncAPNsTokenIfAvailable()
    }

    /// Uploads the registered APNs device token to the paired daemon if configured.
    func syncAPNsTokenIfAvailable() async {
        guard !isDemoMode,
              let deviceId = activePairedDeviceId else { return }
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty else { return }
        let activeToken = apnsService.currentTokenHex?.trimmingCharacters(in: .whitespacesAndNewlines)
        let target: APNsSyncTarget? = (activeToken?.isEmpty == false)
            ? APNsSyncTarget(endpoint: trimmedEndpoint, deviceId: deviceId, tokenHex: activeToken!)
            : nil
        if let target {
            apnsSyncInFlightTarget = target
        }
        defer {
            if let target, apnsSyncInFlightTarget == target {
                apnsSyncInFlightTarget = nil
            }
        }
        await apnsService.syncToken(endpointRaw: trimmedEndpoint, deviceId: deviceId)
        apnsRegistrationState = apnsService.registrationState
        apnsTokenSyncState = apnsService.tokenSyncState
        apnsLastSyncRecord = apnsService.lastSyncRecord
        apnsLastSyncFailure = apnsService.lastSyncFailure
    }

    /// Handles SwiftUI `ScenePhase` transitions aligned with Android foreground/background rules.
    /// iOS suspends background WebSockets, so WS is foreground-only and APNs handles background wake.
    func handleScenePhaseChanged(_ phase: ScenePhase) {
        switch phase {
        case .active:
            isAppInForeground = true
            _ = pruneExpiredEvents()
            ensureExpiryTicker()
            handleSceneDidBecomeActive()
        case .background:
            isAppInForeground = false
            stopExpiryTicker()
            disconnectEventFeed()
        case .inactive:
            isAppInForeground = false
        @unknown default:
            break
        }
    }

    /// Foreground entry point: reconciles pending events via full `status=pending` snapshot
    /// and maintains the foreground WebSocket regardless of `connectionMode`.
    func handleSceneDidBecomeActive() {
        bootstrapForegroundFeedIfNeeded()
    }

    /// Idempotent foreground bootstrap invoked on `.active`, `exitDemoMode()`, `pairDevice()`,
    /// and `authenticateWithFaceID()` so WS + snapshot resync come up consistently.
    func bootstrapForegroundFeedIfNeeded() {
        guard !isDemoMode else { return }
        connectEventFeedIfNeeded()
        Task { @MainActor [weak self] in
            await self?.refreshPendingEvents()
            await self?.refreshAutopilotStatusSilently()
        }
    }

    /// Connects the dedicated foreground WebSocket feed when paired and not in Demo Mode,
    /// regardless of `connectionMode` (APNs handles background wakeups; foreground WS
    /// delivers real-time state transitions including Autopilot auto-approvals).
    private var isPasskeyBlockedForFeed: Bool {
        switch passkeyState {
        case .expired, .credentialLost:
            return true
        default:
            return false
        }
    }

    func connectEventFeedIfNeeded(resyncOnOpen: Bool = false) {
        guard !isDemoMode,
              activePairedDeviceId != nil,
              !isPasskeyBlockedForFeed else {
            return
        }
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty else { return }

        let bearerToken = passkeySession?.sessionToken
        startNetworkPathMonitorIfNeeded()
        if let existing = eventSocket, eventSocketEndpoint == trimmedEndpoint, !wsReconnectExhausted {
            if !wsConnected {
                wsConnecting = true
            }
            existing.updateBearerToken(bearerToken, reconnect: true)
            return
        }

        if eventSocket != nil {
            disconnectEventFeed(stopMonitor: false)
        }
        let capturedGeneration = profileGeneration
        if liveFeedState.activeEndpoint != trimmedEndpoint || liveFeedState.activeEpoch != capturedGeneration {
            let persisted = persistedCursorState(for: trimmedEndpoint)
            liveFeedState.reset(
                endpoint: trimmedEndpoint,
                epoch: capturedGeneration,
                initialCursor: persisted?.lastCursor ?? 0,
                initialInstanceId: persisted?.lastInstanceId,
                initialSyncEpoch: persisted?.syncEpoch,
                initialLastSeenSeq: persisted?.lastSeenSeq ?? 0
            )
            newCardTracker.reset()
            retainedExpiredCards = []
        }

        let feedState = liveFeedState
        weak var weakSocket: EventFeedSocket?
        let shouldForceInitialSnapshot = liveFeedState.needsColdStartSnapshot && liveFeedState.currentEvents.isEmpty
        let socket = EventFeedSocket(
            feedTransport: wsTransportFactory(),
            baseUrl: trimmedEndpoint,
            bearerToken: bearerToken,
            initialCursor: liveFeedState.highestCursor,
            useSyncProtocol: true,
            initialForceSnapshot: shouldForceInitialSnapshot,
            helloProvider: { feedState.syncCursorSnapshot.helloMessage },
            locale: appLanguage.rawValue,
            onEvent: { _ in },
            onEventWithGeneration: { [weak self] event, socketGen in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          let activeSocket = self.eventSocket,
                          activeSocket === createdSocket,
                          activeSocket.isCurrentGeneration(socketGen) else {
                        return
                    }
                    self.mergeLiveEvents([event], endpoint: trimmedEndpoint, epoch: capturedGeneration)
                }
            },
            onSyncMessage: { [weak self] message, socketGen in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          let activeSocket = self.eventSocket,
                          activeSocket === createdSocket,
                          activeSocket.isCurrentGeneration(socketGen) else {
                        return
                    }
                    self.handleSyncMessage(
                        message,
                        endpoint: trimmedEndpoint,
                        epoch: capturedGeneration,
                        socket: activeSocket
                    )
                }
            },
            onResyncRequested: { [weak self] _ in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    await self.refreshPendingEvents()
                }
            },
            onStateChange: { [weak self] connected in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    self.wsConnected = connected
                    if connected {
                        self.wsConnecting = false
                        self.wsHasConnectedInSession = true
                        self.wsReconnectExhausted = false
                        self.wsLastConnectedAt = Date()
                        self.wsDisconnectDetail = nil
                    } else {
                        self.wsConnecting = !self.wsReconnectExhausted
                    }
                }
            },
            onDisconnectDetail: { [weak self] detail in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    self.wsDisconnectDetail = detail
                }
            },
            onSessionExpired: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    self.handleFeedSessionExpired()
                }
            },
            onPairingRejected: { [weak self] _, detail in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    self.handlePairingRejected(detail: detail)
                }
            },
            onReconnectExhausted: { [weak self] in
                Task { @MainActor [weak self] in
                    guard let self,
                          !self.isDemoMode,
                          self.profileGeneration == capturedGeneration,
                          let createdSocket = weakSocket,
                          self.eventSocket === createdSocket else {
                        return
                    }
                    self.wsConnected = false
                    self.wsConnecting = false
                    self.wsReconnectExhausted = true
                }
            }
        )
        weakSocket = socket
        eventSocket = socket
        eventSocketEndpoint = trimmedEndpoint
        wsConnecting = true
        wsReconnectExhausted = false
        socket.connect(resyncOnOpen: resyncOnOpen)
    }

    func disconnectEventFeed(stopMonitor: Bool = true) {
        if stopMonitor {
            stopNetworkPathMonitor()
        }
        eventSocket?.disconnect()
        eventSocket = nil
        eventSocketEndpoint = nil
        wsConnected = false
        wsConnecting = false
        wsHasConnectedInSession = false
        wsReconnectExhausted = false
        wsLastConnectedAt = nil
        wsDisconnectDetail = nil
    }

    private final class NetworkPathEventSequenceCounter: @unchecked Sendable {
        private let lock = NSLock()
        private var current: UInt64 = 0

        func next() -> UInt64 {
            lock.lock()
            defer { lock.unlock() }
            current &+= 1
            return current
        }
    }

    private func startNetworkPathMonitorIfNeeded() {
        guard !isNetworkPathMonitorActive,
              !isDemoMode,
              activePairedDeviceId != nil,
              !isPasskeyBlockedForFeed else {
            return
        }
        isNetworkPathMonitorActive = true
        networkPathMonitorGeneration &+= 1
        lastAppliedNetworkPathEventSequence = 0
        let capturedGeneration = networkPathMonitorGeneration
        let sequenceCounter = NetworkPathEventSequenceCounter()
        networkPathMonitor.start(
            onPathSatisfied: { [weak self] in
                let seq = sequenceCounter.next()
                Task { @MainActor [weak self] in
                    self?.handleNetworkPathSatisfied(
                        monitorGeneration: capturedGeneration,
                        eventSequence: seq
                    )
                }
            },
            onPathUnsatisfied: { [weak self] in
                let seq = sequenceCounter.next()
                Task { @MainActor [weak self] in
                    self?.handleNetworkPathUnsatisfied(
                        monitorGeneration: capturedGeneration,
                        eventSequence: seq
                    )
                }
            }
        )
    }

    private func stopNetworkPathMonitor() {
        networkPathMonitorGeneration &+= 1
        guard isNetworkPathMonitorActive else { return }
        isNetworkPathMonitorActive = false
        networkPathMonitor.cancel()
    }

    /// Invoked when `NWPathMonitor` transitions out of `.satisfied` (e.g., airplane mode).
    /// Immediately marks the feed disconnected and retires the active socket handle without
    /// waiting for TCP timeouts, while preserving the 45s low-frequency fallback and keeping
    /// the monitor active so a missed or subsequent `.satisfied` transition cleanly recovers.
    func handleNetworkPathUnsatisfied(
        monitorGeneration: UInt64? = nil,
        eventSequence: UInt64? = nil
    ) {
        guard isNetworkPathMonitorActive else { return }
        if let monitorGeneration, monitorGeneration != networkPathMonitorGeneration {
            return
        }
        if let eventSequence {
            guard eventSequence > lastAppliedNetworkPathEventSequence else { return }
            lastAppliedNetworkPathEventSequence = eventSequence
        }
        guard !isDemoMode,
              activePairedDeviceId != nil,
              !isPasskeyBlockedForFeed else {
            return
        }

        eventSocket?.suspendForNetworkLoss()
        wsConnected = false
        wsConnecting = false
        wsReconnectExhausted = false
        wsDisconnectDetail = "Network unavailable"
    }

    /// Invoked when `NWPathMonitor` transitions into `.satisfied`.
    /// Resets the reconnect budget and triggers an immediate reconnect when the
    /// foreground WebSocket is disconnected or exhausted.
    func handleNetworkPathSatisfied(
        monitorGeneration: UInt64? = nil,
        eventSequence: UInt64? = nil
    ) {
        guard isNetworkPathMonitorActive else { return }
        if let monitorGeneration, monitorGeneration != networkPathMonitorGeneration {
            return
        }
        if let eventSequence {
            guard eventSequence > lastAppliedNetworkPathEventSequence else { return }
            lastAppliedNetworkPathEventSequence = eventSequence
        }
        guard !isDemoMode,
              activePairedDeviceId != nil,
              !isPasskeyBlockedForFeed,
              !wsConnected else {
            return
        }
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty else { return }

        guard let existing = eventSocket, eventSocketEndpoint == trimmedEndpoint else {
            connectEventFeedIfNeeded(resyncOnOpen: true)
            return
        }
        wsReconnectExhausted = false
        wsConnecting = true
        existing.resetReconnectBudgetAndReconnect()
    }

    deinit {
        networkPathMonitor.cancel()
    }

    func handleSyncMessage(
        _ message: ServerSyncMessage,
        endpoint: String,
        epoch: UInt64,
        socket: EventFeedSocket?
    ) {
        guard !isDemoMode, epoch == profileGeneration else { return }
        if liveFeedState.activeEndpoint != endpoint || liveFeedState.activeEpoch != epoch {
            let persisted = persistedCursorState(for: endpoint)
            liveFeedState.reset(
                endpoint: endpoint,
                epoch: epoch,
                initialCursor: persisted?.lastCursor ?? 0,
                initialInstanceId: persisted?.lastInstanceId,
                initialSyncEpoch: persisted?.syncEpoch,
                initialLastSeenSeq: persisted?.lastSeenSeq ?? 0
            )
            newCardTracker.reset()
            retainedExpiredCards = []
        }
        let now = nowProvider()
        var acceptedPending: [GateEvent] = []
        let result = liveFeedState.applySyncMessage(
            endpoint: endpoint,
            epoch: epoch,
            isDemoMode: isDemoMode,
            message: message,
            now: now,
            onCursorPersisted: { [weak self] syncEpoch, lastSeenSeq in
                self?.persistSyncCursor(
                    endpoint: endpoint,
                    syncEpoch: syncEpoch,
                    lastSeenSeq: lastSeenSeq
                )
            },
            onAck: { seq in
                socket?.sendSyncMessage(.ack(seq: seq))
            },
            onAcceptedPending: { acceptedPending = $0 }
        )
        switch result {
        case .snapshotApplied:
            socket?.confirmSnapshotReceived()
            events = liveFeedState.currentEvents
            syncRetainedExpiredFromLiveFeed()
            reconcileSelectedEventForDetail(removedNotice: true)
            ensureExpiryTicker()
            let newlyArrived = newCardTracker.reconcileWakeupSnapshot(events, now: now)
            triggerNewCardHapticsIfNeeded(for: newlyArrived)
        case .eventApplied:
            socket?.recordSyncProgress()
            events = liveFeedState.currentEvents
            syncRetainedExpiredFromLiveFeed()
            reconcileSelectedEventForDetail(removedNotice: false)
            ensureExpiryTicker()
            if !acceptedPending.isEmpty {
                let newlyArrived = newCardTracker.onLiveEvents(acceptedPending, now: now)
                triggerNewCardHapticsIfNeeded(for: newlyArrived)
            }
        case .duplicateIgnored, .replayComplete, .ignoredInactive:
            break
        case .resyncRequired(let reason, let forceSnapshot):
            syncResyncCount += 1
            let diagnostic = SyncResyncDiagnostic(
                reason: reason,
                forceSnapshot: forceSnapshot,
                timestamp: now,
                count: syncResyncCount
            )
            lastSyncResync = diagnostic
            Self.logger.warning(
                "Sync resync required (count=\(diagnostic.count), forceSnapshot=\(forceSnapshot)): \(reason.description, privacy: .public)"
            )
            socket?.requestSyncResync(forceSnapshot: forceSnapshot)
        }
    }

    func mergeLiveEvents(_ incoming: [GateEvent], endpoint: String, epoch: UInt64) {
        guard !isDemoMode, epoch == profileGeneration else { return }
        if liveFeedState.activeEndpoint != endpoint || liveFeedState.activeEpoch != epoch {
            let persisted = persistedCursorState(for: endpoint)
            liveFeedState.reset(
                endpoint: endpoint,
                epoch: epoch,
                initialCursor: persisted?.lastCursor ?? 0,
                initialInstanceId: persisted?.lastInstanceId,
                initialSyncEpoch: persisted?.syncEpoch,
                initialLastSeenSeq: persisted?.lastSeenSeq ?? 0
            )
            newCardTracker.reset()
            retainedExpiredCards = []
        }
        let now = nowProvider()
        var acceptedPending: [GateEvent] = []
        let accepted = liveFeedState.mergeEventsIfActive(
            endpoint: endpoint,
            epoch: epoch,
            isDemoMode: isDemoMode,
            incoming: incoming,
            now: now,
            onCursorAdvanced: { [weak self] cursor in
                self?.persistLiveCursorAdvance(
                    endpoint: endpoint,
                    cursor: cursor
                )
            },
            onAcceptedPending: { acceptedPending = $0 }
        )
        if accepted {
            events = liveFeedState.currentEvents
            eventSocket?.setCursor(liveFeedState.highestCursor)
            syncRetainedExpiredFromLiveFeed()
            reconcileSelectedEventForDetail(removedNotice: false)
            ensureExpiryTicker()
            let newlyArrived = newCardTracker.onLiveEvents(acceptedPending, now: now)
            triggerNewCardHapticsIfNeeded(for: newlyArrived)
        }
    }

    /// Single pending-events catch-up path shared by foreground refresh, WS resync,
    /// and silent APNs wake-up. Uses full `status=pending` snapshot reconcile matching
    /// Android PR #190 (ghost pruning, E13 non-resurrection, post-snapshot live WS
    /// preservation, and daemon cursor reset with WS reconnect).
    private struct PendingEventsRefreshOutcome {
        let fetchResult: UIBackgroundFetchResult
        let snapshotApplied: Bool
    }

    @discardableResult
    func refreshPendingEvents(scheduleWakeupNotifications: Bool = false) async -> UIBackgroundFetchResult {
        await refreshPendingEventsDetailed(scheduleWakeupNotifications: scheduleWakeupNotifications).fetchResult
    }

    private func refreshPendingEventsDetailed(
        scheduleWakeupNotifications: Bool = false
    ) async -> PendingEventsRefreshOutcome {
        guard !isDemoMode else {
            return PendingEventsRefreshOutcome(fetchResult: .noData, snapshotApplied: false)
        }
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedEndpoint.isEmpty else {
            return PendingEventsRefreshOutcome(fetchResult: .noData, snapshotApplied: false)
        }

        let capturedGeneration = profileGeneration
        if liveFeedState.activeEndpoint != trimmedEndpoint || liveFeedState.activeEpoch != capturedGeneration {
            let persisted = persistedCursorState(for: trimmedEndpoint)
            liveFeedState.reset(
                endpoint: trimmedEndpoint,
                epoch: capturedGeneration,
                initialCursor: persisted?.lastCursor ?? 0,
                initialInstanceId: persisted?.lastInstanceId,
                initialSyncEpoch: persisted?.syncEpoch,
                initialLastSeenSeq: persisted?.lastSeenSeq ?? 0
            )
            newCardTracker.reset()
            retainedExpiredCards = []
        }
        let snapshotStartSeq = liveFeedState.markSnapshotStart()
        let previousCursor = liveFeedState.highestCursor
        let capturedSyncEpochGeneration = liveFeedState.syncEpochGeneration
        let bearerToken = passkeySession?.sessionToken
        do {
            let snapshot = try await gateClient.fetchPendingEventsSnapshot(
                endpointRaw: trimmedEndpoint,
                bearerToken: bearerToken,
                locale: appLanguage.rawValue
            )
            guard !Task.isCancelled, profileGeneration == capturedGeneration else {
                return PendingEventsRefreshOutcome(fetchResult: .noData, snapshotApplied: false)
            }
            let previousIds = Set(events.map(\.id))
            let now = nowProvider()
            let applyResult = liveFeedState.applyRestSnapshot(
                endpoint: trimmedEndpoint,
                epoch: capturedGeneration,
                isDemoMode: isDemoMode,
                syncEpoch: snapshot.syncEpoch,
                syncSeq: snapshot.syncSeq,
                oldestRetainedSeq: snapshot.oldestRetainedSeq,
                expectedSyncEpochGeneration: capturedSyncEpochGeneration,
                snapshot: snapshot.events,
                snapshotStartSeq: snapshotStartSeq,
                previousCursor: previousCursor,
                latestCursor: snapshot.latestCursor,
                instanceId: snapshot.instanceId,
                now: now,
                onCursorPersisted: { [weak self] syncEpoch, lastSeenSeq in
                    self?.persistSyncCursor(
                        endpoint: trimmedEndpoint,
                        syncEpoch: syncEpoch,
                        lastSeenSeq: lastSeenSeq
                    )
                },
                onCursorReset: { [weak self] cursor in
                    guard let self else { return }
                    self.persistSnapshotCursorAndInstanceId(
                        endpoint: trimmedEndpoint,
                        cursor: cursor,
                        instanceId: snapshot.instanceId
                    )
                    self.eventSocket?.setCursor(cursor)
                },
                onCursorRegressed: { [weak self] resetCursor in
                    guard let self else { return }
                    self.eventSocket?.resetCursorAndReconnect(resetCursor)
                }
            )
            guard case .applied(let appliedSyncEpoch, _) = applyResult else {
                return PendingEventsRefreshOutcome(fetchResult: .noData, snapshotApplied: false)
            }
            if appliedSyncEpoch != nil {
                // B11-F3 single contract: an authoritative sync-header REST snapshot commits the
                // same snapshot state as WS `Snapshot`, so clear the active socket's forced
                // `Hello(epoch: nil, last_seen_seq: 0)` intent to keep same-socket and recreated-socket
                // reconnects identical.
                eventSocket?.confirmSnapshotReceived()
            }
            events = liveFeedState.currentEvents
            syncRetainedExpiredFromLiveFeed()
            reconcileSelectedEventForDetail(removedNotice: true)
            ensureExpiryTicker()
            let newlyArrived = newCardTracker.reconcileWakeupSnapshot(events, now: now)
            if scheduleWakeupNotifications && !isAppInForeground {
                if newlyArrived.contains(where: { $0.risk == .none }) {
                    await refreshAutopilotStatusSilently()
                }
                scheduleGenericWakeupNotifications(for: newlyArrived)
            }
            triggerNewCardHapticsIfNeeded(for: newlyArrived)
            let fetchedIds = Set(events.map(\.id))
            let hasNewData = fetchedIds != previousIds
            return PendingEventsRefreshOutcome(
                fetchResult: hasNewData ? .newData : .noData,
                snapshotApplied: true
            )
        } catch let pairingError as PairingError {
            guard profileGeneration == capturedGeneration else {
                return PendingEventsRefreshOutcome(fetchResult: .failed, snapshotApplied: false)
            }
            if case .httpError(let statusCode, _, _) = pairingError, statusCode == 401 {
                handleFeedSessionExpired()
            }
            return PendingEventsRefreshOutcome(fetchResult: .failed, snapshotApplied: false)
        } catch {
            return PendingEventsRefreshOutcome(fetchResult: .failed, snapshotApplied: false)
        }
    }

    /// Reconciles the currently expanded card overlay against authoritative `events` and
    /// `retainedExpiredCards` (#333).
    /// - Same-ID match in `events`: refreshes `selectedEventForDetail` so the overlay stays
    ///   in sync with live updates (risk, title, reason, expiry, payload).
    /// - Match in `retainedExpiredCards`: keeps the read-only expired card open and refreshes
    ///   its copy if needed.
    /// - Omitted non-retained card when `removedNotice` is `true` (authoritative snapshot):
    ///   dismisses the overlay and shows a localized notice banner.
    @MainActor
    func reconcileSelectedEventForDetail(removedNotice: Bool) {
        guard let detail = selectedEventForDetail else { return }
        if let updated = events.first(where: { $0.id == detail.id }) {
            if detail != updated {
                selectedEventForDetail = updated
            }
            return
        }
        if let retained = retainedExpiredCards.first(where: { $0.event.id == detail.id }) {
            if detail != retained.event {
                selectedEventForDetail = retained.event
            }
            return
        }
        if removedNotice {
            selectedEventForDetail = nil
            if isEventKnownExpired(id: detail.id) {
                setStatusBanner(L10n.t("detail_expired_banner", appLanguage), isError: true)
            } else {
                setStatusBanner(L10n.t("detail_removed_remotely_banner", appLanguage), isError: false)
            }
        }
    }

    private func clearPendingOpenEvent() {
        pendingOpenEventTask?.cancel()
        pendingOpenEventTask = nil
        pendingOpenEventId = nil
    }

    private func dismissStaleExpiredBannerIfNeeded() {
        guard statusBannerIsError, let banner = statusBanner else { return }
        if banner == L10n.t("detail_expired_banner", appLanguage)
            || banner == L10n.t("detail_expired_banner", .zhHant)
            || banner == L10n.t("detail_expired_banner", .en) {
            dismissStatusBanner()
        }
    }

    func openEvent(id: String) {
        clearPendingOpenEvent()

        if let retained = retainedExpiredCards.first(where: { $0.event.id == id }) {
            // Read-only detail sheet: existing expired banner shows and controls are disabled (#304).
            selectedEventForDetail = retained.event
            return
        }
        if isEventKnownExpired(id: id) {
            discardExpiredEvent(eventId: id, showBanner: true)
            return
        }
        if let found = events.first(where: { $0.id == id }) {
            if found.isExpired(at: nowProvider()) {
                discardExpiredEvent(eventId: id, showBanner: true)
                return
            }
            dismissStaleExpiredBannerIfNeeded()
            selectedEventForDetail = found
            return
        }

        // Never synthesize an actionable placeholder card for missing or retired event IDs (#220).
        selectedEventForDetail = nil

        // When live mode has an endpoint configured, the card may simply not be synced yet (e.g.
        // push notification tapped while waking up disconnected, #543). Trigger a snapshot refresh
        // before deciding whether the event is still pending, expired, or handled elsewhere.
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !isDemoMode, !trimmedEndpoint.isEmpty else {
            setStatusBanner(L10n.t("detail_removed_remotely_banner", appLanguage), isError: false)
            return
        }

        let capturedGeneration = profileGeneration
        pendingOpenEventId = id
        pendingOpenEventTask = Task { @MainActor [weak self] in
            guard let self else { return }
            let outcome = await self.refreshPendingEventsDetailed()
            guard !Task.isCancelled else { return }
            let matchesPendingIntent = (self.pendingOpenEventId == id)
            if matchesPendingIntent {
                self.pendingOpenEventId = nil
                self.pendingOpenEventTask = nil
            }
            guard matchesPendingIntent,
                  self.profileGeneration == capturedGeneration,
                  !self.isDemoMode,
                  self.endpoint.trimmingCharacters(in: .whitespacesAndNewlines) == trimmedEndpoint else {
                return
            }
            self.resolvePendingOpenEvent(id: id, refreshOutcome: outcome)
        }
    }

    private func resolvePendingOpenEvent(id: String, refreshOutcome: PendingEventsRefreshOutcome) {
        if let retained = retainedExpiredCards.first(where: { $0.event.id == id }) {
            selectedEventForDetail = retained.event
            return
        }
        if isEventKnownExpired(id: id) {
            discardExpiredEvent(eventId: id, showBanner: true)
            return
        }
        if let found = events.first(where: { $0.id == id }) {
            if found.isExpired(at: nowProvider()) {
                discardExpiredEvent(eventId: id, showBanner: true)
                return
            }
            dismissStaleExpiredBannerIfNeeded()
            selectedEventForDetail = found
            return
        }
        selectedEventForDetail = nil
        if refreshOutcome.snapshotApplied {
            // Authoritative snapshot was applied and confirmed the event is no longer pending
            // and not known expired (#543).
            setStatusBanner(L10n.t("detail_removed_remotely_banner", appLanguage), isError: false)
        } else {
            // Refresh failed or snapshot was ignored (e.g. stale/headerless while synced):
            // do not falsely claim expiry or remote removal, and clear any lingering expired toast.
            dismissStaleExpiredBannerIfNeeded()
        }
    }

    func clearHistory() {
        try? activeDecisionQueue.clear()
        decisionHistory.removeAll()
        setStatusBanner(
            L10n.t(isDemoMode ? "history_cleared_demo" : "history_cleared_live", appLanguage),
            isError: false
        )
    }

    func setStatusBanner(_ message: String, isError: Bool = false) {
        bannerDismissTask?.cancel()
        bannerDismissTask = nil
        statusBanner = message
        statusBannerIsError = isError
        guard !isError else { return }
        bannerDismissTask = Task { @MainActor [weak self] in
            try? await Task.sleep(nanoseconds: 3_000_000_000)
            guard !Task.isCancelled else { return }
            self?.statusBanner = nil
            self?.statusBannerIsError = false
        }
    }

    func dismissStatusBanner() {
        bannerDismissTask?.cancel()
        bannerDismissTask = nil
        statusBanner = nil
        statusBannerIsError = false
    }
}
