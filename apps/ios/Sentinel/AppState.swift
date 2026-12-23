import Foundation
import Combine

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
    case failed(String)
}

/// Central observable state for the Sentinel iOS hybrid prototype.
/// Persists settings (`endpoint`, `themeId`, `connectionMode`) and pairing metadata in `UserDefaults`,
/// and signed decision history via `OfflineDecisionQueue`.
@MainActor
final class AppState: ObservableObject {
    private enum DefaultsKeys {
        static let endpoint = "sentinel.endpoint"
        static let themeID = "sentinel.theme_id"
        static let connectionMode = "sentinel.connection_mode"
        static let swapSwipeDirection = "sentinel.swap_swipe_direction"
        static let faceIDPolicy = "sentinel.faceid_policy"
        static let pairedDeviceID = "sentinel.paired_device_id"
        static let pairedRPID = "sentinel.paired_rp_id"
        static let pairedKeyID = "sentinel.paired_key_id"
        static let pairedAt = "sentinel.paired_at"
    }

    @Published var isAuthenticated: Bool = false
    @Published var lastAuthMethod: String?
    @Published private(set) var statusBanner: String?
    @Published private(set) var statusBannerIsError: Bool = false
    @Published var selectedEventForDetail: GateEvent?
    @Published private(set) var pairingState: PairingState = .unpaired

    @Published var endpoint: String {
        didSet { userDefaults.set(endpoint, forKey: DefaultsKeys.endpoint) }
    }

    @Published var themeID: ThemeID {
        didSet { userDefaults.set(themeID.rawValue, forKey: DefaultsKeys.themeID) }
    }

    @Published var connectionMode: ConnectionMode {
        didSet { userDefaults.set(connectionMode.rawValue, forKey: DefaultsKeys.connectionMode) }
    }

    /// `false` (default): Left swipe = Go (`准` / approve), Right swipe = No Go (`駁` / deny).
    /// `true`: Right swipe = Go (`准` / approve), Left swipe = No Go (`駁` / deny).
    @Published var swapSwipeDirection: Bool {
        didSet { userDefaults.set(swapSwipeDirection, forKey: DefaultsKeys.swapSwipeDirection) }
    }

    @Published var faceIDPolicy: FaceIDPolicy {
        didSet { userDefaults.set(faceIDPolicy.rawValue, forKey: DefaultsKeys.faceIDPolicy) }
    }

    @Published var events: [GateEvent] = []
    @Published var decisionHistory: [SignedDecision] = []
    @Published var identityStatus: IdentityLayerStatus = IdentityLayerStatus(
        deviceLayerTailnetConnected: false,
        deviceLayerEnrolledKey: false,
        ownerPresencePasskeyEnrolled: false,
        ownerPresenceFaceIDReady: true
    )

    private(set) var signingService: SigningServiceProtocol
    let pairingClient: PairingClientProtocol
    let apnsService: APNsServiceProtocol
    let decisionQueue: OfflineDecisionQueue
    private let userDefaults: UserDefaults
    private var simulatedCounter = 1
    private var bannerDismissTask: Task<Void, Never>?

    var pairedRecord: PairingRecord? {
        if case .paired(let record) = pairingState {
            return record
        }
        return nil
    }

    init(
        signingService: SigningServiceProtocol = LocalAuthSigningService(),
        pairingClient: PairingClientProtocol = PairingClient(),
        apnsService: APNsServiceProtocol = MockAPNsService(),
        decisionQueue: OfflineDecisionQueue = OfflineDecisionQueue(),
        userDefaults: UserDefaults = .standard
    ) {
        self.signingService = signingService
        self.pairingClient = pairingClient
        self.apnsService = apnsService
        self.decisionQueue = decisionQueue
        self.userDefaults = userDefaults

        self.endpoint = userDefaults.string(forKey: DefaultsKeys.endpoint) ?? ""
        if let rawTheme = userDefaults.string(forKey: DefaultsKeys.themeID),
           let parsedTheme = ThemeID(rawValue: rawTheme) {
            self.themeID = parsedTheme
        } else {
            self.themeID = .default
        }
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

        if let savedDeviceId = userDefaults.string(forKey: DefaultsKeys.pairedDeviceID),
           !savedDeviceId.isEmpty,
           savedDeviceId != LocalAuthSigningService.unpairedDeviceID,
           let savedRPId = userDefaults.string(forKey: DefaultsKeys.pairedRPID),
           !savedRPId.isEmpty {
            let savedKeyId = userDefaults.string(forKey: DefaultsKeys.pairedKeyID)
            let savedTimestamp = userDefaults.object(forKey: DefaultsKeys.pairedAt) as? TimeInterval
            let pairedAt = savedTimestamp.map(Date.init(timeIntervalSince1970:)) ?? Date()
            let record = PairingRecord(deviceId: savedDeviceId, rpId: savedRPId, keyId: savedKeyId, pairedAt: pairedAt)
            self.pairingState = .paired(record)
            self.identityStatus.deviceLayerEnrolledKey = true
            self.identityStatus.deviceLayerTailnetConnected = true
            if let localSigning = signingService as? LocalAuthSigningService, !localSigning.isPaired {
                self.signingService = localSigning.withPairing(deviceId: savedDeviceId, rpId: savedRPId)
            }
        }

        self.events = Self.sampleEvents()
        self.decisionHistory = (try? decisionQueue.load().reversed()) ?? []

        self.apnsService.onOpenEvent = { [weak self] eventId in
            Task { @MainActor in
                self?.openEvent(id: eventId)
            }
        }
    }

    func pairDevice(deviceName: String? = nil) async {
        let trimmed = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            pairingState = .failed("請先輸入 self-hosted Sentinel endpoint URL。")
            return
        }

        pairingState = .pairing
        do {
            let result = try await pairingClient.pair(endpoint: trimmed, deviceName: deviceName)
            let record = PairingRecord(
                deviceId: result.profile.deviceId,
                rpId: result.rpId,
                keyId: result.profile.keyId,
                pairedAt: result.pairedAt
            )
            persistPairingRecord(record)
            if let localSigning = signingService as? LocalAuthSigningService {
                signingService = localSigning.withPairing(deviceId: record.deviceId, rpId: record.rpId)
            }
            pairingState = .paired(record)
            identityStatus.deviceLayerEnrolledKey = true
            identityStatus.deviceLayerTailnetConnected = true
            setStatusBanner("已完成配對：\(record.deviceId)", isError: false)
        } catch {
            // Fail-closed: keep local pairing state unchanged if enrollment fails.
            let message = error.localizedDescription
            pairingState = .failed(message)
            setStatusBanner("配對失敗：\(message)", isError: true)
        }
    }

    func unpairDevice() async {
        let existingDeviceId = pairedRecord?.deviceId ?? userDefaults.string(forKey: DefaultsKeys.pairedDeviceID)
        let trimmedEndpoint = endpoint.trimmingCharacters(in: .whitespacesAndNewlines)

        // Best-effort remote revoke; local state always resets to fail-closed unpaired.
        if let deviceId = existingDeviceId,
           !deviceId.isEmpty,
           deviceId != LocalAuthSigningService.unpairedDeviceID,
           !trimmedEndpoint.isEmpty {
            try? await pairingClient.revokeDevice(endpoint: trimmedEndpoint, deviceId: deviceId)
        }

        clearPairingRecord()
        if let localSigning = signingService as? LocalAuthSigningService {
            signingService = localSigning.withPairing(
                deviceId: LocalAuthSigningService.unpairedDeviceID,
                rpId: LocalAuthSigningService.defaultRPID
            )
        }
        pairingState = .unpaired
        identityStatus.deviceLayerEnrolledKey = false
        identityStatus.deviceLayerTailnetConnected = false
        setStatusBanner("已解除裝置配對並恢復未配對狀態", isError: false)
    }

    private func persistPairingRecord(_ record: PairingRecord) {
        userDefaults.set(record.deviceId, forKey: DefaultsKeys.pairedDeviceID)
        userDefaults.set(record.rpId, forKey: DefaultsKeys.pairedRPID)
        userDefaults.set(record.keyId, forKey: DefaultsKeys.pairedKeyID)
        userDefaults.set(record.pairedAt.timeIntervalSince1970, forKey: DefaultsKeys.pairedAt)
    }

    private func clearPairingRecord() {
        userDefaults.removeObject(forKey: DefaultsKeys.pairedDeviceID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedRPID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedKeyID)
        userDefaults.removeObject(forKey: DefaultsKeys.pairedAt)
    }

    static func sampleEvents() -> [GateEvent] {
        [
            samplePrimaryEvent(),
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
                expiry: Date().addingTimeInterval(1800)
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
                expiry: Date().addingTimeInterval(5400)
            )
        ]
    }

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
            expiry: Date().addingTimeInterval(3600)
        )
    }

    func simulateIncomingGateEvent() {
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
            expiry: Date().addingTimeInterval(1800)
        )
        events.insert(newEvent, at: 0)
        setStatusBanner("已模擬收到事件 \(newEvent.id)（未連線至真實 Sentinel）", isError: false)
    }

    func authenticateWithFaceID() async {
        do {
            let label = try await signingService.authenticateOwnerPresence(
                reason: "Verify owner presence to unlock Sentinel prototype"
            )
            lastAuthMethod = label
            isAuthenticated = true
            setStatusBanner("已透過 \(label) 驗證機主在場", isError: false)
        } catch {
            setStatusBanner("驗證失敗：\(error.localizedDescription)", isError: true)
        }
    }

    func signDecision(request: SignDecisionRequest) async {
        let eventRisk = events.first(where: { $0.id == request.eventId })?.risk
            ?? (selectedEventForDetail?.id == request.eventId ? selectedEventForDetail?.risk : nil)
            ?? .red // Fail-closed: unknown event risk defaults to high.
        // Owner rule (openabdev/openab-sentinel#130): Face ID policy only governs approve; deny never runs Face ID.
        let requiresFaceID = (request.decision == .approve) && faceIDPolicy.requiresFaceID(for: eventRisk)
        do {
            let signed = try await signingService.signDecision(
                eventId: request.eventId,
                decision: request.decision,
                requireOwnerPresence: requiresFaceID
            )
            try decisionQueue.enqueue(signed)
            decisionHistory.insert(signed, at: 0)
            events.removeAll { $0.id == request.eventId }
            let decisionLabel = request.decision == .approve ? "准" : "駁"
            setStatusBanner("已記錄「\(decisionLabel)」\(request.eventId)（\(signed.authMethodLabel) · \(signed.keySource.displayLabel)）", isError: false)
        } catch {
            setStatusBanner("簽署取消或失敗：\(error.localizedDescription)", isError: true)
        }
    }

    func openEvent(id: String) {
        if let found = events.first(where: { $0.id == id }) {
            selectedEventForDetail = found
        } else {
            selectedEventForDetail = GateEvent(
                id: id,
                caller: "unknown",
                target: "unknown",
                action: "查看詳情",
                title: "Event \(id) [STUB]",
                reason: "此事件已處理或為 APNs deep-link 模擬占位項目。",
                bodyRef: "stub://events/\(id)/body",
                scan: .init(),
                risk: .red, // Fail-closed: unknown event IDs default to high risk.
                expiry: Date()
            )
        }
    }

    func clearHistory() {
        try? decisionQueue.clear()
        decisionHistory.removeAll()
        setStatusBanner("已清除本機決定紀錄", isError: false)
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
