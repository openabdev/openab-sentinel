import SwiftUI

struct SettingsView: View {
    @ObservedObject var appState: AppState
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true
    @State private var pairingMessage: String?
    @State private var activeAlternateIconName: String? = UIApplication.shared.alternateIconName

    var body: some View {
        ZStack {
            SentinelShellPalette.background
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if appState.isDemoMode {
                    DemoModeBanner {
                        appState.exitDemoMode()
                    }
                }

                if isTopBarActive {
                    ShellTopBar(title: appState.isDemoMode ? "Demo · 設定" : "設定", onOpenDrawer: onOpenDrawer)
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                Form {
            Section("0. Demo Mode（離線預覽）") {
                if appState.isDemoMode {
                    LabeledContent("目前設定檔", value: DemoFixtures.profileName)
                    Stepper(
                        value: $appState.demoRequestsPerHour,
                        in: DemoEventGenerator.minRatePerHour...DemoEventGenerator.maxRatePerHour
                    ) {
                        let avgMin = max(1, Int((60.0 / Double(appState.demoRequestsPerHour)).rounded()))
                        Text("假請求頻率：\(appState.demoRequestsPerHour) 次／小時（約 \(avgMin) 分鐘）")
                            .font(.subheadline)
                    }
                    .accessibilityIdentifier("settingsDemoRateStepper")
                    Text("您目前位於離線 Demo 模式。所有決定僅儲存在本機 DEMO 空間，絕不會連線或影響真實配對金鑰與資料。")
                        .font(.caption)
                        .foregroundStyle(.orange)
                    Button(role: .destructive) {
                        appState.exitDemoMode()
                    } label: {
                        Label("Exit Demo Mode", systemImage: "rectangle.portrait.and.arrow.right")
                    }
                    .accessibilityIdentifier("settingsExitDemoButton")
                } else {
                    Text("無需 Endpoint 或配對，即可使用虛構範例事件離線體驗完整卡片、滑動與 Face ID 政策流程。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Button {
                        appState.enterDemoMode()
                    } label: {
                        Label("Try the demo", systemImage: "play.rectangle.fill")
                    }
                    .disabled(appState.isPairingMutationInFlight)
                    .accessibilityIdentifier("settingsTryDemoButton")
                }
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("1. Sentinel Endpoint（使用者自填，無寫死）") {
                TextField("https://sentinel.example.ts.net", text: $appState.endpoint)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)
                    .accessibilityIdentifier("endpointTextField")

                LabeledContent("配對狀態") {
                    Text(pairingStatusLabel)
                        .foregroundStyle(pairingStatusColor)
                        .accessibilityIdentifier("pairingStatusText")
                }

                if let record = appState.activeEnrollmentRecord {
                    LabeledContent("Device ID") {
                        Text(record.deviceId)
                            .font(.caption.monospaced())
                            .foregroundStyle(SentinelShellPalette.primaryText)
                            .accessibilityIdentifier("pairedDeviceIdText")
                    }
                    LabeledContent("RP ID") {
                        Text(record.rpId)
                            .font(.caption.monospaced())
                            .foregroundStyle(SentinelShellPalette.secondaryText)
                    }
                }

                if !appState.canUnpair && !appState.needsLocalCleanup {
                    Button {
                        let trimmed = appState.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                        if trimmed.isEmpty {
                            pairingMessage = "請先輸入 self-hosted Sentinel endpoint URL。"
                            return
                        }
                        pairingMessage = "正在連線至 \(trimmed) 執行配對…"
                        Task {
                            await appState.pairDevice()
                            switch appState.pairingState {
                            case .paired(let record):
                                pairingMessage = "已成功配對裝置 \(record.deviceId)（RP: \(record.rpId)）。"
                            case .failed(let message):
                                pairingMessage = "配對失敗：\(message)"
                            case .pendingRevoke(_, let reason):
                                pairingMessage = reason
                            case .pendingLocalCleanup(_, let reason):
                                pairingMessage = reason
                            case .pairing:
                                pairingMessage = "配對中…"
                            case .unpaired:
                                pairingMessage = nil
                            }
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if case .pairing = appState.pairingState {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: "link.badge.plus")
                            }
                            Text("配對裝置（Pair Device）")
                        }
                    }
                    .disabled(appState.pairingState == .pairing || appState.isDemoMode)
                    .accessibilityIdentifier("pairDeviceButton")
                } else if appState.canUnpair {
                    Text("若要重新配對，請先解除目前裝置配對（避免覆寫使用中的裝置金鑰）。")
                        .font(.caption)
                        .foregroundStyle(SentinelShellPalette.secondaryText)
                }

                if case .pendingRevoke(_, let reason) = appState.pairingState {
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .accessibilityIdentifier("pendingRevokeReasonText")
                }

                if case .pendingLocalCleanup(_, let reason) = appState.pairingState {
                    Text(reason)
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .accessibilityIdentifier("pendingLocalCleanupReasonText")
                }

                if appState.canUnpair {
                    Button(role: .destructive) {
                        Task {
                            await appState.unpairDevice()
                            pairingMessage = appState.statusBanner
                        }
                    } label: {
                        Label(
                            appState.pendingRevokeRecord == nil ? "解除配對（Unpair Device）" : "重試解除配對（Retry Unpair）",
                            systemImage: "link.badge.minus"
                        )
                    }
                    .accessibilityIdentifier("unpairDeviceButton")
                }

                if appState.needsLocalCleanup {
                    Button(role: .destructive) {
                        Task {
                            await appState.clearOrphanLocalKey()
                            pairingMessage = appState.statusBanner
                        }
                    } label: {
                        Label("清除本機金鑰（Clear Local Key）", systemImage: "trash")
                    }
                    .accessibilityIdentifier("clearOrphanKeyButton")
                }

                if let pairingMessage {
                    Text(pairingMessage)
                        .font(.caption)
                        .foregroundStyle(SentinelShellPalette.secondaryText)
                }
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("2. 卡片 Theme（libnearpush 擁有定義）") {
                Picker("Theme", selection: $appState.themeID) {
                    ForEach([ThemeID.styleB, ThemeID.styleA]) { theme in
                        Text(theme.displayName).tag(theme)
                    }
                }
                .pickerStyle(.inline)

                Text("切換後立即透過 bridge 通知 WKWebView 重新渲染。預設為 Style B「動作領銜」。")
                    .font(.caption)
                    .foregroundStyle(.secondary)

                Toggle("交換左右滑動方向", isOn: $appState.swapSwipeDirection)
                Text(
                    appState.swapSwipeDirection
                        ? "目前：右滑 = 准 (Go) · 左滑 = 駁 (No Go)"
                        : "目前（預設）：左滑 = 准 (Go) · 右滑 = 駁 (No Go)"
                )
                .font(.caption)
                .foregroundStyle(.secondary)
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("3. Face ID 驗證") {
                ForEach(FaceIDPolicy.allCases) { policy in
                    Button {
                        appState.faceIDPolicy = policy
                    } label: {
                        HStack {
                            Text(policy.displayName)
                                .foregroundStyle(.primary)
                            Spacer()
                            if appState.faceIDPolicy == policy {
                                Image(systemName: "checkmark")
                                    .foregroundStyle(.tint)
                                    .fontWeight(.semibold)
                            }
                        }
                    }
                    .accessibilityIdentifier("faceIDPolicy_\(policy.rawValue)")
                    .accessibilityLabel(policy.displayName)
                    .accessibilityAddTraits(appState.faceIDPolicy == policy ? .isSelected : [])
                }

                Text(appState.faceIDPolicy.detailDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("faceIDPolicyDescription")

                Text("此政策僅適用於核准（放行）；駁回永遠不需要 Face ID，即使生物辨識不可用亦可立即駁回。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .accessibilityIdentifier("faceIDRejectBypassNote")
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("4. 連線模式（背景推播喚醒待 APNs 啟用）") {
                Picker("Connection Mode", selection: $appState.connectionMode) {
                    ForEach(ConnectionMode.allCases) { mode in
                        Text(mode.displayName).tag(mode)
                    }
                }
                .pickerStyle(.inline)

                Text(appState.connectionMode.detailDescription)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("5. 兩層身分狀態（Two-Layer Identity）") {
                LabeledContent("裝置層（Tailnet direct-bind）") {
                    Text(appState.identityStatus.deviceLayerTailnetConnected ? "已配對" : "未配對")
                        .foregroundStyle(appState.identityStatus.deviceLayerTailnetConnected ? .green : .secondary)
                }
                LabeledContent("Secure Enclave 裝置金鑰") {
                    Text(appState.identityStatus.deviceLayerEnrolledKey ? "已註冊" : "未註冊（需配對）")
                        .foregroundStyle(appState.identityStatus.deviceLayerEnrolledKey ? .green : .orange)
                }
                LabeledContent("機主在場層（Passkey）") {
                    Text(appState.identityStatus.ownerPresencePasskeyEnrolled ? "已註冊" : "未註冊 [FOLLOW-UP]")
                        .foregroundStyle(.secondary)
                }
                LabeledContent("機主在場層（Face ID）") {
                    Text("REAL LocalAuthentication")
                        .foregroundStyle(.green)
                }
                LabeledContent("APNs Push Token") {
                    Text(appState.apnsService.currentTokenHex ?? "未註冊 [FOLLOW-UP]")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("6. App 圖示") {
                HStack(spacing: 12) {
                    appIconOptionCard(
                        title: "鋪首（Style K）",
                        subtitle: "預設",
                        previewImageName: "IconPreviewPushou",
                        iconName: nil,
                        accessibilityID: "appIconOption_pushou"
                    )
                    appIconOptionCard(
                        title: "燒餅",
                        subtitle: "試行選項",
                        previewImageName: "IconPreviewShaobing",
                        iconName: "AppIconShaobing",
                        accessibilityID: "appIconOption_shaobing"
                    )
                }
                .padding(.vertical, 4)

                Text("預設為鋪首獸面（Style K）圖示，可隨時切換為燒餅試行圖示。iOS 切換圖示時會顯示系統確認提示。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("7. Autopilot（自動核准 #296）") {
                LabeledContent("目前模式") {
                    if let status = appState.autopilotStatus {
                        let overrideNote = status.overridden
                            ? " · 記憶體覆寫，磁碟：\(status.diskMode.displayLabel)"
                            : ""
                        Text("\(status.mode.displayLabel) (gen \(status.policyGeneration)\(overrideNote))")
                            .foregroundStyle(status.mode == .green ? .green : SentinelShellPalette.secondaryText)
                            .accessibilityIdentifier("autopilotModeText")
                    } else if appState.autopilotIsLoading {
                        ProgressView()
                            .controlSize(.small)
                    } else {
                        Text("尚未載入")
                            .foregroundStyle(SentinelShellPalette.secondaryText)
                    }
                }

                if let status = appState.autopilotStatus {
                    if status.activeScope.isEmpty {
                        Text("目前沒有啟用 autopilot_tiers 的授權規則。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(status.activeScope) { scope in
                            Text("• \(scope.identity) → \(scope.route) [\(scope.methods.joined(separator: ","))] \(scope.paths.joined(separator: ", "))")
                                .font(.caption.monospaced())
                                .foregroundStyle(SentinelShellPalette.secondaryText)
                        }
                    }

                    Button {
                        let target: AutopilotMode = status.mode == .green ? .off : .green
                        Task {
                            await appState.toggleAutopilotMode(to: target)
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if appState.autopilotIsUpdating {
                                ProgressView()
                                    .controlSize(.small)
                            } else {
                                Image(systemName: status.mode == .green ? "pause.circle" : "play.circle")
                            }
                            Text(status.mode == .green ? "切換為 Off（需 Face ID）" : "切換為 Green（需 Face ID）")
                        }
                    }
                    .disabled(appState.isDemoMode || appState.autopilotIsUpdating || appState.autopilotIsLoading)
                    .accessibilityIdentifier("autopilotToggleButton")
                }

                Button {
                    Task {
                        await appState.refreshAutopilotStatus()
                    }
                } label: {
                    Label("重新整理狀態", systemImage: "arrow.clockwise")
                }
                .disabled(appState.isDemoMode || appState.autopilotIsLoading || appState.autopilotIsUpdating)
                .accessibilityIdentifier("autopilotRefreshButton")

                if let err = appState.autopilotErrorMessage {
                    Text(err)
                        .font(.caption)
                        .foregroundStyle(.red)
                        .accessibilityIdentifier("autopilotErrorText")
                }

                Text("此切換僅在記憶體中生效，伺服器重啟後會重啟回 policy.toml 值。Orange 模式於 MVP 階段鎖定關閉；Red 永遠型別鎖定。每次切換都會經過生物辨識並寫入伺服器稽核紀錄。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("原況標示（Real vs Follow-up）") {
                Text("REAL：Bundle 設定、UserDefaults 持久化、WKWebView 2-method bridge、Style A/B 即時切換、Face ID LocalAuthentication、Secure Enclave P-256 金鑰與 ECDSA-DER 簽章、live /api/v1/pairing/* PoP 配對客戶端、本機決定紀錄。")
                    .font(.caption)
                    .foregroundStyle(.green)
                Text("FOLLOW-UP：Passkey WebAuthn attestation、APNs .p8 推播註冊/接收、live Sentinel / WebSocket 事件串流與全文/diff API。")
                    .font(.caption)
                    .foregroundStyle(.orange)
            }
            .listRowBackground(SentinelShellPalette.surface)
        }
                .scrollContentBackground(.hidden)
                .background(SentinelShellPalette.background)
                .environment(\.defaultMinListRowHeight, 44)
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .onAppear {
            activeAlternateIconName = UIApplication.shared.alternateIconName
            if !appState.isDemoMode && appState.activeEnrollmentRecord != nil {
                Task {
                    await appState.refreshAutopilotStatus()
                }
            }
        }
    }

    @ViewBuilder
    private func appIconOptionCard(
        title: String,
        subtitle: String,
        previewImageName: String,
        iconName: String?,
        accessibilityID: String
    ) -> some View {
        let isSelected = activeAlternateIconName == iconName
        Button {
            switchAppIcon(to: iconName, displayName: title)
        } label: {
            VStack(spacing: 8) {
                ZStack(alignment: .topTrailing) {
                    Image(previewImageName)
                        .resizable()
                        .scaledToFill()
                        .frame(width: 64, height: 64)
                        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .stroke(isSelected ? Color.accentColor : SentinelShellPalette.hairline, lineWidth: isSelected ? 2 : 1)
                        )

                    if isSelected {
                        Image(systemName: "checkmark.circle.fill")
                            .font(.system(size: 18))
                            .foregroundStyle(.tint)
                            .background(Circle().fill(SentinelShellPalette.surface))
                            .offset(x: 6, y: -6)
                    }
                }
                .padding(.top, 4)

                VStack(spacing: 2) {
                    Text(title)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(SentinelShellPalette.primaryText)
                        .lineLimit(1)
                    Text(subtitle)
                        .font(.caption2)
                        .foregroundStyle(SentinelShellPalette.secondaryText)
                }
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 10)
            .padding(.horizontal, 8)
            .background(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(isSelected ? Color.accentColor.opacity(0.14) : SentinelShellPalette.background.opacity(0.6))
            )
            .overlay(
                RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .stroke(isSelected ? Color.accentColor.opacity(0.75) : SentinelShellPalette.hairline, lineWidth: 1)
            )
        }
        .buttonStyle(.plain)
        .accessibilityIdentifier(accessibilityID)
        .accessibilityLabel(title)
        .accessibilityAddTraits(isSelected ? .isSelected : [])
    }

    private func switchAppIcon(to iconName: String?, displayName: String) {
        guard activeAlternateIconName != iconName else { return }
        guard UIApplication.shared.supportsAlternateIcons else {
            appState.setStatusBanner("目前裝置不支援切換 App 圖示", isError: true)
            return
        }
        UIApplication.shared.setAlternateIconName(iconName) { error in
            DispatchQueue.main.async {
                if let error {
                    appState.setStatusBanner("切換 App 圖示失敗：\(error.localizedDescription)", isError: true)
                } else {
                    activeAlternateIconName = UIApplication.shared.alternateIconName
                    appState.setStatusBanner("已切換 App 圖示為「\(displayName)」", isError: false)
                }
            }
        }
    }

    private var pairingStatusLabel: String {
        switch appState.pairingState {
        case .unpaired:
            return "未配對"
        case .pairing:
            return "配對中…"
        case .paired:
            return "已配對"
        case .pendingRevoke:
            return "待撤銷"
        case .pendingLocalCleanup:
            return "待清除金鑰"
        case .failed:
            return "配對失敗"
        }
    }

    private var pairingStatusColor: Color {
        switch appState.pairingState {
        case .unpaired:
            return SentinelShellPalette.secondaryText
        case .pairing:
            return .yellow
        case .paired:
            return .green
        case .pendingRevoke, .pendingLocalCleanup:
            return .orange
        case .failed:
            return .red
        }
    }
}
