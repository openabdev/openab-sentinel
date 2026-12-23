import SwiftUI

struct SettingsView: View {
    @ObservedObject var appState: AppState
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true
    @State private var pairingMessage: String?

    var body: some View {
        ZStack {
            SentinelShellPalette.background
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if isTopBarActive {
                    ShellTopBar(title: "設定", onOpenDrawer: onOpenDrawer)
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                Form {
            Section("1. Sentinel Endpoint（使用者自填，無寫死）") {
                TextField("https://sentinel.example.ts.net", text: $appState.endpoint)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .keyboardType(.URL)

                Button {
                    let trimmed = appState.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                    if trimmed.isEmpty {
                        pairingMessage = "請先輸入 self-hosted Sentinel endpoint URL。"
                    } else {
                        pairingMessage = "Secure Enclave 簽章層已實作（未配對前維持 fail-closed）；配對 UI 與 live /api/v1/pairing/* HTTP 流程將於後續 PR 串接至 \(trimmed)。"
                    }
                } label: {
                    Label("配對（Well-known → Passkey + Key + APNs）[STUB]", systemImage: "link.badge.plus")
                }

                if let pairingMessage {
                    Text(pairingMessage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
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

            Section("4. 連線模式（背景皆由 APNs 喚醒）") {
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
                    Text(appState.identityStatus.deviceLayerTailnetConnected ? "已連線" : "未連線 [STUB]")
                        .foregroundStyle(.secondary)
                }
                LabeledContent("Secure Enclave 裝置金鑰") {
                    Text(appState.identityStatus.deviceLayerEnrolledKey ? "已註冊" : "未註冊（需配對）")
                        .foregroundStyle(.orange)
                }
                LabeledContent("機主在場層（Passkey）") {
                    Text(appState.identityStatus.ownerPresencePasskeyEnrolled ? "已註冊" : "未註冊 [STUB]")
                        .foregroundStyle(.secondary)
                }
                LabeledContent("機主在場層（Face ID）") {
                    Text("REAL LocalAuthentication")
                        .foregroundStyle(.green)
                }
                LabeledContent("APNs Push Token") {
                    Text(appState.apnsService.currentTokenHex ?? "未註冊 [STUB]")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .listRowBackground(SentinelShellPalette.surface)

            Section("原況標示（Real vs Stub）") {
                Text("REAL：Bundle 設定、UserDefaults 持久化、WKWebView 2-method bridge、Style A/B 即時切換、Face ID LocalAuthentication、本機決定紀錄。")
                    .font(.caption)
                    .foregroundStyle(.green)
                Text("STORE-READY（待配對 UI 串接）：Secure Enclave P-256 金鑰與 ECDSA-DER 簽章層已實作（目前未配對維持 fail-closed）。")
                    .font(.caption)
                    .foregroundStyle(.yellow)
                Text("STUB：Passkey WebAuthn、配對 HTTP 流程、APNs 推播註冊/接收、live Sentinel / WebSocket 連線、全文/diff API。")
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
    }
}
