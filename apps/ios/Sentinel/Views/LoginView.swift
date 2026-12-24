import SwiftUI

struct LoginView: View {
    @ObservedObject var appState: AppState
    @State private var isAuthenticating = false

    var body: some View {
        ZStack {
            SentinelShellPalette.background
                .ignoresSafeArea()

            VStack(spacing: 0) {
                ShellTopBar(title: "Sentinel")

                VStack(spacing: 24) {
                Spacer()

                Image(systemName: "shield.lefthalf.filled")
                    .font(.system(size: 64))
                    .foregroundStyle(.blue)

                VStack(spacing: 8) {
                    Text("OAB Sentinel")
                        .font(.largeTitle.bold())
                    Text("iPhone Hybrid Client Prototype")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text("無線上連線 · 僅供本機卡片與驗證流程原型測試")
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .padding(.top, 2)
                }

                VStack(spacing: 12) {
                    Button {
                        Task {
                            isAuthenticating = true
                            await appState.authenticateWithFaceID()
                            isAuthenticating = false
                        }
                    } label: {
                        HStack {
                            Image(systemName: "faceid")
                            Text(isAuthenticating ? "驗證中..." : "使用 Face ID 解鎖（REAL）")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(isAuthenticating)

                    Button {
                        Task {
                            isAuthenticating = true
                            switch appState.passkeyState {
                            case .notRegistered:
                                await appState.registerPasskey()
                            case .credentialLost:
                                await appState.unpairDevice()
                            default:
                                await appState.authenticateWithPasskey()
                            }
                            isAuthenticating = false
                        }
                    } label: {
                        HStack {
                            Image(systemName: "person.badge.key")
                            Text(passkeyButtonTitle)
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                    }
                    .buttonStyle(.bordered)
                    .disabled(isAuthenticating)
                    .accessibilityIdentifier("passkey-auth-button")

                    if let passkeyNote = passkeyStateMessage {
                        Text(passkeyNote)
                            .font(.footnote)
                            .foregroundStyle(isPasskeyWarning ? .orange : .secondary)
                            .multilineTextAlignment(.center)
                            .accessibilityIdentifier("passkey-status-label")
                    }

                    Button {
                        appState.enterDemoMode()
                    } label: {
                        HStack {
                            Image(systemName: "play.rectangle.fill")
                            Text("Try the demo")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                    }
                    .buttonStyle(.bordered)
                    .tint(.orange)
                    .disabled(appState.isPairingMutationInFlight)
                    .accessibilityIdentifier("tryDemoButton")
                }
                .padding(.horizontal, 24)

                if let banner = appState.statusBanner {
                    Text(banner)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 24)
                }

                Spacer()

                VStack(spacing: 4) {
                    Text("兩層身分：Tailnet 節點（裝置層）＋ Passkey/Face ID（機主在場層）")
                    Text("APNs 推播目前為 [STUB] · 裝置金鑰簽章（ECDSA-P256-SHA256 DER）")
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
                .padding(.bottom, 16)
                }
            }
        }
        .preferredColorScheme(.dark)
    }

    private var passkeyButtonTitle: String {
        switch appState.passkeyState {
        case .notRegistered:
            return "註冊 Passkey（Face ID）"
        case .expired:
            return "重新以 Passkey 驗證"
        case .credentialLost:
            return "Passkey 遺失 · 請重新配對"
        default:
            return "Passkey 登入（Face ID）"
        }
    }

    private var passkeyStateMessage: String? {
        switch appState.passkeyState {
        case .expired:
            return "Feed Session 已過期，請重新以 Passkey + Face ID 驗證（不自動續期）。"
        case .credentialLost:
            return "Passkey 憑證遺失或失效，請重新配對裝置（不會自動重建金鑰）。"
        case .ready:
            return "Passkey 已就緒，點擊以取得短效 Feed Session。"
        case .failed(let msg):
            return msg
        default:
            return nil
        }
    }

    private var isPasskeyWarning: Bool {
        switch appState.passkeyState {
        case .expired, .credentialLost, .failed:
            return true
        default:
            return false
        }
    }
}
