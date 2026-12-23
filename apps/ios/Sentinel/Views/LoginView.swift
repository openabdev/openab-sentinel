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
                        appState.setStatusBanner("Passkey 登入目前為 [STUB]，真實 WebAuthn 註冊將於下一階段實作。", isError: false)
                    } label: {
                        HStack {
                            Image(systemName: "person.badge.key")
                            Text("Passkey 登入 [STUB]")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 14)
                    }
                    .buttonStyle(.bordered)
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
                    Text("APNs 推播目前為 [STUB] · Secure Enclave 簽章目前為 [stub key]")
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
}
