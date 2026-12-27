import SwiftUI

struct LoginView: View {
    @ObservedObject var appState: AppState
    @Environment(\.sentinelPalette) private var palette
    @State private var isAuthenticating = false

    var body: some View {
        ZStack {
            palette.appBackground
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
                    Text(L10n.t("login_subtitle", appState.appLanguage))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                    Text(L10n.t("login_offline_note", appState.appLanguage))
                        .font(.caption)
                        .foregroundStyle(.orange)
                        .padding(.top, 2)
                }

                VStack(spacing: 12) {
                    if !appState.canUnpair && !appState.needsLocalCleanup && appState.hasSavedEndpoint && !appState.isDemoMode {
                        Button {
                            Task {
                                isAuthenticating = true
                                await appState.pairDevice()
                                isAuthenticating = false
                            }
                        } label: {
                            HStack {
                                Image(systemName: "arrow.triangle.2.circlepath")
                                Text(appState.pairingState == .pairing ? "配對中..." : "重新配對")
                                    .fontWeight(.semibold)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 14)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(isAuthenticating || appState.pairingState == .pairing)
                        .accessibilityIdentifier("repairDeviceButton")

                        Text(appState.endpoint)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .accessibilityIdentifier("savedEndpointLabel")
                    }

                    Button {
                        Task {
                            isAuthenticating = true
                            await appState.authenticateWithFaceID()
                            isAuthenticating = false
                        }
                    } label: {
                        HStack {
                            Image(systemName: "faceid")
                            Text(L10n.t(isAuthenticating ? "login_faceid_authenticating" : "login_faceid_unlock", appState.appLanguage))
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
                            Text(L10n.t("settings_demo_try", appState.appLanguage))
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
                    Text(L10n.t("login_footer_1", appState.appLanguage))
                    Text(L10n.t("login_footer_2", appState.appLanguage))
                }
                .font(.caption2)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
                .padding(.bottom, 16)
                }
            }
        }
        .preferredColorScheme(appState.appearanceMode.colorScheme)
    }

    private var passkeyButtonTitle: String {
        switch appState.passkeyState {
        case .notRegistered:
            return L10n.t("login_passkey_register", appState.appLanguage)
        case .expired:
            return L10n.t("login_passkey_reauth", appState.appLanguage)
        case .credentialLost:
            return L10n.t("login_passkey_lost", appState.appLanguage)
        default:
            return L10n.t("login_passkey_login", appState.appLanguage)
        }
    }

    private var passkeyStateMessage: String? {
        switch appState.passkeyState {
        case .expired:
            return L10n.t("login_passkey_expired_note", appState.appLanguage)
        case .credentialLost:
            return L10n.t("login_passkey_lost_note", appState.appLanguage)
        case .ready:
            return L10n.t("login_passkey_ready_note", appState.appLanguage)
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
