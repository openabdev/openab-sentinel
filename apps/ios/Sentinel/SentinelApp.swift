import SwiftUI
import UIKit

enum SentinelShellPalette {
    static let defaultDark = AppTheme.defaultTheme.darkPalette
    static let background = defaultDark.appBackground
    static let surface = defaultDark.surfaceBackground
    static let uiBackground = defaultDark.uiAppBackground
    static let hairline = defaultDark.divider
    static let primaryText = defaultDark.textPrimary
    static let secondaryText = defaultDark.textSecondary
}

private struct SentinelPaletteKey: EnvironmentKey {
    static let defaultValue: CanonicalPalette = AppTheme.defaultTheme.darkPalette
}

private struct SentinelIsDarkKey: EnvironmentKey {
    static let defaultValue: Bool = true
}

extension EnvironmentValues {
    var sentinelPalette: CanonicalPalette {
        get { self[SentinelPaletteKey.self] }
        set { self[SentinelPaletteKey.self] = newValue }
    }

    var sentinelIsDark: Bool {
        get { self[SentinelIsDarkKey.self] }
        set { self[SentinelIsDarkKey.self] = newValue }
    }
}

/// Forwards UIKit APNs callbacks into `APNsServiceProtocol` without performing any
/// decision/signing work inside the push handler.
final class SentinelAppDelegate: NSObject, UIApplicationDelegate {
    var apnsService: APNsServiceProtocol?

    func application(
        _ application: UIApplication,
        didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data
    ) {
        apnsService?.didRegisterForRemoteNotifications(deviceToken: deviceToken)
    }

    func application(
        _ application: UIApplication,
        didFailToRegisterForRemoteNotificationsWithError error: Error
    ) {
        apnsService?.didFailToRegisterForRemoteNotifications(error: error)
    }

    func application(
        _ application: UIApplication,
        didReceiveRemoteNotification userInfo: [AnyHashable: Any],
        fetchCompletionHandler completionHandler: @escaping (UIBackgroundFetchResult) -> Void
    ) {
        guard let apnsService else {
            completionHandler(.noData)
            return
        }
        apnsService.handleRemoteNotification(
            userInfo: userInfo,
            fetchCompletionHandler: completionHandler
        )
    }
}

@main
struct SentinelApp: App {
    @UIApplicationDelegateAdaptor(SentinelAppDelegate.self) private var appDelegate
    @Environment(\.scenePhase) private var scenePhase
    @StateObject private var appState: AppState

    init() {
        let sharedKeyStore = DeviceKeyStore.defaultStore()
        let sharedPairingClient = PairingClient(keyStore: sharedKeyStore)
        let resolvedAppState: AppState
        #if DEBUG && targetEnvironment(simulator)
        let allowFallback = ProcessInfo.processInfo.arguments.contains("--allow-biometrics-fallback")
        let signingService = LocalAuthSigningService(
            allowUnavailableFallback: allowFallback,
            keyStore: sharedKeyStore,
            deviceId: "ios-simulator-preview"
        )
        resolvedAppState = AppState(
            signingService: signingService,
            pairingClient: sharedPairingClient,
            keyStore: sharedKeyStore
        )
        #else
        let signingService = LocalAuthSigningService(keyStore: sharedKeyStore)
        resolvedAppState = AppState(
            signingService: signingService,
            pairingClient: sharedPairingClient,
            keyStore: sharedKeyStore
        )
        #endif
        _appState = StateObject(wrappedValue: resolvedAppState)
        appDelegate.apnsService = resolvedAppState.apnsService
    }

    var body: some Scene {
        WindowGroup {
            SentinelThemeRoot(appState: appState) {
                if appState.isAuthenticated {
                    RootView(appState: appState)
                } else {
                    LoginView(appState: appState)
                }
            }
            .task {
                appDelegate.apnsService = appState.apnsService
                await appState.registerForPushIfNeeded()
            }
            .onChange(of: scenePhase) { _, newPhase in
                appState.handleScenePhaseChanged(newPhase)
            }
        }
    }
}

/// Resolves theme palette and colorScheme inside `WindowGroup` so Follow System
/// reads the live window/screen interface style rather than a stale `App`-level
/// environment value, and avoids a 1-frame flash when switching back to `.system`.
private struct SentinelThemeRoot<Content: View>: View {
    @ObservedObject var appState: AppState
    @Environment(\.colorScheme) private var colorScheme
    @ViewBuilder let content: () -> Content

    private var effectiveIsDark: Bool {
        let systemIsDark = Self.systemInterfaceIsDark() ?? (colorScheme == .dark)
        return appState.appearanceMode.isDark(systemIsDark: systemIsDark)
    }

    private var effectivePalette: CanonicalPalette {
        appState.appTheme.palette(isDark: effectiveIsDark)
    }

    var body: some View {
        content()
            .environment(\.sentinelPalette, effectivePalette)
            .environment(\.sentinelIsDark, effectiveIsDark)
            .environment(\.colorScheme, effectiveIsDark ? .dark : .light)
            .background(effectivePalette.appBackground.ignoresSafeArea())
            .tint(effectivePalette.primary)
            .preferredColorScheme(appState.appearanceMode.colorScheme)
            .onAppear {
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
            .onChange(of: appState.appTheme) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
            .onChange(of: appState.appearanceMode) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
            .onChange(of: colorScheme) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
    }

    private static func systemInterfaceIsDark() -> Bool? {
        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            let style = windowScene.screen.traitCollection.userInterfaceStyle
            if style == .dark { return true }
            if style == .light { return false }
        }
        return nil
    }

    private static func configureShellAppearance(palette: CanonicalPalette, appearance: AppearanceMode) {
        let navAppearance = UINavigationBarAppearance()
        navAppearance.configureWithOpaqueBackground()
        navAppearance.backgroundColor = palette.uiSurfaceBackground
        navAppearance.shadowColor = .clear
        navAppearance.titleTextAttributes = [
            .foregroundColor: palette.uiTextPrimary
        ]
        navAppearance.largeTitleTextAttributes = [
            .foregroundColor: palette.uiTextPrimary
        ]

        let navBar = UINavigationBar.appearance()
        navBar.standardAppearance = navAppearance
        navBar.scrollEdgeAppearance = navAppearance
        navBar.compactAppearance = navAppearance
        navBar.tintColor = palette.uiPrimary
        navBar.overrideUserInterfaceStyle = appearance.uiUserInterfaceStyle

        for scene in UIApplication.shared.connectedScenes {
            guard let windowScene = scene as? UIWindowScene else { continue }
            for window in windowScene.windows {
                window.overrideUserInterfaceStyle = appearance.uiUserInterfaceStyle
            }
        }
    }
}
