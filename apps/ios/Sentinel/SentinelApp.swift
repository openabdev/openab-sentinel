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
    @Environment(\.colorScheme) private var systemColorScheme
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
        let initialIsDark = resolvedAppState.appearanceMode.isDark(
            systemIsDark: UITraitCollection.current.userInterfaceStyle == .dark
        )
        Self.configureShellAppearance(
            palette: resolvedAppState.appTheme.palette(isDark: initialIsDark),
            appearance: resolvedAppState.appearanceMode
        )
    }

    private var effectiveIsDark: Bool {
        appState.appearanceMode.isDark(systemIsDark: systemColorScheme == .dark)
    }

    private var effectivePalette: CanonicalPalette {
        appState.appTheme.palette(isDark: effectiveIsDark)
    }

    var body: some Scene {
        WindowGroup {
            Group {
                if appState.isAuthenticated {
                    RootView(appState: appState)
                } else {
                    LoginView(appState: appState)
                }
            }
            .environment(\.sentinelPalette, effectivePalette)
            .environment(\.sentinelIsDark, effectiveIsDark)
            .background(effectivePalette.appBackground.ignoresSafeArea())
            .tint(effectivePalette.primary)
            .preferredColorScheme(appState.appearanceMode.colorScheme)
            .onChange(of: appState.appTheme) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
            .onChange(of: appState.appearanceMode) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
            }
            .onChange(of: systemColorScheme) { _, _ in
                Self.configureShellAppearance(palette: effectivePalette, appearance: appState.appearanceMode)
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
    }
}
