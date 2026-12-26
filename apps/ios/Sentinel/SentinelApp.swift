import SwiftUI
import UIKit

enum SentinelShellPalette {
    static let background = Color(red: 15/255, green: 17/255, blue: 21/255)
    static let surface = Color(red: 22/255, green: 25/255, blue: 32/255)
    static let uiBackground = UIColor(red: 15/255, green: 17/255, blue: 21/255, alpha: 1)
    static let hairline = Color.white.opacity(0.08)
    static let primaryText = Color.white.opacity(0.92)
    static let secondaryText = Color.white.opacity(0.62)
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
        Self.configureDarkShellAppearance()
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
            Group {
                if appState.isAuthenticated {
                    RootView(appState: appState)
                } else {
                    LoginView(appState: appState)
                }
            }
            .background(SentinelShellPalette.background.ignoresSafeArea())
            .preferredColorScheme(.dark)
            .task {
                appDelegate.apnsService = appState.apnsService
                await appState.registerForPushIfNeeded()
            }
            .onChange(of: scenePhase) { _, newPhase in
                appState.handleScenePhaseChanged(newPhase)
            }
        }
    }

    private static func configureDarkShellAppearance() {
        let navAppearance = UINavigationBarAppearance()
        navAppearance.configureWithOpaqueBackground()
        navAppearance.backgroundColor = SentinelShellPalette.uiBackground
        navAppearance.shadowColor = .clear
        navAppearance.titleTextAttributes = [
            .foregroundColor: UIColor.white.withAlphaComponent(0.92)
        ]
        navAppearance.largeTitleTextAttributes = [
            .foregroundColor: UIColor.white.withAlphaComponent(0.92)
        ]

        let navBar = UINavigationBar.appearance()
        navBar.standardAppearance = navAppearance
        navBar.scrollEdgeAppearance = navAppearance
        navBar.compactAppearance = navAppearance
        navBar.tintColor = UIColor.white.withAlphaComponent(0.92)
        navBar.overrideUserInterfaceStyle = .dark
    }
}
