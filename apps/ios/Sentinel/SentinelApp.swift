import SwiftUI
import UIKit
import UserNotifications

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

/// Pure policy deciding how incoming iOS notifications should be presented while
/// Sentinel is active in the foreground (#464).
///
/// Now that the server always delivers APNs wake-ups (with `event_id`) regardless of
/// active WebSocket sessions, foreground banners/sounds are suppressed whenever:
/// - `event_id` is already present in `LiveFeedState` (preventing foreground double-ringing), or
/// - `event_id` is missing/blank while in the foreground (fail-closed so legacy/blank
///   notifications cannot bypass foreground dedup while the live feed is already visible).
enum APNsForegroundPresentationPolicy {
    static func extractEventId(
        from userInfo: [AnyHashable: Any],
        requestIdentifier: String? = nil
    ) -> String? {
        if let raw = userInfo["event_id"] as? String {
            let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty {
                return trimmed
            }
        }
        if let identifier = requestIdentifier?.trimmingCharacters(in: .whitespacesAndNewlines),
           identifier != WakeupNotificationBuilder.genericIdentifier,
           identifier.hasPrefix(WakeupNotificationBuilder.eventIdentifierPrefix) {
            let suffix = String(identifier.dropFirst(WakeupNotificationBuilder.eventIdentifierPrefix.count))
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if !suffix.isEmpty {
                return suffix
            }
        }
        return nil
    }

    static func presentationOptions(
        userInfo: [AnyHashable: Any],
        requestIdentifier: String? = nil,
        isAppInForeground: Bool,
        hasEventInLiveFeed: (String) -> Bool
    ) -> UNNotificationPresentationOptions {
        guard isAppInForeground else {
            return [.banner, .sound]
        }
        guard let eventId = extractEventId(from: userInfo, requestIdentifier: requestIdentifier) else {
            // Fail closed in foreground when event_id is missing/blank so dedup cannot be bypassed.
            return []
        }
        if hasEventInLiveFeed(eventId) {
            return []
        }
        return [.banner, .sound]
    }
}

/// Forwards UIKit APNs and `UNUserNotificationCenterDelegate` callbacks into
/// `APNsServiceProtocol` without performing any decision/signing work inside the push handler.
final class SentinelAppDelegate: NSObject, UIApplicationDelegate, UNUserNotificationCenterDelegate {
    var apnsService: APNsServiceProtocol?
    var isAppInForegroundProvider: (() -> Bool)?
    var hasLiveFeedEventProvider: ((String) -> Bool)?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        UNUserNotificationCenter.current().delegate = self
        return true
    }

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
        // Alert-type pushes (`aps.alert` without `content-available: 1`) are already delivered
        // via UNUserNotificationCenter (`willPresent` in foreground, system banner in background/lockscreen).
        // Never re-schedule a duplicate local notification from this callback.
        if let aps = userInfo["aps"] as? [AnyHashable: Any],
           aps["alert"] != nil,
           (aps["content-available"] as? Int) != 1 {
            completionHandler(.noData)
            return
        }
        // Short-circuit redundant foreground silent wake-ups when the event is already in LiveFeedState.
        if isAppInForegroundProvider?() == true,
           let eventId = APNsForegroundPresentationPolicy.extractEventId(from: userInfo),
           hasLiveFeedEventProvider?(eventId) == true {
            completionHandler(.noData)
            return
        }
        guard let apnsService else {
            completionHandler(.noData)
            return
        }
        apnsService.handleRemoteNotification(
            userInfo: userInfo,
            fetchCompletionHandler: completionHandler
        )
    }

    func foregroundPresentationOptions(
        for userInfo: [AnyHashable: Any],
        requestIdentifier: String? = nil
    ) -> UNNotificationPresentationOptions {
        let isForeground = isAppInForegroundProvider?() ?? false
        return APNsForegroundPresentationPolicy.presentationOptions(
            userInfo: userInfo,
            requestIdentifier: requestIdentifier,
            isAppInForeground: isForeground,
            hasEventInLiveFeed: { eventId in
                self.hasLiveFeedEventProvider?(eventId) ?? false
            }
        )
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        let userInfo = notification.request.content.userInfo
        completionHandler(
            foregroundPresentationOptions(
                for: userInfo,
                requestIdentifier: notification.request.identifier
            )
        )
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let userInfo = response.notification.request.content.userInfo
        if let eventId = APNsForegroundPresentationPolicy.extractEventId(
            from: userInfo,
            requestIdentifier: response.notification.request.identifier
        ) {
            let payload = APNsWakePayload(
                eventId: eventId,
                action: (userInfo["action"] as? String) ?? "",
                target: (userInfo["target"] as? String) ?? "",
                finalTier: userInfo["final_tier"] as? String
            )
            apnsService?.handleNotificationTap(payload: payload)
        }
        completionHandler()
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
        appDelegate.isAppInForegroundProvider = { [weak resolvedAppState] in
            resolvedAppState?.isAppInForeground ?? false
        }
        appDelegate.hasLiveFeedEventProvider = { [weak resolvedAppState] eventId in
            resolvedAppState?.liveFeedState.currentEvents.contains(where: { $0.id == eventId }) ?? false
        }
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
                appDelegate.isAppInForegroundProvider = { [weak appState] in
                    appState?.isAppInForeground ?? false
                }
                appDelegate.hasLiveFeedEventProvider = { [weak appState] eventId in
                    appState?.liveFeedState.currentEvents.contains(where: { $0.id == eventId }) ?? false
                }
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
