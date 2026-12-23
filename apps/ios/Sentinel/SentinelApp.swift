import SwiftUI

@main
struct SentinelApp: App {
    @StateObject private var appState: AppState

    init() {
        #if DEBUG && targetEnvironment(simulator)
        let allowFallback = ProcessInfo.processInfo.arguments.contains("--allow-biometrics-fallback")
        let signingService = LocalAuthSigningService(allowUnavailableFallback: allowFallback)
        _appState = StateObject(wrappedValue: AppState(signingService: signingService))
        #else
        _appState = StateObject(wrappedValue: AppState())
        #endif
    }

    var body: some Scene {
        WindowGroup {
            if appState.isAuthenticated {
                RootView(appState: appState)
            } else {
                LoginView(appState: appState)
            }
        }
    }
}
