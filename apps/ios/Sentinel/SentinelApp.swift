import SwiftUI

@main
struct SentinelApp: App {
    @StateObject private var appState = AppState()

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
