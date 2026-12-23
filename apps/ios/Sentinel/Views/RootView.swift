import SwiftUI
import WebKit

struct RootView: View {
    @ObservedObject var appState: AppState
    @State private var showSettings = false

    var body: some View {
        TabView {
            NavigationStack {
                VStack(spacing: 0) {
                    if let banner = appState.statusBanner {
                        HStack {
                            Text(banner)
                                .font(.caption)
                                .foregroundStyle(.primary)
                                .lineLimit(2)
                            Spacer()
                            Button {
                                appState.statusBanner = nil
                            } label: {
                                Image(systemName: "xmark.circle.fill")
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.horizontal, 12)
                        .padding(.vertical, 8)
                        .background(Color(.secondarySystemBackground))
                    }

                    SentinelWebView(
                        events: appState.events,
                        themeID: appState.themeID,
                        swapSwipeDirection: appState.swapSwipeDirection,
                        onSignDecision: { request in
                            Task {
                                await appState.signDecision(request: request)
                            }
                        },
                        onOpenEvent: { request in
                            appState.openEvent(id: request.id)
                        },
                        onRejectMessage: { error, method in
                            appState.statusBanner = "Bridge 拒絕未知或無效呼叫 \(method): \(error)"
                        }
                    )
                }
                .navigationTitle("Gate 卡片")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar {
                    ToolbarItem(placement: .topBarLeading) {
                        Menu {
                            ForEach([ThemeID.styleB, ThemeID.styleA]) { theme in
                                Button {
                                    appState.themeID = theme
                                } label: {
                                    Label(
                                        theme.displayName,
                                        systemImage: appState.themeID == theme ? "checkmark" : ""
                                    )
                                }
                            }
                        } label: {
                            Label("Theme", systemImage: "paintbrush")
                        }
                    }
                    ToolbarItem(placement: .topBarTrailing) {
                        HStack(spacing: 12) {
                            Button {
                                appState.simulateIncomingGateEvent()
                            } label: {
                                Label("模擬事件", systemImage: "plus.bubble")
                            }
                            Button {
                                showSettings = true
                            } label: {
                                Image(systemName: "gearshape")
                            }
                        }
                    }
                }
                .sheet(isPresented: $showSettings) {
                    NavigationStack {
                        SettingsView(appState: appState)
                    }
                }
                .sheet(item: $appState.selectedEventForDetail) { event in
                    EventDetailStubView(event: event, appState: appState)
                }
            }
            .tabItem {
                Label("卡片", systemImage: "rectangle.stack")
            }

            NavigationStack {
                DecisionHistoryView(appState: appState)
            }
            .tabItem {
                Label("紀錄", systemImage: "clock.arrow.circlepath")
            }

            NavigationStack {
                SettingsView(appState: appState)
            }
            .tabItem {
                Label("設定", systemImage: "gearshape")
            }
        }
    }
}

private struct EventDetailStubView: View {
    let event: GateEvent
    @ObservedObject var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var isSigning = false

    var body: some View {
        NavigationStack {
            List {
                Section("事件摘要") {
                    LabeledContent("ID", value: event.id)
                    LabeledContent("動作 (action)", value: event.action)
                    LabeledContent("目標 (target)", value: event.target)
                    LabeledContent("呼叫者 (caller)", value: event.caller)
                    LabeledContent("風險 (risk)", value: event.risk.displayLabel)
                }
                Section("標題與理由") {
                    Text(event.title).font(.headline)
                    Text(event.reason).font(.subheadline)
                }
                Section("掃描結果（類別 × 次數）") {
                    if event.scan.isEmpty {
                        Text("無命中").foregroundStyle(.green)
                    } else {
                        ForEach(event.scan, id: \.category) { hit in
                            LabeledContent(hit.category, value: "× \(hit.count)")
                        }
                    }
                }
                Section("全文 / Diff [STUB]") {
                    Text("引用：\(event.bodyRef ?? "none")")
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                    Text("完整 diff / body 內容將於接上 Sentinel API 後由 libnearpush SPA 呈現。此原型不含任何真實內部主機、磁碟或憑證資料。")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }
            .navigationTitle("事件詳情 [STUB]")
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("關閉") { dismiss() }
                }
            }
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 12) {
                    Button {
                        Task {
                            isSigning = true
                            await appState.signDecision(
                                request: SignDecisionRequest(eventId: event.id, decision: .approve)
                            )
                            isSigning = false
                            if !appState.events.contains(where: { $0.id == event.id }) {
                                dismiss()
                            }
                        }
                    } label: {
                        Text(isSigning ? "驗證中..." : "准")
                            .fontWeight(.bold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .accessibilityIdentifier("detailApproveButton")
                    .disabled(isSigning)

                    Button {
                        Task {
                            isSigning = true
                            await appState.signDecision(
                                request: SignDecisionRequest(eventId: event.id, decision: .reject)
                            )
                            isSigning = false
                            if !appState.events.contains(where: { $0.id == event.id }) {
                                dismiss()
                            }
                        }
                    } label: {
                        Text("駁")
                            .fontWeight(.bold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .accessibilityIdentifier("detailRejectButton")
                    .disabled(isSigning)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(.bar)
            }
        }
    }
}

struct SentinelWebView: UIViewRepresentable {
    let events: [GateEvent]
    let themeID: ThemeID
    let swapSwipeDirection: Bool
    let onSignDecision: (SignDecisionRequest) -> Void
    let onOpenEvent: (OpenEventRequest) -> Void
    let onRejectMessage: (BridgeError, String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(
            onSignDecision: onSignDecision,
            onOpenEvent: onOpenEvent,
            onRejectMessage: onRejectMessage
        )
    }

    func makeUIView(context: Context) -> WKWebView {
        let controller = WKUserContentController()
        context.coordinator.bridge.register(on: controller)

        let config = WKWebViewConfiguration()
        config.userContentController = controller
        config.defaultWebpagePreferences.allowsContentJavaScript = true

        let webView = WKWebView(frame: .zero, configuration: config)
        webView.navigationDelegate = context.coordinator
        webView.isOpaque = false
        webView.backgroundColor = UIColor(red: 15/255, green: 17/255, blue: 21/255, alpha: 1)

        context.coordinator.lastThemeID = themeID
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastEvents = events

        if let url = Bundle.main.url(forResource: "placeholder-card", withExtension: "html") {
            webView.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        } else {
            webView.loadHTMLString("<p style='color:white;padding:16px'>Missing placeholder-card.html</p>", baseURL: nil)
        }
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        context.coordinator.lastThemeID = themeID
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastEvents = events
        guard context.coordinator.didFinishLoading else { return }
        context.coordinator.pushState(to: webView)
    }

    static func dismantleUIView(_ uiView: WKWebView, coordinator: Coordinator) {
        coordinator.bridge.unregister(from: uiView.configuration.userContentController)
    }

    final class Coordinator: NSObject, WKNavigationDelegate, SentinelBridgeDelegate {
        let bridge = SentinelBridge()
        let onSignDecision: (SignDecisionRequest) -> Void
        let onOpenEvent: (OpenEventRequest) -> Void
        let onRejectMessage: (BridgeError, String) -> Void

        var didFinishLoading = false
        var lastThemeID: ThemeID = .default
        var lastSwapSwipeDirection = false
        var lastEvents: [GateEvent] = []

        private let encoder: JSONEncoder = {
            let encoder = JSONEncoder()
            encoder.dateEncodingStrategy = .iso8601
            return encoder
        }()

        init(
            onSignDecision: @escaping (SignDecisionRequest) -> Void,
            onOpenEvent: @escaping (OpenEventRequest) -> Void,
            onRejectMessage: @escaping (BridgeError, String) -> Void
        ) {
            self.onSignDecision = onSignDecision
            self.onOpenEvent = onOpenEvent
            self.onRejectMessage = onRejectMessage
            super.init()
            self.bridge.delegate = self
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            didFinishLoading = true
            pushState(to: webView)
        }

        func pushState(to webView: WKWebView) {
            if let data = try? encoder.encode(lastEvents),
               let json = String(data: data, encoding: .utf8) {
                webView.evaluateJavaScript("window.SentinelApp && window.SentinelApp.setEvents(\(json));")
            }
            webView.evaluateJavaScript(SentinelBridge.applyThemeJavaScript(themeId: lastThemeID))
            let swapped = lastSwapSwipeDirection ? "true" : "false"
            webView.evaluateJavaScript("window.SentinelApp && window.SentinelApp.setSwipeConfig({ swapSwipeDirection: \(swapped) });")
        }

        func bridgeDidRequestSignDecision(_ request: SignDecisionRequest) {
            DispatchQueue.main.async {
                self.onSignDecision(request)
            }
        }

        func bridgeDidRequestOpenEvent(_ request: OpenEventRequest) {
            DispatchQueue.main.async {
                self.onOpenEvent(request)
            }
        }

        func bridgeDidRejectMessage(_ error: BridgeError, method: String) {
            DispatchQueue.main.async {
                self.onRejectMessage(error, method)
            }
        }
    }
}
