import SwiftUI
import WebKit

enum AppDestination: String, CaseIterable, Identifiable {
    case cards
    case history
    case settings

    var id: String { rawValue }

    var label: String {
        switch self {
        case .cards: return "卡片"
        case .history: return "紀錄"
        case .settings: return "設定"
        }
    }

    var systemImage: String {
        switch self {
        case .cards: return "rectangle.stack"
        case .history: return "clock.arrow.circlepath"
        case .settings: return "gearshape"
        }
    }

    var accessibilityID: String {
        "drawerItem_\(rawValue)"
    }
}

struct ShellTopBar<Trailing: View>: View {
    let title: String
    let onOpenDrawer: (() -> Void)?
    @ViewBuilder let trailing: () -> Trailing

    init(
        title: String,
        onOpenDrawer: (() -> Void)? = nil,
        @ViewBuilder trailing: @escaping () -> Trailing = { EmptyView() }
    ) {
        self.title = title
        self.onOpenDrawer = onOpenDrawer
        self.trailing = trailing
    }

    var body: some View {
        HStack(spacing: 4) {
            if let onOpenDrawer {
                Button(action: onOpenDrawer) {
                    Image(systemName: "line.3.horizontal")
                        .font(.system(size: 19, weight: .medium))
                        .foregroundStyle(SentinelShellPalette.primaryText)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel("選單")
                .accessibilityIdentifier("drawerMenuButton")
            } else {
                Color.clear
                    .frame(width: 16, height: 44)
            }

            Text(title)
                .font(.headline.weight(.semibold))
                .foregroundStyle(SentinelShellPalette.primaryText)
                .lineLimit(1)
                .accessibilityAddTraits(.isHeader)

            Spacer(minLength: 8)

            trailing()
        }
        .frame(maxWidth: .infinity, minHeight: 44)
        .padding(.horizontal, 4)
        .background(SentinelShellPalette.background)
    }
}

struct RootView: View {
    @ObservedObject var appState: AppState
    @State private var selectedDestination: AppDestination = .cards
    @State private var isDrawerOpen = false
    @State private var isConnectionDetailPresented = false

    var body: some View {
        ZStack(alignment: .leading) {
            SentinelShellPalette.background
                .ignoresSafeArea()

            ZStack {
                NavigationStack {
                    ZStack {
                        SentinelShellPalette.background
                            .ignoresSafeArea()

                        VStack(spacing: 0) {
                            if appState.isDemoMode {
                                DemoModeBanner {
                                    appState.exitDemoMode()
                                }
                            }

                            if selectedDestination == .cards {
                                ShellTopBar(
                                    title: appState.isDemoMode ? "Demo · Gate 卡片" : "Gate 卡片",
                                    onOpenDrawer: openDrawer
                                ) {
                                    ConnectionStatusPill(
                                        presentation: appState.connectionStatusPresentation
                                    ) {
                                        isConnectionDetailPresented = true
                                    }
                                    .padding(.trailing, 8)
                                }
                            } else {
                                Color.clear
                                    .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                            }

                            ZStack(alignment: .top) {
                                SentinelWebView(
                                    events: appState.displayEvents,
                                    themeID: appState.themeID,
                                    swapSwipeDirection: appState.swapSwipeDirection,
                                    cardRenderRevision: appState.cardRenderRevision,
                                    onSignDecision: { request in
                                        Task {
                                            await appState.signDecision(request: request)
                                        }
                                    },
                                    onOpenEvent: { request in
                                        appState.openEvent(id: request.id)
                                    },
                                    onRejectMessage: { error, method in
                                        appState.setStatusBanner(
                                            "Bridge 拒絕未知或無效呼叫 \(method): \(error)",
                                            isError: true
                                        )
                                    }
                                )
                                .background(SentinelShellPalette.background)

                                if let banner = appState.statusBanner {
                                    statusBannerOverlay(banner, isError: appState.statusBannerIsError)
                                        .transition(.move(edge: .top).combined(with: .opacity))
                                }
                            }
                            .animation(.easeInOut(duration: 0.2), value: appState.statusBanner)
                        }
                    }
                    .toolbar(.hidden, for: .navigationBar)
                }
                .opacity(selectedDestination == .cards ? 1 : 0)
                .allowsHitTesting(selectedDestination == .cards)
                .accessibilityHidden(selectedDestination != .cards)

                NavigationStack {
                    DecisionHistoryView(
                        appState: appState,
                        onOpenDrawer: openDrawer,
                        isTopBarActive: selectedDestination == .history
                    )
                }
                .opacity(selectedDestination == .history ? 1 : 0)
                .allowsHitTesting(selectedDestination == .history)
                .accessibilityHidden(selectedDestination != .history)

                NavigationStack {
                    SettingsView(
                        appState: appState,
                        onOpenDrawer: openDrawer,
                        isTopBarActive: selectedDestination == .settings
                    )
                }
                .opacity(selectedDestination == .settings ? 1 : 0)
                .allowsHitTesting(selectedDestination == .settings)
                .accessibilityHidden(selectedDestination != .settings)
            }
            .disabled(isDrawerOpen)
            .accessibilityHidden(isDrawerOpen)

            if isDrawerOpen {
                Color.black.opacity(0.45)
                    .ignoresSafeArea()
                    .onTapGesture {
                        closeDrawer()
                    }
                    .accessibilityLabel("關閉選單")
                    .accessibilityAddTraits(.isButton)
                    .accessibilityIdentifier("drawerBackdrop")
                    .accessibilityAction(.escape) {
                        closeDrawer()
                    }
                    .transition(.opacity)
                    .zIndex(10)

                drawerMenu
                    .transition(.move(edge: .leading))
                    .zIndex(20)
            }
        }
        .preferredColorScheme(.dark)
        .sheet(item: $appState.selectedEventForDetail) { event in
            EventDetailStubView(event: event, appState: appState)
                .preferredColorScheme(.dark)
        }
        .sheet(isPresented: $isConnectionDetailPresented) {
            ConnectionStatusDetailSheet(presentation: appState.connectionStatusPresentation)
                .presentationDetents([.height(290), .medium])
                .preferredColorScheme(.dark)
        }
    }

    private var drawerMenu: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text(appState.isDemoMode ? "Demo" : "Sentinel")
                    .font(.title2.bold())
                    .foregroundStyle(appState.isDemoMode ? .orange : .primary)
                Text(appState.isDemoMode ? "Offline Demo Mode" : "Gate Client")
                    .font(.caption)
                    .foregroundStyle(appState.isDemoMode ? .orange.opacity(0.9) : .secondary)
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 16)

            Divider()

            VStack(spacing: 4) {
                ForEach(AppDestination.allCases) { destination in
                    let isSelected = selectedDestination == destination
                    Button {
                        selectedDestination = destination
                        closeDrawer()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: destination.systemImage)
                                .font(.body.weight(isSelected ? .semibold : .regular))
                                .frame(width: 24)
                            Text(destination.label)
                                .font(.body.weight(isSelected ? .semibold : .regular))
                            Spacer()
                            if isSelected {
                                Circle()
                                    .fill(Color.accentColor)
                                    .frame(width: 6, height: 6)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(isSelected ? Color.accentColor : Color.primary)
                        .background(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.clear)
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier(destination.accessibilityID)
                }
            }
            .padding(12)

            Divider()
                .padding(.horizontal, 12)

            VStack(spacing: 4) {
                if !appState.isDemoMode {
                    Button {
                        appState.simulateIncomingGateEvent()
                        selectedDestination = .cards
                        closeDrawer()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "plus.bubble")
                                .font(.body)
                                .frame(width: 24)
                            Text("模擬事件")
                                .font(.body)
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(Color.primary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("drawerItem_simulateEvent")
                }

                Button {
                    appState.themeID = appState.themeID == .styleB ? .styleA : .styleB
                    closeDrawer()
                } label: {
                    HStack(spacing: 12) {
                        Image(systemName: "paintbrush")
                            .font(.body)
                            .frame(width: 24)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("主題")
                                .font(.body)
                            Text(appState.themeID.displayName)
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Image(systemName: "arrow.left.arrow.right")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .foregroundStyle(Color.primary)
                }
                .buttonStyle(.plain)
                .accessibilityIdentifier("drawerItem_theme")

                if appState.isDemoMode {
                    Divider()
                        .padding(.vertical, 8)

                    Button {
                        closeDrawer()
                        appState.exitDemoMode()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "rectangle.portrait.and.arrow.right")
                                .font(.body)
                                .frame(width: 24)
                            Text("Exit Demo")
                                .font(.body.weight(.semibold))
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(.orange)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("drawerItem_exitDemo")
                }
            }
            .padding(12)

            Spacer()
        }
        .frame(width: 250, alignment: .leading)
        .frame(maxHeight: .infinity)
        .background(SentinelShellPalette.background.ignoresSafeArea())
        .overlay(alignment: .trailing) {
            Rectangle()
                .fill(SentinelShellPalette.hairline)
                .frame(width: 0.5)
                .ignoresSafeArea()
        }
        .shadow(color: Color.black.opacity(0.28), radius: 14, x: 4, y: 0)
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("drawerMenu")
        .accessibilityAction(.escape) {
            closeDrawer()
        }
    }

    @ViewBuilder
    private func statusBannerOverlay(_ banner: String, isError: Bool) -> some View {
        HStack(spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .font(.caption)
                .foregroundStyle(isError ? .red : .green)
            Text(banner)
                .font(.caption)
                .foregroundStyle(.primary)
                .lineLimit(2)
            Spacer(minLength: 4)
            Button {
                withAnimation(.easeInOut(duration: 0.18)) {
                    appState.dismissStatusBanner()
                }
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 16))
                    .foregroundStyle(SentinelShellPalette.secondaryText)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("關閉提示")
            .accessibilityIdentifier("dismissStatusBannerButton")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 2)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(SentinelShellPalette.surface.opacity(0.96))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(isError ? Color.red.opacity(0.45) : SentinelShellPalette.hairline, lineWidth: 1)
                )
        )
        .shadow(color: .black.opacity(0.22), radius: 6, y: 2)
        .padding(.horizontal, 12)
        .padding(.top, 8)
    }

    private func openDrawer() {
        withAnimation(.easeInOut(duration: 0.22)) {
            isDrawerOpen = true
        }
    }

    private func closeDrawer() {
        withAnimation(.easeInOut(duration: 0.22)) {
            isDrawerOpen = false
        }
    }
}

struct DemoModeBanner: View {
    let onExit: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Text("DEMO")
                .font(.caption2.weight(.heavy))
                .foregroundStyle(.black)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule().fill(Color.orange))

            Text("Offline sample data · never transmitted")
                .font(.caption.weight(.medium))
                .foregroundStyle(.orange)
                .lineLimit(1)

            Spacer(minLength: 4)

            Button("Exit", action: onExit)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.black)
                .padding(.horizontal, 10)
                .padding(.vertical, 4)
                .background(Capsule().fill(Color.orange.opacity(0.95)))
                .accessibilityIdentifier("exitDemoModeButton")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 6)
        .frame(maxWidth: .infinity)
        .background(Color.orange.opacity(0.16))
        .overlay(alignment: .bottom) {
            Rectangle()
                .fill(Color.orange.opacity(0.45))
                .frame(height: 0.5)
        }
        .accessibilityElement(children: .contain)
        .accessibilityIdentifier("demoModeBanner")
    }
}

private struct EventDetailStubView: View {
    let event: GateEvent
    @ObservedObject var appState: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var isSigning = false
    @State private var isExpired: Bool

    init(event: GateEvent, appState: AppState) {
        self.event = event
        self.appState = appState
        self._isExpired = State(initialValue: event.isExpired(at: appState.nowProvider()))
    }

    var body: some View {
        ZStack {
            SentinelShellPalette.background
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if appState.isDemoMode {
                    DemoModeBanner {
                        dismiss()
                        appState.exitDemoMode()
                    }
                }

                ShellTopBar(title: appState.isDemoMode ? "Demo · 事件詳情" : "事件詳情 [STUB]") {
                    Button("關閉") { dismiss() }
                        .buttonStyle(.plain)
                        .foregroundStyle(SentinelShellPalette.primaryText)
                        .padding(.horizontal, 12)
                        .frame(minWidth: 44, minHeight: 44)
                        .contentShape(Rectangle())
                        .accessibilityIdentifier("detailCloseButton")
                }

                if isExpired {
                    HStack(spacing: 8) {
                        Image(systemName: "clock.badge.exclamationmark")
                            .foregroundStyle(.red)
                        Text(GateEvent.expiredMessage)
                            .font(.subheadline.weight(.semibold))
                            .foregroundStyle(.red)
                        Spacer()
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .frame(maxWidth: .infinity)
                    .background(Color.red.opacity(0.14))
                    .accessibilityIdentifier("detailExpiredBanner")
                }

                List {
                    Section("事件摘要") {
                        if appState.isDemoMode || event.id.hasPrefix("evt_demo_") {
                            LabeledContent("模式") {
                                Text("DEMO · Local only")
                                    .font(.caption.bold())
                                    .foregroundStyle(.orange)
                            }
                        }
                        LabeledContent("ID", value: event.id)
                        LabeledContent("動作 (action)", value: event.action)
                        LabeledContent("目標 (target)", value: event.target)
                        if let visibilityLabel = event.visibilityDisplayLabel {
                            LabeledContent("可見度 (visibility)", value: visibilityLabel)
                        }
                        LabeledContent("呼叫者 (caller)", value: event.caller)
                        LabeledContent("風險 (risk)", value: event.risk.displayLabel)
                    }
                    .listRowBackground(SentinelShellPalette.surface)

                    Section("標題與理由") {
                        Text(event.title).font(.headline)
                        if event.isReasonMissing {
                            Text("未提供理由")
                                .font(.subheadline.bold())
                                .foregroundStyle(.orange)
                        } else {
                            VStack(alignment: .leading, spacing: 4) {
                                Text("理由（agent 自述）")
                                    .font(.caption.bold())
                                    .foregroundStyle(.secondary)
                                Text(verbatim: "「\(event.reason.trimmingCharacters(in: .whitespacesAndNewlines))」")
                                    .font(.subheadline)
                            }
                        }
                    }
                    .listRowBackground(SentinelShellPalette.surface)

                    Section("掃描結果（類別 × 次數）") {
                        if event.scan.isEmpty {
                            Text("無命中").foregroundStyle(.green)
                        } else {
                            ForEach(event.scan.sortedHits, id: \.category) { hit in
                                LabeledContent(hit.category, value: "× \(hit.count)")
                            }
                            if event.scan.escalated {
                                LabeledContent("升級風險", value: "已升級")
                                    .foregroundStyle(.red)
                            }
                        }
                    }
                    .listRowBackground(SentinelShellPalette.surface)

                    if let payload = event.payload, !payload.fields.isEmpty {
                        Section(DecodedPayload.untrustedSectionHeading) {
                            ForEach(Array(payload.fields.enumerated()), id: \.offset) { _, field in
                                PayloadFieldRow(field: field)
                            }
                            if payload.truncated {
                                Text("（伺服器已截斷超長內容）")
                                    .font(.caption)
                                    .foregroundStyle(.orange)
                            }
                        }
                        .listRowBackground(SentinelShellPalette.surface)
                    } else {
                        Section(DecodedPayload.untrustedSectionHeading) {
                            Text("引用：\(event.bodyRef ?? "none")")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                            Text("此事件未附帶解碼後的請求內容。")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .listRowBackground(SentinelShellPalette.surface)
                    }
                }
                .scrollContentBackground(.hidden)
                .background(SentinelShellPalette.background)
            }
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 12) {
                    Button {
                        if isExpired || event.isExpired(at: appState.nowProvider()) {
                            isExpired = true
                            appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                            return
                        }
                        Task {
                            isSigning = true
                            await appState.signDecision(
                                request: SignDecisionRequest(eventId: event.id, decision: .approve)
                            )
                            isSigning = false
                            if event.isExpired(at: appState.nowProvider()) {
                                isExpired = true
                            } else if !appState.events.contains(where: { $0.id == event.id }) {
                                dismiss()
                            }
                        }
                    } label: {
                        Text(isSigning ? "驗證中..." : "✓")
                            .fontWeight(.bold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.green)
                    .accessibilityIdentifier("detailApproveButton")
                    .disabled(isSigning || isExpired)

                    Button {
                        if isExpired || event.isExpired(at: appState.nowProvider()) {
                            isExpired = true
                            appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                            return
                        }
                        Task {
                            isSigning = true
                            await appState.signDecision(
                                request: SignDecisionRequest(eventId: event.id, decision: .deny)
                            )
                            isSigning = false
                            if event.isExpired(at: appState.nowProvider()) {
                                isExpired = true
                            } else if !appState.events.contains(where: { $0.id == event.id }) {
                                dismiss()
                            }
                        }
                    } label: {
                        Text("✗")
                            .fontWeight(.bold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(.red)
                    .accessibilityIdentifier("detailRejectButton")
                    .disabled(isSigning || isExpired)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(SentinelShellPalette.background)
                .overlay(alignment: .top) {
                    Rectangle()
                        .fill(SentinelShellPalette.hairline)
                        .frame(height: 0.5)
                }
            }
        }
        .preferredColorScheme(.dark)
        .task(id: event.id) {
            if event.isExpired(at: appState.nowProvider()) {
                isExpired = true
                appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                return
            }
            while !Task.isCancelled && !isExpired {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled else { break }
                if event.isExpired(at: appState.nowProvider()) {
                    isExpired = true
                    appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                    break
                }
            }
        }
    }
}

private struct PayloadFieldRow: View {
    let field: PayloadField

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(verbatim: field.label)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            Text(verbatim: DecodedPayload.quoteLinesForDisplay(field.value))
                .font(.footnote.monospaced())
                .foregroundStyle(SentinelShellPalette.primaryText)
                .textSelection(.enabled)
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(8)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(Color(red: 0.067, green: 0.082, blue: 0.110))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(Color(red: 0.20, green: 0.255, blue: 0.333), lineWidth: 1)
                )
        }
        .padding(.vertical, 4)
    }
}

struct SentinelWebView: UIViewRepresentable {
    let events: [GateEvent]
    let themeID: ThemeID
    let swapSwipeDirection: Bool
    let cardRenderRevision: Int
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
        webView.backgroundColor = SentinelShellPalette.uiBackground
        webView.scrollView.backgroundColor = SentinelShellPalette.uiBackground

        context.coordinator.lastThemeID = themeID
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastEvents = events
        context.coordinator.lastCardRenderRevision = cardRenderRevision

        if let url = Bundle.main.url(forResource: "placeholder-card", withExtension: "html") {
            webView.loadFileURL(url, allowingReadAccessTo: url.deletingLastPathComponent())
        } else {
            webView.loadHTMLString("<p style='color:white;padding:16px'>Missing placeholder-card.html</p>", baseURL: nil)
        }
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        let needsPush = context.coordinator.shouldPushState(
            events: events,
            themeID: themeID,
            swapSwipeDirection: swapSwipeDirection,
            cardRenderRevision: cardRenderRevision
        )
        context.coordinator.lastThemeID = themeID
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastEvents = events
        context.coordinator.lastCardRenderRevision = cardRenderRevision
        guard context.coordinator.didFinishLoading, needsPush else { return }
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
        var lastCardRenderRevision: Int = 0

        func shouldPushState(
            events: [GateEvent],
            themeID: ThemeID,
            swapSwipeDirection: Bool,
            cardRenderRevision: Int
        ) -> Bool {
            lastEvents != events
                || lastThemeID != themeID
                || lastSwapSwipeDirection != swapSwipeDirection
                || lastCardRenderRevision != cardRenderRevision
        }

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
            if let js = SentinelBridge.setEventsJavaScript(events: lastEvents) {
                webView.evaluateJavaScript(js)
            }
            webView.evaluateJavaScript(SentinelBridge.applyThemeJavaScript(themeId: lastThemeID))
            webView.evaluateJavaScript(SentinelBridge.setSwipeConfigJavaScript(swapSwipeDirection: lastSwapSwipeDirection))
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


private struct ConnectionStatusPill: View {
    let presentation: ConnectionStatusPresentation
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            HStack(spacing: 6) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                Text(presentation.endpointShortLabel)
                    .font(.caption.weight(.medium))
                    .foregroundStyle(SentinelShellPalette.primaryText)
                    .lineLimit(1)
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 5)
            .background(Color(white: 0.14))
            .overlay(
                Capsule()
                    .stroke(Color(white: 0.24), lineWidth: 1)
            )
            .clipShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Connection status: \(presentation.chipText)")
        .accessibilityIdentifier("connectionStatusPill")
    }

    private var dotColor: Color {
        switch presentation.tone {
        case .green: return Color(red: 0x22/255, green: 0xC5/255, blue: 0x5E/255)
        case .amber: return Color(red: 0xF5/255, green: 0x9E/255, blue: 0x0B/255)
        case .red:   return Color(red: 0xEF/255, green: 0x44/255, blue: 0x44/255)
        case .grey:  return Color(red: 0x9C/255, green: 0xA3/255, blue: 0xAF/255)
        }
    }
}

private struct ConnectionStatusDetailSheet: View {
    let presentation: ConnectionStatusPresentation
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: 14) {
                HStack(spacing: 8) {
                    Circle()
                        .fill(dotColor)
                        .frame(width: 10, height: 10)
                    Text(presentation.statusLabel)
                        .font(.headline)
                        .foregroundStyle(.white)
                }

                detailRow(label: "Endpoint", value: presentation.endpointDisplayURL)
                detailRow(label: "Transport", value: presentation.transportLabel)
                detailRow(label: "Last connected", value: presentation.lastConnectedText)
                if let error = presentation.lastErrorText {
                    detailRow(label: "Last error", value: error, valueColor: Color(red: 0xFC/255, green: 0xA5/255, blue: 0xA5/255))
                }

                Spacer(minLength: 0)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(SentinelShellPalette.background)
            .navigationTitle("Connection Status")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private func detailRow(label: String, value: String, valueColor: Color = .primary) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(value)
                .font(.subheadline)
                .foregroundStyle(valueColor)
                .textSelection(.enabled)
        }
    }

    private var dotColor: Color {
        switch presentation.tone {
        case .green: return Color(red: 0x22/255, green: 0xC5/255, blue: 0x5E/255)
        case .amber: return Color(red: 0xF5/255, green: 0x9E/255, blue: 0x0B/255)
        case .red:   return Color(red: 0xEF/255, green: 0x44/255, blue: 0x44/255)
        case .grey:  return Color(red: 0x9C/255, green: 0xA3/255, blue: 0xAF/255)
        }
    }
}
