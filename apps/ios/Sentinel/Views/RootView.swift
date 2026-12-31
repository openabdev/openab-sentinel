import SwiftUI
import WebKit

enum AppDestination: String, CaseIterable, Identifiable {
    case cards
    case history
    case stats
    case settings

    var id: String { rawValue }

    func localizedLabel(_ language: AppLanguage) -> String {
        switch self {
        case .cards: return L10n.t("nav_cards", language)
        case .history: return L10n.t("nav_history", language)
        case .stats: return L10n.t("nav_stats", language)
        case .settings: return L10n.t("nav_settings", language)
        }
    }

    var label: String {
        localizedLabel(.default)
    }

    var systemImage: String {
        switch self {
        case .cards: return "rectangle.stack"
        case .history: return "clock.arrow.circlepath"
        case .stats: return "chart.bar.xaxis"
        case .settings: return "gearshape"
        }
    }

    var accessibilityID: String {
        "drawerItem_\(rawValue)"
    }
}

struct ShellTopBar<Subhead: View, Trailing: View>: View {
    @Environment(\.sentinelPalette) private var palette
    let title: String
    let onOpenDrawer: (() -> Void)?
    var menuAccessibilityLabel: String = "選單"
    @ViewBuilder let subhead: () -> Subhead
    @ViewBuilder let trailing: () -> Trailing

    init(
        title: String,
        onOpenDrawer: (() -> Void)? = nil,
        menuAccessibilityLabel: String = "選單",
        @ViewBuilder subhead: @escaping () -> Subhead = { EmptyView() },
        @ViewBuilder trailing: @escaping () -> Trailing = { EmptyView() }
    ) {
        self.title = title
        self.onOpenDrawer = onOpenDrawer
        self.menuAccessibilityLabel = menuAccessibilityLabel
        self.subhead = subhead
        self.trailing = trailing
    }

    var body: some View {
        HStack(alignment: .center, spacing: 4) {
            if let onOpenDrawer {
                Button(action: onOpenDrawer) {
                    Image(systemName: "line.3.horizontal")
                        .font(.system(size: 19, weight: .medium))
                        .foregroundStyle(palette.textPrimary)
                        .frame(width: 44, height: 44)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityLabel(menuAccessibilityLabel)
                .accessibilityIdentifier("drawerMenuButton")
            } else {
                Color.clear
                    .frame(width: 16, height: 44)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.system(size: 18, weight: .bold))
                    .foregroundStyle(palette.titleText)
                    .lineLimit(1)
                    .truncationMode(.tail)
                    .accessibilityAddTraits(.isHeader)

                subhead()
            }

            Spacer(minLength: 8)

            trailing()
        }
        .frame(maxWidth: .infinity, minHeight: 44)
        .padding(.leading, 4)
        .padding(.trailing, 12)
        .padding(.vertical, 6)
        .background(palette.surfaceBackground)
    }
}

struct RootView: View {
    static let statusBannerAlignment: Alignment = .bottom
    static let statusBannerTransitionEdge: Edge = .bottom

    @ObservedObject var appState: AppState
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark
    @State private var selectedDestination: AppDestination = .cards
    @State private var isDrawerOpen = false
    @State private var isConnectionDetailPresented = false

    var body: some View {
        ZStack(alignment: .leading) {
            palette.appBackground
                .ignoresSafeArea()

            ZStack {
                NavigationStack {
                    ZStack {
                        palette.appBackground
                            .ignoresSafeArea()

                        VStack(spacing: 0) {
                            if appState.isDemoMode {
                                DemoModeBanner(language: appState.appLanguage) {
                                    appState.exitDemoMode()
                                }
                            }

                            if selectedDestination == .cards {
                                ShellTopBar(
                                    title: L10n.t("app_name", appState.appLanguage),
                                    onOpenDrawer: openDrawer,
                                    menuAccessibilityLabel: L10n.t("action_menu", appState.appLanguage),
                                    subhead: {
                                        ConnectionStatusPill(
                                            presentation: appState.connectionStatusPresentation
                                        ) {
                                            isConnectionDetailPresented = true
                                        }
                                    }
                                )
                            } else {
                                Color.clear
                                    .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                            }

                            ZStack(alignment: .top) {
                                SentinelWebView(
                                    events: appState.displayEvents,
                                    themeID: appState.themeID,
                                    appTheme: appState.appTheme,
                                    appearanceMode: appState.appearanceMode,
                                    isDark: isDark,
                                    swapSwipeDirection: appState.swapSwipeDirection,
                                    language: appState.appLanguage,
                                    cardRenderRevision: appState.cardRenderRevision,
                                    onSignDecision: { request in
                                        Task {
                                            await appState.signDecision(request: request)
                                        }
                                    },
                                    onOpenEvent: { request in
                                        appState.openEvent(id: request.id)
                                    },
                                    onDismissExpired: { request in
                                        appState.dismissRetainedExpired(eventId: request.id)
                                    },
                                    onRejectMessage: { error, method in
                                        appState.setStatusBanner(
                                            L10n.f("banner_bridge_rejected", appState.appLanguage, method, "\(error)"),
                                            isError: true
                                        )
                                    }
                                )
                                .background(palette.appBackground)
                                .allowsHitTesting(appState.selectedEventForDetail == nil)
                                .accessibilityHidden(appState.selectedEventForDetail != nil)

                                if let expandedEvent = appState.selectedEventForDetail {
                                    InlineExpandedCardView(
                                        event: expandedEvent,
                                        appState: appState,
                                        onCollapse: {
                                            withAnimation(.spring(response: 0.28, dampingFraction: 0.86)) {
                                                appState.selectedEventForDetail = nil
                                            }
                                        }
                                    )
                                    .id(expandedEvent.id)
                                    .environment(\.sentinelPalette, palette)
                                    .environment(\.sentinelIsDark, isDark)
                                    .transition(.opacity.combined(with: .scale(scale: 0.98, anchor: .top)))
                                    .zIndex(5)
                                }

                            }
                            .overlay(alignment: Self.statusBannerAlignment) {
                                if let banner = appState.statusBanner {
                                    statusBannerOverlay(banner, isError: appState.statusBannerIsError)
                                        .transition(.move(edge: Self.statusBannerTransitionEdge).combined(with: .opacity))
                                        .zIndex(6)
                                }
                            }
                            .animation(.easeInOut(duration: 0.2), value: appState.statusBanner)
                            .animation(.spring(response: 0.28, dampingFraction: 0.86), value: appState.selectedEventForDetail?.id)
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
                        isTopBarActive: selectedDestination == .history,
                        onShowConnectionDetail: { isConnectionDetailPresented = true }
                    )
                }
                .opacity(selectedDestination == .history ? 1 : 0)
                .allowsHitTesting(selectedDestination == .history)
                .accessibilityHidden(selectedDestination != .history)

                NavigationStack {
                    StatsView(
                        appState: appState,
                        onOpenDrawer: openDrawer,
                        isTopBarActive: selectedDestination == .stats,
                        onShowConnectionDetail: { isConnectionDetailPresented = true }
                    )
                }
                .opacity(selectedDestination == .stats ? 1 : 0)
                .allowsHitTesting(selectedDestination == .stats)
                .accessibilityHidden(selectedDestination != .stats)

                NavigationStack {
                    SettingsView(
                        appState: appState,
                        onOpenDrawer: openDrawer,
                        isTopBarActive: selectedDestination == .settings,
                        onShowConnectionDetail: { isConnectionDetailPresented = true }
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
                    .accessibilityLabel(L10n.t("action_close_menu", appState.appLanguage))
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
        .preferredColorScheme(appState.appearanceMode.colorScheme)
        .sheet(isPresented: $isConnectionDetailPresented) {
            ConnectionStatusDetailSheet(presentation: appState.connectionStatusPresentation)
                .presentationDetents([.height(290), .medium])
                .environment(\.sentinelPalette, palette)
                .environment(\.sentinelIsDark, isDark)
                .environment(\.colorScheme, isDark ? .dark : .light)
                .preferredColorScheme(appState.appearanceMode.colorScheme)
        }
    }

    private var drawerMenu: some View {
        VStack(alignment: .leading, spacing: 0) {
            VStack(alignment: .leading, spacing: 4) {
                Text(appState.isDemoMode ? "Demo" : L10n.t("app_name", appState.appLanguage))
                    .font(.title2.bold())
                    .foregroundStyle(appState.isDemoMode ? SentinelSemanticColors.warningText(isDark: isDark) : palette.titleText)
                Text(L10n.t(appState.isDemoMode ? "drawer_subtitle_demo" : "drawer_subtitle_live", appState.appLanguage))
                    .font(.caption)
                    .foregroundStyle(appState.isDemoMode ? SentinelSemanticColors.warningText(isDark: isDark) : palette.textSecondary)
            }
            .padding(.horizontal, 20)
            .padding(.top, 20)
            .padding(.bottom, 16)

            Rectangle()
                .fill(palette.divider)
                .frame(height: 0.5)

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
                            Text(destination.localizedLabel(appState.appLanguage))
                                .font(.body.weight(isSelected ? .semibold : .regular))
                            Spacer()
                            if isSelected {
                                Circle()
                                    .fill(palette.primary)
                                    .frame(width: 6, height: 6)
                            }
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(isSelected ? palette.primary : palette.textPrimary)
                        .background(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(isSelected ? palette.selectedSurface : Color.clear)
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier(destination.accessibilityID)
                }
            }
            .padding(12)

            Rectangle()
                .fill(palette.divider)
                .frame(height: 0.5)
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
                            Text(L10n.t("drawer_simulate_event", appState.appLanguage))
                                .font(.body)
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(palette.textPrimary)
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("drawerItem_simulateEvent")
                }

                if appState.isDemoMode {
                    Rectangle()
                        .fill(palette.divider)
                        .frame(height: 0.5)
                        .padding(.vertical, 8)

                    Button {
                        closeDrawer()
                        appState.exitDemoMode()
                    } label: {
                        HStack(spacing: 12) {
                            Image(systemName: "rectangle.portrait.and.arrow.right")
                                .font(.body)
                                .frame(width: 24)
                            Text(L10n.t("drawer_exit_demo", appState.appLanguage))
                                .font(.body.weight(.semibold))
                            Spacer()
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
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
        .background(palette.surfaceBackground.ignoresSafeArea())
        .overlay(alignment: .trailing) {
            Rectangle()
                .fill(palette.divider)
                .frame(width: 0.5)
                .ignoresSafeArea()
        }
        .shadow(color: Color.black.opacity(isDark ? 0.28 : 0.14), radius: 14, x: 4, y: 0)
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
                .foregroundStyle(palette.textPrimary)
                .lineLimit(2)
            Spacer(minLength: 4)
            Button {
                withAnimation(.easeInOut(duration: 0.18)) {
                    appState.dismissStatusBanner()
                }
            } label: {
                Image(systemName: "xmark.circle.fill")
                    .font(.system(size: 16))
                    .foregroundStyle(palette.textSecondary)
                    .frame(minWidth: 44, minHeight: 44)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(L10n.t("action_dismiss_banner", appState.appLanguage))
            .accessibilityIdentifier("dismissStatusBannerButton")
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 2)
        .background(
            RoundedRectangle(cornerRadius: 10)
                .fill(palette.surfaceBackground.opacity(0.96))
                .overlay(
                    RoundedRectangle(cornerRadius: 10)
                        .stroke(isError ? Color.red.opacity(0.45) : palette.surfaceBorder, lineWidth: 1)
                )
        )
        .shadow(color: .black.opacity(0.22), radius: 6, y: 2)
        .padding(.horizontal, 12)
        .padding(.bottom, 12)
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
    @Environment(\.sentinelIsDark) private var isDark
    var language: AppLanguage = .default
    let onExit: () -> Void

    var body: some View {
        HStack(spacing: 8) {
            Text(L10n.t("demo_badge", language))
                .font(.caption2.weight(.heavy))
                .foregroundStyle(.black)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Capsule().fill(Color.orange))

            Text(L10n.t("demo_banner_text", language))
                .font(.caption.weight(.medium))
                .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                .lineLimit(1)

            Spacer(minLength: 4)

            Button(L10n.t("action_exit", language), action: onExit)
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

/// Pure, unit-testable state for `InlineExpandedCardView` (`#329` R1 fixes).
/// Guarantees `dragOffsetX` resets on every non-completion outcome, guards delayed
/// swipe callbacks against stale event/generation, and resets cleanly on A→B switches.
struct InlineExpandedCardState: Equatable {
    var activeEventId: String
    var isExpired: Bool
    var isSigning: Bool = false
    var dragOffsetX: CGFloat = 0
    var isDraggingHorizontally: Bool = false
    var swipeFeedback: String? = nil
    var swipeGeneration: Int = 0
    var showRawPayload: Bool = false
    var isPayloadExpanded: Bool = false

    init(eventId: String, isExpired: Bool) {
        self.activeEventId = eventId
        self.isExpired = isExpired
    }

    mutating func resetDrag() {
        dragOffsetX = 0
        isDraggingHorizontally = false
        swipeGeneration &+= 1
    }

    mutating func markExpired() {
        isExpired = true
        isSigning = false
        resetDrag()
    }

    mutating func resetForEvent(id: String, isExpired: Bool) {
        activeEventId = id
        self.isExpired = isExpired
        isSigning = false
        swipeFeedback = nil
        showRawPayload = false
        isPayloadExpanded = false
        resetDrag()
    }

    mutating func togglePayloadExpanded() {
        isPayloadExpanded.toggle()
    }

    mutating func applySameEventUpdate(risk: GateEvent.RiskLevel, isExpired: Bool) {
        if isExpired {
            markExpired()
            return
        }
        if risk == .red && (isDraggingHorizontally || dragOffsetX != 0) {
            resetDrag()
        }
    }

    mutating func beginSwipeDecision() -> Int {
        isDraggingHorizontally = false
        swipeGeneration &+= 1
        return swipeGeneration
    }

    func shouldExecuteDelayedDecision(eventId: String, generation: Int) -> Bool {
        activeEventId == eventId && swipeGeneration == generation && !isExpired
    }

    mutating func finishDecision(eventStillPending: Bool, expiredNow: Bool) {
        isSigning = false
        if expiredNow {
            markExpired()
        } else if eventStillPending {
            resetDrag()
        }
    }

    mutating func toggleRawPayload() {
        showRawPayload.toggle()
    }
}

struct InlineExpandedCardView: View {
    let event: GateEvent
    @ObservedObject var appState: AppState
    let onCollapse: () -> Void
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark

    @State private var cardState: InlineExpandedCardState

    init(
        event: GateEvent,
        appState: AppState,
        initialState: InlineExpandedCardState? = nil,
        onCollapse: @escaping () -> Void
    ) {
        self.event = event
        self.appState = appState
        self.onCollapse = onCollapse
        self._cardState = State(
            initialValue: initialState ?? InlineExpandedCardState(
                eventId: event.id,
                isExpired: event.isExpired(at: appState.nowProvider())
            )
        )
    }

    private var isLocked: Bool {
        event.risk == .red
    }

    private var isExpired: Bool {
        cardState.isExpired
    }

    private var cardBackground: Color {
        isExpired
            ? palette.appBackground
            : palette.surfaceBackground
    }

    private var cardBorderColor: Color {
        isExpired
            ? palette.divider
            : palette.surfaceBorder
    }

    private var accentBarColor: Color {
        if isExpired { return palette.textMuted }
        return SentinelSemanticColors.riskColor(event.risk, isDark: isDark)
    }

    private var leftSwipeDecision: DecisionKind {
        appState.swapSwipeDirection ? .deny : .approve
    }

    private var rightSwipeDecision: DecisionKind {
        appState.swapSwipeDirection ? .approve : .deny
    }

    private static let expiryFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium
        return formatter
    }()

    private var expiryDisplayText: String {
        if isExpired {
            return L10n.t("detail_expired_label", appState.appLanguage)
        }
        return L10n.f(
            "detail_expiry_label",
            appState.appLanguage,
            Self.expiryFormatter.string(from: event.expiry)
        )
    }

    private func triggerDecision(_ decision: DecisionKind) {
        if isExpired || event.isExpired(at: appState.nowProvider()) {
            withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                cardState.markExpired()
            }
            appState.discardExpiredEvent(eventId: event.id, showBanner: false)
            return
        }
        guard !cardState.isSigning else { return }
        let targetId = event.id
        Task {
            cardState.isSigning = true
            await appState.signDecision(
                request: SignDecisionRequest(eventId: targetId, decision: decision)
            )
            guard cardState.activeEventId == targetId else { return }
            let expiredNow = event.isExpired(at: appState.nowProvider())
            let stillPending = appState.events.contains(where: { $0.id == targetId })
            if expiredNow {
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.finishDecision(eventStillPending: stillPending, expiredNow: true)
                }
            } else if !stillPending {
                cardState.finishDecision(eventStillPending: false, expiredNow: false)
                onCollapse()
            } else {
                // Failed/cancelled decision: always snap card back on screen (never stranded offscreen)
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.finishDecision(eventStillPending: true, expiredNow: false)
                }
            }
        }
    }

    private var headerBar: some View {
        VStack(spacing: 0) {
            if appState.isDemoMode {
                DemoModeBanner(language: appState.appLanguage) {
                    onCollapse()
                    appState.exitDemoMode()
                }
            }

            HStack(spacing: 8) {
                Text("Sentinel Gate")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(palette.textSecondary)

                if isExpired {
                    Text(L10n.t("detail_expired_label", appState.appLanguage))
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(palette.badgeText)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(palette.badgeBackground))
                } else if appState.isDemoMode || event.id.hasPrefix("evt_demo_") {
                    Text(L10n.t("detail_demo_badge", appState.appLanguage))
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(
                            Capsule().fill(
                                SentinelSemanticColors.riskColor(.orange, isDark: isDark)
                                    .opacity(isDark ? 0.18 : 0.12)
                            )
                        )
                }

                Spacer(minLength: 4)

                Label(event.caller, systemImage: "person")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(isExpired ? palette.textMuted : palette.primary)
                    .lineLimit(1)
            }
            .padding(.horizontal, 14)
            .padding(.top, 12)
            .padding(.bottom, 8)
        }
    }

    private var expiredBanner: some View {
        HStack(spacing: 8) {
            Image(systemName: "clock.badge.exclamationmark")
                .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            Text(L10n.t("detail_expired_banner", appState.appLanguage))
                .font(.caption.weight(.semibold))
                .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            Spacer()
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 8)
        .frame(maxWidth: .infinity)
        .background(SentinelSemanticColors.deny.opacity(isDark ? 0.16 : 0.10))
        .accessibilityIdentifier("detailExpiredBanner")
    }

    private var reasonSection: some View {
        Group {
            if event.isReasonMissing {
                Text(L10n.t("detail_reason_missing", appState.appLanguage))
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(
                        SentinelSemanticColors.riskColor(.orange, isDark: isDark)
                            .opacity(isDark ? 0.14 : 0.10)
                    )
                    .overlay(alignment: .leading) {
                        Rectangle()
                            .fill(SentinelSemanticColors.riskColor(.orange, isDark: isDark))
                            .frame(width: 3)
                    }
            } else {
                VStack(alignment: .leading, spacing: 3) {
                    Text(L10n.t("detail_reason_label", appState.appLanguage))
                        .font(.caption2.weight(.bold))
                        .foregroundStyle(palette.textSecondary)
                    Text(verbatim: "「\(event.reason.trimmingCharacters(in: .whitespacesAndNewlines))」")
                        .font(.subheadline)
                        .italic()
                        .foregroundStyle(palette.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(palette.appBackground)
                .overlay(alignment: .leading) {
                    Rectangle().fill(palette.surfaceBorder).frame(width: 3)
                }
            }
        }
    }

    private var scanSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text(L10n.t("detail_section_scan", appState.appLanguage))
                .font(.caption.weight(.bold))
                .foregroundStyle(palette.textSecondary)

            if let tierSource = event.tierSource, !tierSource.isEmpty {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Text(L10n.t("detail_tier_source_label", appState.appLanguage))
                        .foregroundStyle(palette.textSecondary)
                    Spacer(minLength: 8)
                    Text(tierSource)
                        .font(.subheadline.monospaced().weight(.semibold))
                        .foregroundStyle(palette.textPrimary)
                        .multilineTextAlignment(.trailing)
                        .accessibilityIdentifier("detailTierSourceText")
                }
                .font(.subheadline)
            }

            if event.scan.hits.isEmpty {
                HStack {
                    Text(L10n.t("detail_scan_none", appState.appLanguage))
                        .foregroundStyle(palette.textPrimary)
                    Spacer()
                    Text("×0").monospacedDigit().foregroundStyle(palette.textSecondary)
                }
                .font(.subheadline)
            } else {
                ForEach(event.scan.hits.keys.sorted(), id: \.self) { category in
                    HStack {
                        Text(category.replacingOccurrences(of: "_", with: " "))
                            .foregroundStyle(palette.textPrimary)
                        Spacer()
                        Text("×\(event.scan.hits[category] ?? 0)")
                            .monospacedDigit()
                            .fontWeight(.semibold)
                            .foregroundStyle(palette.textPrimary)
                    }
                    .font(.subheadline)
                }
            }

            if event.scan.escalated {
                HStack {
                    Text(L10n.t("detail_scan_escalated_label", appState.appLanguage))
                    Spacer()
                    Text(L10n.t("detail_scan_escalated_value", appState.appLanguage))
                        .fontWeight(.bold)
                }
                .font(.caption)
                .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            }
        }
        .padding(.top, 6)
        .overlay(alignment: .top) {
            Rectangle().fill(cardBorderColor).frame(height: 0.5)
        }
    }

    private var payloadToggleRow: some View {
        let label = cardState.isPayloadExpanded
            ? L10n.t("detail_payload_collapse", appState.appLanguage)
            : L10n.t("detail_payload_expand", appState.appLanguage)
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.easeInOut(duration: 0.2)) {
                    cardState.togglePayloadExpanded()
                }
            } label: {
                HStack(spacing: 8) {
                    Text(label)
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(isExpired ? palette.textMuted : palette.textPrimary)
                        .lineLimit(1)
                    Spacer(minLength: 8)
                    Image(systemName: cardState.isPayloadExpanded ? "chevron.up" : "chevron.down")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(palette.textSecondary)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 10)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(palette.appBackground)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(cardBorderColor, lineWidth: 1)
                )
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityIdentifier("detailPayloadToggleButton")
            .accessibilityLabel(label)
            .accessibilityValue(cardState.isPayloadExpanded ? "expanded" : "collapsed")
        }
        .padding(.top, 8)
        .overlay(alignment: .top) {
            Rectangle().fill(cardBorderColor).frame(height: 0.5)
        }
    }

    private var payloadHeader: some View {
        Text(L10n.t("detail_payload_heading", appState.appLanguage))
            .font(.caption.weight(.bold))
            .foregroundStyle(palette.textSecondary)
            .frame(maxWidth: .infinity, alignment: .leading)
    }

    private var metadataSection: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(L10n.t("detail_section_summary", appState.appLanguage))
                .font(.caption.weight(.bold))
                .foregroundStyle(palette.textSecondary)
                .padding(.bottom, 2)
            LabeledContent(L10n.t("detail_label_caller", appState.appLanguage), value: event.caller)
            if let ghLogin = event.githubLogin?.trimmingCharacters(in: .whitespacesAndNewlines), !ghLogin.isEmpty {
                LabeledContent(L10n.t("detail_label_github", appState.appLanguage), value: ghLogin)
            }
            LabeledContent(L10n.t("detail_label_id", appState.appLanguage), value: event.id)
            LabeledContent(L10n.t("detail_label_risk", appState.appLanguage), value: L10n.tierBadgeLabel(for: event, appState.appLanguage))
            Text(expiryDisplayText)
                .font(.caption)
                .foregroundStyle(isExpired ? palette.textMuted : palette.textSecondary)
                .accessibilityIdentifier("detailExpiryText")
        }
        .font(.caption)
        .foregroundStyle(palette.textSecondary)
        .padding(.top, 6)
        .overlay(alignment: .top) {
            Rectangle().fill(cardBorderColor).frame(height: 0.5)
        }
    }

    private var scrollableDetailBody: some View {
        ScrollView {
            LazyVStack(alignment: .leading, spacing: 12) {
                let githubTarget = event.githubTargetLink
                let linkColor = isExpired ? palette.textMuted : palette.primary
                VStack(alignment: .leading, spacing: 4) {
                    Text(GitHubTargetLink.attributedString(for: event.action, target: githubTarget, linkColor: linkColor))
                        .font(.title.weight(.heavy))
                        .foregroundStyle(isExpired ? palette.textMuted : palette.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityIdentifier("detailActionHeadline")

                    Text(L10n.tierBadgeLabel(for: event, appState.appLanguage))
                        .font(.caption.weight(.bold))
                        .foregroundStyle(
                            isExpired
                                ? palette.textMuted
                                : SentinelSemanticColors.riskColor(event.risk, isDark: isDark)
                        )
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            Capsule().fill(
                                (isExpired
                                    ? palette.textMuted
                                    : SentinelSemanticColors.riskColor(event.risk, isDark: isDark))
                                    .opacity(isDark ? 0.18 : 0.12)
                            )
                        )
                        .accessibilityIdentifier("detailRiskBadge")

                    HStack(spacing: 6) {
                        Text(event.target)
                            .font(.subheadline.weight(.medium))
                            .foregroundStyle(palette.textSecondary)
                        if let visibilityLabel = L10n.visibilityLabel(event.visibility, appState.appLanguage) {
                            Text("· \(visibilityLabel)")
                                .font(.subheadline)
                                .foregroundStyle(palette.textSecondary)
                        }
                    }
                    .padding(.top, 2)

                    let trimmedTitle = event.title.trimmingCharacters(in: .whitespacesAndNewlines)
                    if !trimmedTitle.isEmpty {
                        Text(GitHubTargetLink.attributedString(for: trimmedTitle, target: githubTarget, linkColor: linkColor))
                            .font(.subheadline)
                            .foregroundStyle(isExpired ? palette.textMuted : palette.textSecondary)
                            .lineLimit(2)
                            .truncationMode(.tail)
                            .padding(.top, 2)
                            .accessibilityIdentifier("detailTitleSubordinate")
                    }

                    Text(expiryDisplayText)
                        .font(.caption)
                        .foregroundStyle(isExpired ? palette.textMuted : palette.textSecondary)
                        .padding(.top, 2)
                }

                reasonSection
                scanSection
                payloadToggleRow

                if cardState.isPayloadExpanded {
                    VStack(alignment: .leading, spacing: 10) {
                        payloadHeader

                        if let payload = event.payload, !payload.fields.isEmpty {
                            ForEach(Array(payload.fields.enumerated()), id: \.offset) { _, field in
                                PayloadFieldRow(
                                    field: field,
                                    payloadKind: payload.kind,
                                    showRaw: cardState.showRawPayload,
                                    language: appState.appLanguage,
                                    onToggleRaw: { cardState.toggleRawPayload() }
                                )
                            }
                            if payload.truncated {
                                Text(L10n.t("detail_payload_truncated", appState.appLanguage))
                                    .font(.caption)
                                    .foregroundStyle(SentinelSemanticColors.warningText(isDark: isDark))
                            }
                        } else {
                            Text(L10n.f("detail_payload_ref", appState.appLanguage, event.bodyRef ?? "none"))
                                .font(.caption.monospaced())
                                .foregroundStyle(palette.textSecondary)
                            Text(L10n.t("detail_payload_empty", appState.appLanguage))
                                .font(.footnote)
                                .foregroundStyle(palette.textSecondary)
                        }
                    }
                    .accessibilityIdentifier("detailPayloadContent")
                }

                metadataSection
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 8)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .environment(\.openURL, OpenURLAction { url in
            guard let validURL = GitHubTargetLink.validatedWebUrl(url) else {
                return .discarded
            }
            UIApplication.shared.open(validURL, options: [:], completionHandler: nil)
            return .handled
        })
        .accessibilityIdentifier("expandedCardScrollView")
    }

    private var stickyActionBar: some View {
        VStack(spacing: 6) {
            if let feedback = cardState.swipeFeedback {
                Text(feedback)
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
                    .multilineTextAlignment(.center)
                    .padding(.horizontal, 4)
            }

            HStack(spacing: 8) {
                Button {
                    triggerDecision(.approve)
                } label: {
                    Text(cardState.isSigning ? L10n.t("detail_verifying", appState.appLanguage) : "✓")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(isExpired || cardState.isSigning ? palette.textMuted : .white)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(isExpired || cardState.isSigning ? palette.selectedSurface : SentinelSemanticColors.approve)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L10n.t("decision_approve_short", appState.appLanguage))
                .accessibilityIdentifier("detailApproveButton")
                .disabled(cardState.isSigning || isExpired)

                Button {
                    triggerDecision(.deny)
                } label: {
                    Text("✗")
                        .font(.subheadline.weight(.bold))
                        .foregroundStyle(isExpired || cardState.isSigning ? palette.textMuted : .white)
                        .frame(maxWidth: .infinity, minHeight: 44)
                        .background(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(isExpired || cardState.isSigning ? palette.selectedSurface : SentinelSemanticColors.deny)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L10n.t("decision_deny_short", appState.appLanguage))
                .accessibilityIdentifier("detailRejectButton")
                .disabled(cardState.isSigning || isExpired)

                Button {
                    onCollapse()
                } label: {
                    Text(L10n.t("action_collapse", appState.appLanguage))
                        .font(.subheadline.weight(.bold))
                        .padding(.horizontal, 14)
                        .frame(minHeight: 44)
                        .foregroundStyle(palette.textPrimary)
                        .background(
                            RoundedRectangle(cornerRadius: 10)
                                .fill(palette.selectedSurface)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 10)
                                .stroke(cardBorderColor, lineWidth: 1)
                        )
                }
                .buttonStyle(.plain)
                .accessibilityLabel(L10n.t("action_collapse", appState.appLanguage))
                .accessibilityIdentifier("detailCloseButton")
            }
        }
        .padding(.horizontal, 14)
        .padding(.top, 10)
        .padding(.bottom, 12)
        .background(cardBackground)
        .overlay(alignment: .top) {
            Rectangle()
                .fill(cardBorderColor)
                .frame(height: 0.5)
        }
    }

    private var swipeStampOverlay: some View {
        let absDx = abs(cardState.dragOffsetX)
        let alpha = min(1.0, max(0.0, Double((absDx - 16) / 70)))
        let isRight = cardState.dragOffsetX > 0
        let intendedDecision = isRight ? rightSwipeDecision : leftSwipeDecision
        let lockedAttempt = isLocked && intendedDecision == .approve
        let stampRisk: GateEvent.RiskLevel = lockedAttempt
            ? .orange
            : (intendedDecision == .approve ? .none : .red)
        let stampColor = SentinelSemanticColors.riskColor(stampRisk, isDark: isDark)

        return Group {
            if !isExpired && absDx > 16 {
                Text(
                    lockedAttempt
                        ? L10n.t("risk_red", appState.appLanguage)
                        : (intendedDecision == .approve ? "✓" : "✗")
                )
                .font(.headline.weight(.heavy))
                .foregroundStyle(SentinelSemanticColors.riskTextColor(stampRisk, isDark: isDark))
                .padding(.horizontal, 12)
                .padding(.vertical, 6)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(stampColor.opacity(isDark ? 0.22 : 0.16))
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(stampColor, lineWidth: 2)
                )
                .rotationEffect(.degrees(isRight ? 8 : -8))
                .opacity(alpha)
                .padding(.top, 20)
                .padding(.horizontal, 18)
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: isRight ? .topTrailing : .topLeading)
                .allowsHitTesting(false)
            }
        }
    }

    private func cardSwipeGesture(cardWidth: CGFloat, threshold: CGFloat) -> some Gesture {
        DragGesture(minimumDistance: 20)
            .onChanged { value in
                guard !isExpired, !cardState.isSigning else { return }
                let dx = value.translation.width
                let dy = value.translation.height
                if !cardState.isDraggingHorizontally {
                    if abs(dx) > 12 && abs(dx) > abs(dy) * 1.2 {
                        cardState.isDraggingHorizontally = true
                        cardState.swipeFeedback = nil
                    } else {
                        return
                    }
                }
                let intendedDecision = dx > 0 ? rightSwipeDecision : leftSwipeDecision
                if isLocked && intendedDecision == .approve {
                    let sign: CGFloat = dx < 0 ? -1 : 1
                    cardState.dragOffsetX = sign * min(abs(dx) * 0.22, 36)
                } else {
                    cardState.dragOffsetX = dx
                }
            }
            .onEnded { value in
                guard cardState.isDraggingHorizontally else {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                        cardState.resetDrag()
                    }
                    return
                }
                let dx = value.translation.width
                let intendedDecision = dx > 0 ? rightSwipeDecision : leftSwipeDecision
                if isLocked && intendedDecision == .approve {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                        cardState.resetDrag()
                    }
                    cardState.swipeFeedback = L10n.t("detail_locked_swipe_feedback", appState.appLanguage)
                    return
                }
                if abs(dx) >= threshold && !isExpired && !event.isExpired(at: appState.nowProvider()) {
                    let targetId = event.id
                    let generation = cardState.beginSwipeDecision()
                    withAnimation(.easeOut(duration: 0.18)) {
                        cardState.dragOffsetX = (dx > 0 ? 1 : -1) * cardWidth * 1.25
                    }
                    DispatchQueue.main.asyncAfter(deadline: .now() + 0.18) {
                        guard cardState.shouldExecuteDelayedDecision(eventId: targetId, generation: generation),
                              appState.selectedEventForDetail?.id == targetId else {
                            withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                                cardState.resetDrag()
                            }
                            return
                        }
                        if event.isExpired(at: appState.nowProvider()) {
                            withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                                cardState.markExpired()
                            }
                            appState.discardExpiredEvent(eventId: targetId, showBanner: false)
                            return
                        }
                        triggerDecision(intendedDecision)
                    }
                } else {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                        cardState.resetDrag()
                    }
                }
            }
    }

    var body: some View {
        GeometryReader { proxy in
            let cardWidth = max(proxy.size.width - 24, 1)
            let threshold = max(85, cardWidth * 0.26)

            ZStack {
                palette.appBackground.opacity(0.92)
                    .ignoresSafeArea(edges: .bottom)

                VStack(spacing: 0) {
                    headerBar
                    if isExpired {
                        expiredBanner
                    }
                    scrollableDetailBody
                    stickyActionBar
                }
                .background(cardBackground)
                .clipShape(RoundedRectangle(cornerRadius: 16))
                .overlay(alignment: .leading) {
                    Rectangle()
                        .fill(accentBarColor)
                        .frame(width: 4)
                        .clipShape(
                            UnevenRoundedRectangle(
                                topLeadingRadius: 16,
                                bottomLeadingRadius: 16
                            )
                        )
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 16)
                        .stroke(cardBorderColor, lineWidth: 1)
                )
                .overlay {
                    swipeStampOverlay
                }
                .saturation(isExpired ? 0 : 1)
                .opacity(isExpired ? 0.82 : 1)
                .shadow(color: .black.opacity(isExpired ? 0 : (isDark ? 0.32 : 0.12)), radius: 16, x: 0, y: 8)
                .padding(.horizontal, 12)
                .padding(.top, 6)
                .padding(.bottom, 8)
                .offset(x: cardState.dragOffsetX)
                .rotationEffect(.degrees(Double(cardState.dragOffsetX) * 0.035))
                .simultaneousGesture(cardSwipeGesture(cardWidth: cardWidth, threshold: threshold))
                .accessibilityAction(.escape) {
                    onCollapse()
                }
            }
        }
        .preferredColorScheme(appState.appearanceMode.colorScheme)
        .onChange(of: event.id) { _, newId in
            cardState.resetForEvent(id: newId, isExpired: event.isExpired(at: appState.nowProvider()))
        }
        .onChange(of: event.risk) { _, newRisk in
            let expiredNow = event.isExpired(at: appState.nowProvider())
            if expiredNow || (newRisk == .red && (cardState.isDraggingHorizontally || cardState.dragOffsetX != 0)) {
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.applySameEventUpdate(risk: newRisk, isExpired: expiredNow)
                }
            }
        }
        .onChange(of: event.status) { _, _ in
            // Only marks the local card state expired; unlike `onChange(of: event.expiry)`,
            // this path does not call `appState.discardExpiredEvent(...)` because a status
            // transition to `.expired` already originates from authoritative/retained state
            // rather than a shortened deadline requiring active pruning (#383).
            if event.isExpired(at: appState.nowProvider()) {
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.markExpired()
                }
            }
        }
        .onChange(of: event.expiry) { _, _ in
            if event.isExpired(at: appState.nowProvider()) {
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.markExpired()
                }
                appState.discardExpiredEvent(eventId: event.id, showBanner: false)
            }
        }
        .task(id: "\(event.id)|\(event.expiry.timeIntervalSince1970)") {
            if event.isExpired(at: appState.nowProvider()) {
                withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                    cardState.markExpired()
                }
                appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                return
            }
            while !Task.isCancelled && !isExpired {
                try? await Task.sleep(nanoseconds: 1_000_000_000)
                guard !Task.isCancelled else { break }
                if event.isExpired(at: appState.nowProvider()) {
                    withAnimation(.spring(response: 0.26, dampingFraction: 0.8)) {
                        cardState.markExpired()
                    }
                    appState.discardExpiredEvent(eventId: event.id, showBanner: false)
                    break
                }
            }
        }
    }
}

private struct PayloadFieldRow: View {
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.colorScheme) private var colorScheme
    let field: PayloadField
    let payloadKind: String?
    let showRaw: Bool
    let language: AppLanguage
    let onToggleRaw: () -> Void

    private var isMarkdownSupported: Bool {
        SafeMarkdownRenderer.supportsMarkdown(fieldLabel: field.label, payloadKind: payloadKind)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(verbatim: field.label)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(palette.textSecondary)
                Spacer(minLength: 4)
                if isMarkdownSupported {
                    Button(action: onToggleRaw) {
                        HStack(spacing: 2) {
                            Text(L10n.t("detail_payload_mode_rendered", language))
                                .font(.caption2.weight(showRaw ? .regular : .bold))
                                .foregroundStyle(showRaw ? palette.textSecondary : .white)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule().fill(showRaw ? Color.clear : palette.primary)
                                )
                            Text(L10n.t("detail_payload_mode_raw", language))
                                .font(.caption2.weight(showRaw ? .bold : .regular))
                                .foregroundStyle(showRaw ? .white : palette.textSecondary)
                                .padding(.horizontal, 7)
                                .padding(.vertical, 3)
                                .background(
                                    Capsule().fill(showRaw ? palette.primary : Color.clear)
                                )
                        }
                        .padding(2)
                        .background(
                            Capsule().fill(palette.appBackground)
                        )
                        .overlay(
                            Capsule().stroke(palette.surfaceBorder, lineWidth: 1)
                        )
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel(L10n.t("detail_payload_toggle_a11y", language))
                    .accessibilityIdentifier("payloadMarkdownToggle")
                }
            }

            if isMarkdownSupported && !showRaw {
                SafeMarkdownContentView(
                    source: field.value,
                    isDark: colorScheme == .dark
                )
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(10)
                .background(
                    RoundedRectangle(cornerRadius: 8)
                        .fill(palette.appBackground)
                )
                .overlay(alignment: .leading) {
                    RoundedRectangle(cornerRadius: 2)
                        .fill(palette.surfaceBorder)
                        .frame(width: 3)
                        .padding(.vertical, 6)
                        .padding(.leading, 4)
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 8)
                        .stroke(palette.surfaceBorder, lineWidth: 1)
                )
                .environment(\.openURL, OpenURLAction { url in
                    guard let validURL = SafeMarkdownRenderer.validatedLinkURL(url) else {
                        return .discarded
                    }
                    UIApplication.shared.open(validURL, options: [:], completionHandler: nil)
                    return .handled
                })
            } else {
                Text(verbatim: DecodedPayload.quoteLinesForDisplay(field.value))
                    .font(.footnote.monospaced())
                    .foregroundStyle(palette.textPrimary)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(8)
                    .background(
                        RoundedRectangle(cornerRadius: 8)
                            .fill(palette.appBackground)
                    )
                    .overlay(
                        RoundedRectangle(cornerRadius: 8)
                            .stroke(palette.surfaceBorder, lineWidth: 1)
                    )
            }
        }
        .padding(.vertical, 4)
    }
}

/// Native SwiftUI renderer for `SafeMarkdownDocument` (`#487`) — zero WebView, zero HTML, zero network.
private struct SafeMarkdownContentView: View {
    @Environment(\.sentinelPalette) private var palette
    let source: String
    let isDark: Bool

    private var codeBg: Color {
        isDark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    var body: some View {
        let document = SafeMarkdownRenderer.parseCached(source)
        VStack(alignment: .leading, spacing: 6) {
            ForEach(Array(document.blocks.enumerated()), id: \.offset) { _, block in
                blockView(block)
            }
        }
        .padding(.leading, 6)
        .textSelection(.enabled)
    }

    @ViewBuilder
    private func blockView(_ block: SafeMarkdownBlock) -> some View {
        switch block {
        case .heading(let level, let inlines):
            let headingFont = SafeMarkdownRenderer.headingFont(for: level)
            Text(SafeMarkdownRenderer.renderAttributedString(
                inlines: inlines,
                baseFont: headingFont,
                textColor: palette.textPrimary,
                secondaryColor: palette.textSecondary,
                linkColor: palette.primary,
                codeBackground: codeBg,
                isBold: true
            ))
            .fixedSize(horizontal: false, vertical: true)
            .padding(.top, level <= 2 ? 4 : 2)

        case .paragraph(let inlines):
            Text(SafeMarkdownRenderer.renderAttributedString(
                inlines: inlines,
                baseFont: .footnote,
                textColor: palette.textPrimary,
                secondaryColor: palette.textSecondary,
                linkColor: palette.primary,
                codeBackground: codeBg
            ))
            .fixedSize(horizontal: false, vertical: true)

        case .codeBlock(let language, let code):
            VStack(alignment: .leading, spacing: 4) {
                if let language, !language.isEmpty {
                    Text(verbatim: language)
                        .font(.caption2.monospaced())
                        .foregroundStyle(palette.textSecondary)
                }
                ScrollView(.horizontal, showsIndicators: false) {
                    Text(verbatim: code)
                        .font(.caption.monospaced())
                        .foregroundStyle(palette.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(8)
            .background(
                RoundedRectangle(cornerRadius: 6)
                    .fill(codeBg)
            )

        case .blockquote(let inlines):
            HStack(alignment: .top, spacing: 8) {
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(palette.primary.opacity(0.6))
                    .frame(width: 3)
                Text(SafeMarkdownRenderer.renderAttributedString(
                    inlines: inlines,
                    baseFont: .footnote,
                    textColor: palette.textSecondary,
                    secondaryColor: palette.textSecondary,
                    linkColor: palette.primary,
                    codeBackground: codeBg,
                    isItalic: true
                ))
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.vertical, 2)

        case .bulletItem(let indent, let inlines):
            HStack(alignment: .top, spacing: 6) {
                Text(indent > 0 ? "◦" : "•")
                    .font(.footnote.bold())
                    .foregroundStyle(palette.textSecondary)
                Text(SafeMarkdownRenderer.renderAttributedString(
                    inlines: inlines,
                    baseFont: .footnote,
                    textColor: palette.textPrimary,
                    secondaryColor: palette.textSecondary,
                    linkColor: palette.primary,
                    codeBackground: codeBg
                ))
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.leading, CGFloat(indent) * 12)

        case .taskItem(let checked, let indent, let inlines):
            HStack(alignment: .top, spacing: 6) {
                Image(systemName: checked ? "checkmark.square.fill" : "square")
                    .font(.footnote)
                    .foregroundStyle(checked ? palette.primary : palette.textSecondary)
                    .accessibilityLabel(checked ? "Checked" : "Unchecked")
                    .padding(.top, 1)
                Text(SafeMarkdownRenderer.renderAttributedString(
                    inlines: inlines,
                    baseFont: .footnote,
                    textColor: palette.textPrimary,
                    secondaryColor: palette.textSecondary,
                    linkColor: palette.primary,
                    codeBackground: codeBg
                ))
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.leading, CGFloat(indent) * 12)

        case .numberedItem(let number, let indent, let inlines):
            HStack(alignment: .top, spacing: 6) {
                Text(verbatim: number)
                    .font(.footnote.monospacedDigit().weight(.semibold))
                    .foregroundStyle(palette.textSecondary)
                Text(SafeMarkdownRenderer.renderAttributedString(
                    inlines: inlines,
                    baseFont: .footnote,
                    textColor: palette.textPrimary,
                    secondaryColor: palette.textSecondary,
                    linkColor: palette.primary,
                    codeBackground: codeBg
                ))
                .fixedSize(horizontal: false, vertical: true)
            }
            .padding(.leading, CGFloat(indent) * 12)

        case .table(let headers, let alignments, let rows):
            ScrollView(.horizontal, showsIndicators: true) {
                Grid(alignment: .topLeading, horizontalSpacing: 0, verticalSpacing: 0) {
                    GridRow {
                        ForEach(Array(headers.enumerated()), id: \.offset) { colIndex, cell in
                            let align = colIndex < alignments.count ? alignments[colIndex] : .left
                            tableCell(inlines: cell, alignment: align, isHeader: true)
                        }
                    }
                    .background(codeBg)

                    ForEach(Array(rows.enumerated()), id: \.offset) { rowIndex, row in
                        Divider()
                            .overlay(palette.surfaceBorder)
                        GridRow {
                            ForEach(Array(row.enumerated()), id: \.offset) { colIndex, cell in
                                let align = colIndex < alignments.count ? alignments[colIndex] : .left
                                tableCell(inlines: cell, alignment: align, isHeader: false)
                            }
                        }
                        .background(rowIndex % 2 == 1 ? codeBg.opacity(0.4) : Color.clear)
                    }
                }
                .overlay(
                    RoundedRectangle(cornerRadius: 6)
                        .stroke(palette.surfaceBorder, lineWidth: 1)
                )
                .clipShape(RoundedRectangle(cornerRadius: 6))
            }

        case .thematicBreak:
            Rectangle()
                .fill(palette.surfaceBorder)
                .frame(height: 1)
                .padding(.vertical, 4)
        }
    }

    @ViewBuilder
    private func tableCell(
        inlines: [SafeMarkdownInline],
        alignment: SafeMarkdownTableAlignment,
        isHeader: Bool
    ) -> some View {
        let frameAlignment: Alignment = {
            switch alignment {
            case .left: return .leading
            case .center: return .center
            case .right: return .trailing
            }
        }()
        let textAlignment: TextAlignment = {
            switch alignment {
            case .left: return .leading
            case .center: return .center
            case .right: return .trailing
            }
        }()
        Text(SafeMarkdownRenderer.renderAttributedString(
            inlines: inlines,
            baseFont: .caption,
            textColor: palette.textPrimary,
            secondaryColor: palette.textSecondary,
            linkColor: palette.primary,
            codeBackground: codeBg,
            isBold: isHeader
        ))
        .multilineTextAlignment(textAlignment)
        .fixedSize(horizontal: false, vertical: true)
        .frame(minWidth: 56, maxWidth: 220, alignment: frameAlignment)
        .padding(.horizontal, 8)
        .padding(.vertical, 5)
        .gridColumnAlignment(frameAlignment.horizontal)
    }
}

enum SentinelWebViewNavigationDecision: Equatable {
    case allowInWebView
    case openExternalGitHub(URL)
    case block
}

/// Strict navigation policy for iOS `SentinelWebView`.
///
/// Intentional parity note vs. Android `WebViewOriginAllowlist`:
/// - Both platforms require a verified user link-tap gesture (`.linkActivated` on iOS,
///   `request.hasGesture()` on Android) before opening a strictly validated canonical
///   `https://github.com/{owner}/{repo}/(pull|issues)/{n}` URL in the system browser.
/// - Both platforms pin their exact bundled placeholder URL (`Bundle.main` file URL on iOS;
///   `file:///android_asset/placeholder-card.html` on Android).
/// - Unlike Android (which also allowlists the active paired daemon origin for a future
///   daemon-served SPA), iOS `SentinelWebView` strictly loads only the bundled local
///   `placeholder-card.html` and never navigates to remote paired origins inside `WKWebView`;
///   all remote non-link navigations fail closed (`.block`).
enum SentinelWebViewNavigationPolicy {
    static var bundledPlaceholderURL: URL? {
        Bundle.main.url(forResource: "placeholder-card", withExtension: "html")?.standardizedFileURL
    }

    static func decide(
        url: URL?,
        navigationType: WKNavigationType,
        allowedPlaceholderURL: URL? = bundledPlaceholderURL
    ) -> SentinelWebViewNavigationDecision {
        if navigationType == .linkActivated {
            if let validGitHubURL = GitHubTargetLink.validatedWebUrl(url) {
                return .openExternalGitHub(validGitHubURL)
            }
            return .block
        }
        guard let url else { return .block }
        if url.absoluteString == "about:blank" {
            return .allowInWebView
        }
        if url.isFileURL,
           let expectedURL = allowedPlaceholderURL?.standardizedFileURL,
           url.standardizedFileURL == expectedURL {
            return .allowInWebView
        }
        return .block
    }
}

struct SentinelWebView: UIViewRepresentable {
    let events: [GateEvent]
    let themeID: ThemeID
    let appTheme: AppTheme
    let appearanceMode: AppearanceMode
    let isDark: Bool
    let swapSwipeDirection: Bool
    var language: AppLanguage = .default
    let cardRenderRevision: Int
    let onSignDecision: (SignDecisionRequest) -> Void
    let onOpenEvent: (OpenEventRequest) -> Void
    let onDismissExpired: (DismissExpiredRequest) -> Void
    let onRejectMessage: (BridgeError, String) -> Void
    var onOpenExternalURL: (URL) -> Void = { url in
        UIApplication.shared.open(url, options: [:], completionHandler: nil)
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(
            onSignDecision: onSignDecision,
            onOpenEvent: onOpenEvent,
            onDismissExpired: onDismissExpired,
            onRejectMessage: onRejectMessage,
            onOpenExternalURL: onOpenExternalURL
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
        let bg = appTheme.palette(isDark: isDark).uiAppBackground
        webView.backgroundColor = bg
        webView.scrollView.backgroundColor = bg

        context.coordinator.lastThemeID = themeID
        context.coordinator.lastAppTheme = appTheme
        context.coordinator.lastAppearanceMode = appearanceMode
        context.coordinator.lastIsDark = isDark
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastLanguage = language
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
        let bg = appTheme.palette(isDark: isDark).uiAppBackground
        webView.backgroundColor = bg
        webView.scrollView.backgroundColor = bg
        let needsPush = context.coordinator.shouldPushState(
            events: events,
            themeID: themeID,
            appTheme: appTheme,
            appearanceMode: appearanceMode,
            isDark: isDark,
            swapSwipeDirection: swapSwipeDirection,
            language: language,
            cardRenderRevision: cardRenderRevision
        )
        context.coordinator.lastThemeID = themeID
        context.coordinator.lastAppTheme = appTheme
        context.coordinator.lastAppearanceMode = appearanceMode
        context.coordinator.lastIsDark = isDark
        context.coordinator.lastSwapSwipeDirection = swapSwipeDirection
        context.coordinator.lastLanguage = language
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
        let onDismissExpired: (DismissExpiredRequest) -> Void
        let onRejectMessage: (BridgeError, String) -> Void
        let onOpenExternalURL: (URL) -> Void

        var didFinishLoading = false
        var lastThemeID: ThemeID = .default
        var lastAppTheme: AppTheme = .defaultTheme
        var lastAppearanceMode: AppearanceMode = .defaultMode
        var lastIsDark: Bool = true
        var lastSwapSwipeDirection = false
        var lastLanguage: AppLanguage = .default
        var lastEvents: [GateEvent] = []
        var lastCardRenderRevision: Int = 0

        func shouldPushState(
            events: [GateEvent],
            themeID: ThemeID,
            appTheme: AppTheme = .defaultTheme,
            appearanceMode: AppearanceMode = .defaultMode,
            isDark: Bool = true,
            swapSwipeDirection: Bool,
            language: AppLanguage = .default,
            cardRenderRevision: Int
        ) -> Bool {
            lastEvents != events
                || lastThemeID != themeID
                || lastAppTheme != appTheme
                || lastAppearanceMode != appearanceMode
                || lastIsDark != isDark
                || lastSwapSwipeDirection != swapSwipeDirection
                || lastLanguage != language
                || lastCardRenderRevision != cardRenderRevision
        }

        init(
            onSignDecision: @escaping (SignDecisionRequest) -> Void,
            onOpenEvent: @escaping (OpenEventRequest) -> Void,
            onDismissExpired: @escaping (DismissExpiredRequest) -> Void,
            onRejectMessage: @escaping (BridgeError, String) -> Void,
            onOpenExternalURL: @escaping (URL) -> Void = { url in
                UIApplication.shared.open(url, options: [:], completionHandler: nil)
            }
        ) {
            self.onSignDecision = onSignDecision
            self.onOpenEvent = onOpenEvent
            self.onDismissExpired = onDismissExpired
            self.onRejectMessage = onRejectMessage
            self.onOpenExternalURL = onOpenExternalURL
            super.init()
            self.bridge.delegate = self
        }

        func webView(
            _ webView: WKWebView,
            decidePolicyFor navigationAction: WKNavigationAction,
            decisionHandler: @escaping (WKNavigationActionPolicy) -> Void
        ) {
            let decision = handleNavigation(
                url: navigationAction.request.url,
                navigationType: navigationAction.navigationType
            )
            decisionHandler(decision)
        }

        func handleNavigation(url: URL?, navigationType: WKNavigationType) -> WKNavigationActionPolicy {
            switch SentinelWebViewNavigationPolicy.decide(url: url, navigationType: navigationType) {
            case .allowInWebView:
                return .allow
            case .openExternalGitHub(let validURL):
                DispatchQueue.main.async {
                    self.onOpenExternalURL(validURL)
                }
                return .cancel
            case .block:
                return .cancel
            }
        }

        func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
            didFinishLoading = true
            pushState(to: webView)
        }

        func pushState(to webView: WKWebView) {
            webView.evaluateJavaScript(SentinelBridge.setLocaleJavaScript(language: lastLanguage))
            webView.evaluateJavaScript(
                SentinelBridge.applyColorPaletteJavaScript(
                    theme: lastAppTheme,
                    appearance: lastAppearanceMode,
                    isDark: lastIsDark
                )
            )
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

        func bridgeDidRequestDismissExpired(_ request: DismissExpiredRequest) {
            DispatchQueue.main.async {
                self.onDismissExpired(request)
            }
        }

        func bridgeDidRejectMessage(_ error: BridgeError, method: String) {
            DispatchQueue.main.async {
                self.onRejectMessage(error, method)
            }
        }
    }
}


struct ConnectionStatusPill: View {
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark
    let presentation: ConnectionStatusPresentation
    let onTap: () -> Void

    var body: some View {
        Button(action: onTap) {
            HStack(spacing: 6) {
                Circle()
                    .fill(dotColor)
                    .frame(width: 8, height: 8)
                Text(presentation.chipText)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(palette.textPrimary)
                    .lineLimit(1)
                    .truncationMode(.tail)
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(palette.appBackground)
            .overlay(
                Capsule()
                    .stroke(palette.surfaceBorder, lineWidth: 1)
            )
            .clipShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("Connection status: \(presentation.chipText)")
        .accessibilityIdentifier("connectionStatusPill")
    }

    private var dotColor: Color {
        SentinelSemanticColors.connectionToneColor(presentation.tone, isDark: isDark)
    }
}

private struct ConnectionStatusDetailSheet: View {
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark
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
                        .foregroundStyle(palette.textPrimary)
                }

                detailRow(label: "Endpoint", value: presentation.endpointDisplayURL)
                detailRow(label: "Transport", value: presentation.transportLabel)
                detailRow(label: "Last connected", value: presentation.lastConnectedText)
                if let error = presentation.lastErrorText {
                    detailRow(label: "Last error", value: error, valueColor: SentinelSemanticColors.statusErrorText(isDark: isDark))
                }

                Spacer(minLength: 0)
            }
            .padding(20)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(palette.surfaceBackground)
            .navigationTitle("Connection Status")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Close") { dismiss() }
                }
            }
        }
    }

    private func detailRow(label: String, value: String, valueColor: Color? = nil) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(label)
                .font(.caption)
                .foregroundStyle(palette.textSecondary)
            Text(value)
                .font(.subheadline)
                .foregroundStyle(valueColor ?? palette.textPrimary)
                .textSelection(.enabled)
        }
    }

    private var dotColor: Color {
        SentinelSemanticColors.connectionToneColor(presentation.tone, isDark: isDark)
    }
}
