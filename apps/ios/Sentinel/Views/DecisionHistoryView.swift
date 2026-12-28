import SwiftUI

struct DecisionHistoryView: View {
    @ObservedObject var appState: AppState
    @Environment(\.sentinelPalette) private var palette
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true
    var onShowConnectionDetail: () -> Void = {}

    private static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium
        return formatter
    }()

    var body: some View {
        ZStack {
            palette.appBackground
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if appState.isDemoMode {
                    DemoModeBanner(language: appState.appLanguage) {
                        appState.exitDemoMode()
                    }
                }

                if isTopBarActive {
                    ShellTopBar(
                        title: L10n.t("app_name", appState.appLanguage),
                        onOpenDrawer: onOpenDrawer,
                        menuAccessibilityLabel: L10n.t("action_menu", appState.appLanguage),
                        subhead: {
                            ConnectionStatusPill(
                                presentation: appState.connectionStatusPresentation,
                                onTap: onShowConnectionDetail
                            )
                        },
                        trailing: {
                            if !appState.decisionHistory.isEmpty {
                                Button(L10n.t("action_clear", appState.appLanguage), role: .destructive) {
                                    appState.clearHistory()
                                }
                                .buttonStyle(.plain)
                                .foregroundStyle(.red)
                                .padding(.horizontal, 12)
                                .frame(minHeight: 44)
                                .contentShape(Rectangle())
                            }
                        }
                    )
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                HStack {
                    Text(L10n.t(appState.isDemoMode ? "nav_title_history_demo" : "nav_title_history", appState.appLanguage))
                        .font(.headline.weight(.semibold))
                        .foregroundStyle(palette.titleText)
                        .accessibilityAddTraits(.isHeader)
                    Spacer()
                }
                .padding(.horizontal, 16)
                .padding(.top, 12)
                .padding(.bottom, 4)

                List {
            if appState.decisionHistory.isEmpty {
                Section {
                    ContentUnavailableView(
                        L10n.t("history_empty_title", appState.appLanguage),
                        systemImage: "checklist",
                        description: Text(L10n.t("history_empty_desc", appState.appLanguage))
                    )
                }
                .listRowBackground(palette.surfaceBackground)
            } else {
                Section(L10n.t(appState.isDemoMode ? "history_section_demo" : "history_section_live", appState.appLanguage)) {
                    ForEach(appState.decisionHistory) { item in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(L10n.t(item.decision == .approve ? "history_approve" : "history_deny", appState.appLanguage))
                                    .font(.headline)
                                    .foregroundStyle(item.decision == .approve ? .green : .red)
                                Spacer()
                                Text(item.eventId)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Text(L10n.f("history_auth_method", appState.appLanguage, L10n.authMethodLabel(item.authMethodLabel, appState.appLanguage)))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(L10n.f("history_time", appState.appLanguage, Self.dateFormatter.string(from: item.signedAt)))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(L10n.f("history_signature", appState.appLanguage, item.signatureBase64))
                                .font(.caption2.monospaced())
                                .foregroundStyle(.orange)
                                .lineLimit(2)
                        }
                        .padding(.vertical, 4)
                    }
                    .listRowBackground(palette.surfaceBackground)
                }
            }
        }
                .scrollContentBackground(.hidden)
                .background(palette.appBackground)
            }
        }
        .toolbar(.hidden, for: .navigationBar)
    }
}
