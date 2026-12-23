import SwiftUI

struct DecisionHistoryView: View {
    @ObservedObject var appState: AppState
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true

    private static let dateFormatter: DateFormatter = {
        let formatter = DateFormatter()
        formatter.dateStyle = .short
        formatter.timeStyle = .medium
        return formatter
    }()

    var body: some View {
        ZStack {
            SentinelShellPalette.background
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if isTopBarActive {
                    ShellTopBar(title: "決定紀錄", onOpenDrawer: onOpenDrawer) {
                        if !appState.decisionHistory.isEmpty {
                            Button("清除", role: .destructive) {
                                appState.clearHistory()
                            }
                            .buttonStyle(.plain)
                            .foregroundStyle(.red)
                            .padding(.horizontal, 12)
                            .frame(minHeight: 44)
                            .contentShape(Rectangle())
                        }
                    }
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                List {
            if appState.decisionHistory.isEmpty {
                Section {
                    ContentUnavailableView(
                        "尚無決定紀錄",
                        systemImage: "checklist",
                        description: Text("在卡片頁按下「准」或「駁」並完成 Face ID 驗證後，會記錄於此。")
                    )
                }
                .listRowBackground(SentinelShellPalette.surface)
            } else {
                Section("本機已簽署決定（[stub key]）") {
                    ForEach(appState.decisionHistory) { item in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(item.decision == .approve ? "准 (approve)" : "駁 (reject)")
                                    .font(.headline)
                                    .foregroundStyle(item.decision == .approve ? .green : .red)
                                Spacer()
                                Text(item.eventId)
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                            }
                            Text("驗證方式：\(item.authMethodLabel)")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("時間：\(Self.dateFormatter.string(from: item.signedAt))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text("簽章：\(item.signatureBase64)")
                                .font(.caption2.monospaced())
                                .foregroundStyle(.orange)
                                .lineLimit(2)
                        }
                        .padding(.vertical, 4)
                    }
                    .listRowBackground(SentinelShellPalette.surface)
                }
            }
        }
                .scrollContentBackground(.hidden)
                .background(SentinelShellPalette.background)
            }
        }
        .toolbar(.hidden, for: .navigationBar)
    }
}
