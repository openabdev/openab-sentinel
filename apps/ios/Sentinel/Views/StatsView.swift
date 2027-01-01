import Charts
import SwiftUI

struct StatsView: View {
    @ObservedObject var appState: AppState
    @Environment(\.sentinelPalette) private var palette
    @Environment(\.sentinelIsDark) private var isDark
    var onOpenDrawer: (() -> Void)? = nil
    var isTopBarActive: Bool = true
    var onShowConnectionDetail: () -> Void = {}

    @StateObject private var viewModel: StatsViewModel
    @State private var hasLoadedOnce = false

    init(
        appState: AppState,
        onOpenDrawer: (() -> Void)? = nil,
        isTopBarActive: Bool = true,
        onShowConnectionDetail: @escaping () -> Void = {}
    ) {
        self.appState = appState
        self.onOpenDrawer = onOpenDrawer
        self.isTopBarActive = isTopBarActive
        self.onShowConnectionDetail = onShowConnectionDetail
        _viewModel = StateObject(
            wrappedValue: StatsViewModel { range, tzOffset in
                let endpoint = appState.endpoint.trimmingCharacters(in: .whitespacesAndNewlines)
                guard !endpoint.isEmpty else {
                    throw PairingError.invalidEndpoint(endpoint)
                }
                return try await appState.gateClient.getStats(
                    endpointRaw: endpoint,
                    bearerToken: appState.passkeySession?.sessionToken,
                    range: range,
                    tzOffsetMinutes: tzOffset
                )
            }
        )
    }

    private var language: AppLanguage { appState.appLanguage }
    private var canLoadLiveStats: Bool {
        !appState.isDemoMode &&
        !appState.endpoint.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty &&
        appState.activeEnrollmentRecord != nil
    }

    var body: some View {
        ZStack {
            palette.appBackground
                .ignoresSafeArea()

            VStack(spacing: 0) {
                if appState.isDemoMode {
                    DemoModeBanner(language: language) {
                        appState.exitDemoMode()
                    }
                }

                if isTopBarActive {
                    ShellTopBar(
                        title: L10n.t("app_name", language),
                        onOpenDrawer: onOpenDrawer,
                        menuAccessibilityLabel: L10n.t("action_menu", language),
                        subhead: {
                            ConnectionStatusPill(
                                presentation: appState.connectionStatusPresentation,
                                onTap: onShowConnectionDetail
                            )
                        },
                        trailing: {
                            if canLoadLiveStats {
                                Button {
                                    Task { await viewModel.load() }
                                } label: {
                                    if viewModel.isLoading {
                                        ProgressView()
                                            .frame(width: 44, height: 44)
                                    } else {
                                        Image(systemName: "arrow.clockwise")
                                            .font(.system(size: 17, weight: .medium))
                                            .foregroundStyle(palette.textPrimary)
                                            .frame(width: 44, height: 44)
                                            .contentShape(Rectangle())
                                    }
                                }
                                .buttonStyle(.plain)
                                .disabled(viewModel.isLoading)
                                .accessibilityLabel(L10n.t("stats_refresh", language))
                                .accessibilityIdentifier("statsRefreshButton")
                            }
                        }
                    )
                } else {
                    Color.clear
                        .frame(maxWidth: .infinity, minHeight: 44, maxHeight: 44)
                }

                ScrollView {
                    VStack(alignment: .leading, spacing: 16) {
                        headerSection

                        if canLoadLiveStats {
                            rangePicker
                        }

                        if appState.isDemoMode {
                            demoUnavailableCard
                        } else if !canLoadLiveStats {
                            unpairedCard
                        } else if let error = viewModel.errorMessage, viewModel.stats == nil {
                            errorCard(message: error)
                        } else if let stats = viewModel.stats {
                            if let error = viewModel.errorMessage {
                                inlineErrorBanner(message: error)
                            }
                            if stats.isEmpty {
                                emptyCard
                            } else {
                                totalsSection(stats.totals)
                                outcomeShareCard
                                tierBreakdownCard
                                dailyTrendCard(stats.daily)
                                windowFooter(stats)
                            }
                        } else {
                            loadingCard
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.top, 12)
                    .padding(.bottom, 28)
                }
                .refreshable {
                    guard canLoadLiveStats else { return }
                    await viewModel.load()
                }
            }
        }
        .toolbar(.hidden, for: .navigationBar)
        .onChange(of: isTopBarActive) { _, active in
            if active && canLoadLiveStats && !hasLoadedOnce {
                hasLoadedOnce = true
                Task { await viewModel.load() }
            }
        }
        .onChange(of: canLoadLiveStats) { wasReady, isReady in
            if !wasReady && isReady && isTopBarActive {
                hasLoadedOnce = true
                Task { await viewModel.load() }
            } else if !isReady {
                hasLoadedOnce = false
            }
        }
        .task {
            if isTopBarActive && canLoadLiveStats && !hasLoadedOnce {
                hasLoadedOnce = true
                await viewModel.load()
            }
        }
    }

    private var headerSection: some View {
        HStack {
            Text(L10n.t(appState.isDemoMode ? "nav_title_stats_demo" : "nav_title_stats", language))
                .font(.headline.weight(.semibold))
                .foregroundStyle(palette.titleText)
                .accessibilityAddTraits(.isHeader)
            Spacer()
        }
    }

    private var rangePicker: some View {
        Picker(
            L10n.t("stats_range_label", language),
            selection: Binding(
                get: { viewModel.selectedRange },
                set: { newRange in
                    guard newRange != viewModel.selectedRange else { return }
                    Task {
                        if canLoadLiveStats {
                            await viewModel.selectRange(newRange)
                        } else {
                            viewModel.selectedRange = newRange
                        }
                    }
                }
            )
        ) {
            ForEach(StatsRange.allCases) { range in
                Text(range.localizedLabel(language)).tag(range)
            }
        }
        .pickerStyle(.segmented)
        .accessibilityIdentifier("statsRangePicker")
    }

    private var demoUnavailableCard: some View {
        ContentUnavailableView(
            L10n.t("stats_demo_title", language),
            systemImage: "chart.bar.xaxis",
            description: Text(L10n.t("stats_demo_desc", language))
        )
        .frame(maxWidth: .infinity)
        .padding(.vertical, 32)
        .background(cardBackground)
    }

    private var unpairedCard: some View {
        ContentUnavailableView(
            L10n.t("stats_unpaired_title", language),
            systemImage: "link.badge.plus",
            description: Text(L10n.t("stats_unpaired_desc", language))
        )
        .frame(maxWidth: .infinity)
        .padding(.vertical, 32)
        .background(cardBackground)
    }

    private var loadingCard: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text(L10n.t("stats_loading", language))
                .font(.subheadline)
                .foregroundStyle(palette.textSecondary)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 48)
        .background(cardBackground)
    }

    private func errorCard(message: String) -> some View {
        VStack(spacing: 12) {
            Image(systemName: "exclamationmark.triangle")
                .font(.title2)
                .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            Text(L10n.t("stats_error_title", language))
                .font(.headline)
                .foregroundStyle(palette.textPrimary)
            Text(message)
                .font(.caption)
                .foregroundStyle(palette.textSecondary)
                .multilineTextAlignment(.center)
            Button(L10n.t("stats_retry", language)) {
                Task { await viewModel.load() }
            }
            .buttonStyle(.borderedProminent)
            .tint(palette.primary)
            .accessibilityIdentifier("statsRetryButton")
        }
        .frame(maxWidth: .infinity)
        .padding(24)
        .background(cardBackground)
    }

    private func inlineErrorBanner(message: String) -> some View {
        HStack(spacing: 8) {
            Image(systemName: "exclamationmark.circle.fill")
                .foregroundStyle(SentinelSemanticColors.statusErrorText(isDark: isDark))
            Text(message)
                .font(.caption)
                .foregroundStyle(palette.textPrimary)
                .lineLimit(2)
            Spacer()
            Button(L10n.t("stats_retry", language)) {
                Task { await viewModel.load() }
            }
            .font(.caption.weight(.semibold))
            .foregroundStyle(palette.primary)
        }
        .padding(12)
        .background(cardBackground)
    }

    private var emptyCard: some View {
        ContentUnavailableView(
            L10n.t("stats_empty_title", language),
            systemImage: "chart.bar.xaxis",
            description: Text(L10n.t("stats_empty_desc", language))
        )
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
        .background(cardBackground)
        .accessibilityIdentifier("statsEmptyState")
    }

    private func totalsSection(_ totals: StatsCounts) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(L10n.t("stats_total_processed", language))
                        .font(.caption.weight(.medium))
                        .foregroundStyle(palette.textSecondary)
                    Text("\(totals.processed)")
                        .font(.system(size: 32, weight: .bold, design: .rounded))
                        .foregroundStyle(palette.textPrimary)
                        .monospacedDigit()
                }
                Spacer()
                Text(viewModel.selectedRange.localizedLabel(language))
                    .font(.caption.weight(.semibold))
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                    .background(palette.badgeBackground)
                    .foregroundStyle(palette.badgeText)
                    .overlay(
                        Capsule()
                            .stroke(palette.badgeBorder, lineWidth: 1)
                    )
                    .clipShape(Capsule())
            }
            .padding(16)
            .background(cardBackground)

            LazyVGrid(columns: [GridItem(.flexible(), spacing: 10), GridItem(.flexible(), spacing: 10)], spacing: 10) {
                ForEach(viewModel.outcomeShares) { share in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(share.outcome.color(isDark: isDark))
                                .frame(width: 8, height: 8)
                            Text(share.outcome.localizedLabel(language))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(palette.textSecondary)
                            Spacer()
                            Text(share.percentageText)
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(palette.textMuted)
                                .monospacedDigit()
                        }
                        Text("\(share.count)")
                            .font(.title2.weight(.bold).monospacedDigit())
                            .foregroundStyle(palette.textPrimary)
                    }
                    .padding(12)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(cardBackground)
                }
            }
        }
    }

    private var outcomeShareCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text(L10n.t("stats_section_outcome_share", language))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(palette.titleText)

            HStack(alignment: .center, spacing: 16) {
                Chart(viewModel.outcomeShares) { share in
                    SectorMark(
                        angle: .value(L10n.t("stats_chart_count", language), share.count),
                        innerRadius: .ratio(0.58),
                        angularInset: 1.5
                    )
                    .cornerRadius(4)
                    .foregroundStyle(share.outcome.color(isDark: isDark))
                }
                .frame(width: 124, height: 124)

                VStack(alignment: .leading, spacing: 8) {
                    ForEach(viewModel.outcomeShares) { share in
                        HStack(spacing: 8) {
                            RoundedRectangle(cornerRadius: 2)
                                .fill(share.outcome.color(isDark: isDark))
                                .frame(width: 10, height: 10)
                            Text(share.outcome.localizedLabel(language))
                                .font(.caption)
                                .foregroundStyle(palette.textPrimary)
                            Spacer()
                            Text("\(share.count)")
                                .font(.caption.weight(.semibold).monospacedDigit())
                                .foregroundStyle(palette.textPrimary)
                            Text(share.percentageText)
                                .font(.caption2.monospacedDigit())
                                .foregroundStyle(palette.textSecondary)
                                .frame(width: 34, alignment: .trailing)
                        }
                    }
                }
            }
        }
        .padding(16)
        .background(cardBackground)
    }

    private var tierBreakdownCard: some View {
        let rows = viewModel.tierBreakdownRows
        let tierMax = max(rows.map(\.counts.processed).max() ?? 0, 1)

        return VStack(alignment: .leading, spacing: 14) {
            Text(L10n.t("stats_section_by_tier", language))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(palette.titleText)

            VStack(alignment: .leading, spacing: 14) {
                ForEach(rows) { row in
                    tierBarRow(row: row, maxCount: tierMax)
                }
            }

            VStack(spacing: 6) {
                HStack {
                    Text(L10n.t("stats_chart_tier", language))
                        .frame(width: 58, alignment: .leading)
                    ForEach(StatsOutcome.allCases) { outcome in
                        Text(outcome.localizedLabel(language))
                            .frame(maxWidth: .infinity, alignment: .trailing)
                    }
                    Text(L10n.t("stats_col_total", language))
                        .frame(width: 38, alignment: .trailing)
                }
                .font(.caption2.weight(.medium))
                .foregroundStyle(palette.textMuted)

                Divider()
                    .background(palette.divider)

                ForEach(rows) { row in
                    HStack {
                        HStack(spacing: 6) {
                            Circle()
                                .fill(row.tier.color(isDark: isDark))
                                .frame(width: 7, height: 7)
                            Text(row.tier.localizedLabel(language))
                                .font(.caption.weight(.medium))
                                .foregroundStyle(palette.textPrimary)
                        }
                        .frame(width: 58, alignment: .leading)

                        ForEach(StatsOutcome.allCases) { outcome in
                            Text("\(row.counts.count(for: outcome))")
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(palette.textSecondary)
                                .frame(maxWidth: .infinity, alignment: .trailing)
                        }

                        Text("\(row.counts.processed)")
                            .font(.caption.weight(.semibold).monospacedDigit())
                            .foregroundStyle(palette.textPrimary)
                            .frame(width: 38, alignment: .trailing)
                    }
                }
            }
        }
        .padding(16)
        .background(cardBackground)
    }

    private func tierBarRow(row: StatsTierRow, maxCount: Int) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Circle()
                    .fill(row.tier.color(isDark: isDark))
                    .frame(width: 8, height: 8)
                Text(row.tier.localizedLabel(language))
                    .font(.caption.weight(.medium))
                    .foregroundStyle(palette.textPrimary)
                Spacer()
                Text("\(row.counts.processed)")
                    .font(.caption.weight(.semibold).monospacedDigit())
                    .foregroundStyle(palette.textSecondary)
            }

            GeometryReader { proxy in
                let totalWidth = proxy.size.width
                let denominator = max(CGFloat(maxCount), 1)
                ZStack(alignment: .leading) {
                    Capsule()
                        .fill(palette.divider.opacity(0.6))
                    HStack(spacing: 0) {
                        ForEach(StatsOutcome.allCases) { outcome in
                            let count = row.counts.count(for: outcome)
                            if count > 0 {
                                Rectangle()
                                    .fill(outcome.color(isDark: isDark))
                                    .frame(width: totalWidth * CGFloat(count) / denominator)
                            }
                        }
                    }
                    .clipShape(Capsule())
                }
            }
            .frame(height: 10)
        }
    }

    private func dailyTrendCard(_ daily: [StatsDailyBucket]) -> some View {
        let points = daily.flatMap { bucket in
            StatsOutcome.allCases.map { outcome in
                DailyChartPoint(
                    date: bucket.date,
                    label: bucket.shortDateLabel,
                    outcome: outcome,
                    count: bucket.count(for: outcome)
                )
            }
        }

        return VStack(alignment: .leading, spacing: 12) {
            Text(L10n.t("stats_section_daily_trend", language))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(palette.titleText)

            if daily.isEmpty {
                Text(L10n.t("stats_no_daily_data", language))
                    .font(.caption)
                    .foregroundStyle(palette.textSecondary)
                    .padding(.vertical, 12)
            } else {
                Chart(points) { point in
                    BarMark(
                        x: .value(L10n.t("stats_chart_date", language), point.date),
                        y: .value(L10n.t("stats_chart_count", language), point.count)
                    )
                    .foregroundStyle(point.outcome.color(isDark: isDark))
                }
                .chartXAxis {
                    AxisMarks(values: xAxisStrideDates(daily)) { value in
                        if let raw = value.as(String.self) {
                            AxisValueLabel {
                                Text(shortLabel(for: raw))
                                    .font(.caption2)
                                    .foregroundStyle(palette.textSecondary)
                            }
                        }
                    }
                }
                .chartYAxis {
                    let dailyMax = daily.map(\.processed).max() ?? 0
                    AxisMarks(values: integerAxisTicks(maxCount: dailyMax)) { value in
                        AxisGridLine()
                            .foregroundStyle(palette.divider)
                        if let intVal = value.as(Int.self) {
                            AxisValueLabel {
                                Text("\(intVal)")
                                    .foregroundStyle(palette.textSecondary)
                            }
                        }
                    }
                }
                .frame(height: 170)

                HStack(spacing: 12) {
                    ForEach(StatsOutcome.allCases) { outcome in
                        HStack(spacing: 4) {
                            Circle()
                                .fill(outcome.color(isDark: isDark))
                                .frame(width: 7, height: 7)
                            Text(outcome.localizedLabel(language))
                                .font(.caption2)
                                .foregroundStyle(palette.textSecondary)
                        }
                    }
                }
            }
        }
        .padding(16)
        .background(cardBackground)
    }

    @ViewBuilder
    private func windowFooter(_ stats: StatsResponse) -> some View {
        if let start = stats.windowStart, let end = stats.windowEnd {
            HStack {
                Spacer()
                Text(L10n.f("stats_window_footer", language, start, end))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(palette.textMuted)
                Spacer()
            }
        }
    }

    private var cardBackground: some View {
        RoundedRectangle(cornerRadius: 12)
            .fill(palette.surfaceBackground)
            .overlay(
                RoundedRectangle(cornerRadius: 12)
                    .stroke(palette.surfaceBorder, lineWidth: 1)
            )
    }

    private func integerAxisTicks(maxCount: Int) -> [Int] {
        let clamped = max(maxCount, 1)
        if clamped <= 4 {
            return Array(0...clamped)
        }
        let step = Int(ceil(Double(clamped) / 4.0))
        var ticks: [Int] = []
        var value = 0
        while value < clamped {
            ticks.append(value)
            value += step
        }
        ticks.append(value)
        return ticks
    }

    private func xAxisStrideDates(_ daily: [StatsDailyBucket]) -> [String] {
        guard daily.count > 7 else {
            return daily.map(\.date)
        }
        let lastIndex = daily.count - 1
        let step = max(1, lastIndex / 5)
        var pickedIndices: [Int] = []
        for idx in stride(from: 0, to: daily.count, by: step) {
            pickedIndices.append(idx)
        }
        if let prevIdx = pickedIndices.last, prevIdx != lastIndex {
            let minGap = max(2, step / 2)
            if lastIndex - prevIdx < minGap {
                pickedIndices[pickedIndices.count - 1] = lastIndex
            } else {
                pickedIndices.append(lastIndex)
            }
        }
        return pickedIndices.map { daily[$0].date }
    }

    private func shortLabel(for isoDate: String) -> String {
        let parts = isoDate.split(separator: "-")
        guard parts.count == 3 else { return isoDate }
        return "\(parts[1])/\(parts[2])"
    }
}

private struct DailyChartPoint: Identifiable {
    let date: String
    let label: String
    let outcome: StatsOutcome
    let count: Int

    var id: String { "\(date)-\(outcome.rawValue)" }
}
