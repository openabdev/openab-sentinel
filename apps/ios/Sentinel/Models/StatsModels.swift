import Foundation
import SwiftUI

/// Time window accepted by `GET /api/v1/stats?range={today|7d|30d|all}`.
enum StatsRange: String, CaseIterable, Identifiable, Codable, Sendable {
    case today
    case sevenDays = "7d"
    case thirtyDays = "30d"
    case all

    var id: String { rawValue }

    func localizedLabel(_ language: AppLanguage) -> String {
        switch self {
        case .today: return L10n.t("stats_range_today", language)
        case .sevenDays: return L10n.t("stats_range_7d", language)
        case .thirtyDays: return L10n.t("stats_range_30d", language)
        case .all: return L10n.t("stats_range_all", language)
        }
    }

    static let `default`: StatsRange = .sevenDays
}

/// Distinct terminal outcome categories.
/// `expired` is distinct from `denied`, and `auto` is distinct from `approved`.
enum StatsOutcome: String, CaseIterable, Identifiable, Sendable {
    case approved
    case denied
    case expired
    case auto

    var id: String { rawValue }

    func localizedLabel(_ language: AppLanguage) -> String {
        switch self {
        case .approved: return L10n.t("stats_outcome_approved", language)
        case .denied: return L10n.t("stats_outcome_denied", language)
        case .expired: return L10n.t("stats_outcome_expired", language)
        case .auto: return L10n.t("stats_outcome_auto", language)
        }
    }

    func color(isDark: Bool) -> Color {
        switch self {
        case .approved: return Color(hex: isDark ? 0x22C55E : 0x16A34A)
        case .denied: return Color(hex: isDark ? 0xEF4444 : 0xDC2626)
        case .expired: return Color(hex: isDark ? 0x94A3B8 : 0x64748B)
        case .auto: return Color(hex: isDark ? 0x38BDF8 : 0x0284C7)
        }
    }
}

/// Tier buckets returned inside `by_tier`.
enum StatsTier: String, CaseIterable, Identifiable, Sendable {
    case green
    case orange
    case red

    var id: String { rawValue }

    func localizedLabel(_ language: AppLanguage) -> String {
        switch self {
        case .green: return L10n.t("stats_tier_green", language)
        case .orange: return L10n.t("stats_tier_orange", language)
        case .red: return L10n.t("stats_tier_red", language)
        }
    }

    func color(isDark: Bool) -> Color {
        switch self {
        case .green: return Color(hex: isDark ? 0x22C55E : 0x16A34A)
        case .orange: return Color(hex: isDark ? 0xF59E0B : 0xD97706)
        case .red: return Color(hex: isDark ? 0xEF4444 : 0xDC2626)
        }
    }
}

/// Shared decode-time validation for stats counters (`processed == sum`, all `>= 0`).
private func validateStatsCounts<K: CodingKey>(
    container: KeyedDecodingContainer<K>,
    processedKey: K,
    processed: Int,
    approved: Int,
    denied: Int,
    expired: Int,
    auto: Int
) throws {
    let values = [processed, approved, denied, expired, auto]
    if values.contains(where: { $0 < 0 }) {
        throw DecodingError.dataCorruptedError(
            forKey: processedKey,
            in: container,
            debugDescription: "Stats counts must be non-negative (got processed=\(processed), approved=\(approved), denied=\(denied), expired=\(expired), auto=\(auto))"
        )
    }
    let sum = approved + denied + expired + auto
    if processed != sum {
        throw DecodingError.dataCorruptedError(
            forKey: processedKey,
            in: container,
            debugDescription: "Stats invariant violated: processed (\(processed)) != approved + denied + expired + auto (\(sum))"
        )
    }
}

/// Aggregate counters for a range, tier, or day.
struct StatsCounts: Codable, Equatable, Sendable {
    let processed: Int
    let approved: Int
    let denied: Int
    let expired: Int
    let auto: Int

    enum CodingKeys: String, CodingKey {
        case processed
        case approved
        case denied
        case expired
        case auto
    }

    init(processed: Int, approved: Int, denied: Int, expired: Int, auto: Int) {
        self.processed = processed
        self.approved = approved
        self.denied = denied
        self.expired = expired
        self.auto = auto
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let processed = try container.decode(Int.self, forKey: .processed)
        let approved = try container.decode(Int.self, forKey: .approved)
        let denied = try container.decode(Int.self, forKey: .denied)
        let expired = try container.decode(Int.self, forKey: .expired)
        let auto = try container.decode(Int.self, forKey: .auto)
        try validateStatsCounts(
            container: container,
            processedKey: .processed,
            processed: processed,
            approved: approved,
            denied: denied,
            expired: expired,
            auto: auto
        )
        self.init(processed: processed, approved: approved, denied: denied, expired: expired, auto: auto)
    }

    static let zero = StatsCounts(processed: 0, approved: 0, denied: 0, expired: 0, auto: 0)

    func count(for outcome: StatsOutcome) -> Int {
        switch outcome {
        case .approved: return approved
        case .denied: return denied
        case .expired: return expired
        case .auto: return auto
        }
    }
}

struct StatsByTier: Codable, Equatable, Sendable {
    let green: StatsCounts
    let orange: StatsCounts
    let red: StatsCounts

    func counts(for tier: StatsTier) -> StatsCounts {
        switch tier {
        case .green: return green
        case .orange: return orange
        case .red: return red
        }
    }
}

struct StatsDailyBucket: Codable, Equatable, Identifiable, Sendable {
    let date: String
    let processed: Int
    let approved: Int
    let denied: Int
    let expired: Int
    let auto: Int

    enum CodingKeys: String, CodingKey {
        case date
        case processed
        case approved
        case denied
        case expired
        case auto
    }

    init(date: String, processed: Int, approved: Int, denied: Int, expired: Int, auto: Int) {
        self.date = date
        self.processed = processed
        self.approved = approved
        self.denied = denied
        self.expired = expired
        self.auto = auto
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        let date = try container.decode(String.self, forKey: .date)
        let processed = try container.decode(Int.self, forKey: .processed)
        let approved = try container.decode(Int.self, forKey: .approved)
        let denied = try container.decode(Int.self, forKey: .denied)
        let expired = try container.decode(Int.self, forKey: .expired)
        let auto = try container.decode(Int.self, forKey: .auto)
        try validateStatsCounts(
            container: container,
            processedKey: .processed,
            processed: processed,
            approved: approved,
            denied: denied,
            expired: expired,
            auto: auto
        )
        self.init(date: date, processed: processed, approved: approved, denied: denied, expired: expired, auto: auto)
    }

    var id: String { date }

    func count(for outcome: StatsOutcome) -> Int {
        switch outcome {
        case .approved: return approved
        case .denied: return denied
        case .expired: return expired
        case .auto: return auto
        }
    }

    /// Compact `MM/dd` label derived from `YYYY-MM-DD`, falling back to raw string.
    var shortDateLabel: String {
        let parts = date.split(separator: "-")
        guard parts.count == 3 else { return date }
        return "\(parts[1])/\(parts[2])"
    }
}

/// Response body for `GET /api/v1/stats?range={today|7d|30d|all}&tz_offset_minutes={int}`.
struct StatsResponse: Codable, Equatable, Sendable {
    let range: StatsRange
    let tzOffsetMinutes: Int
    let generatedAt: String
    let windowStart: String?
    let windowEnd: String?
    let totals: StatsCounts
    let byTier: StatsByTier
    let daily: [StatsDailyBucket]

    enum CodingKeys: String, CodingKey {
        case range
        case tzOffsetMinutes = "tz_offset_minutes"
        case generatedAt = "generated_at"
        case windowStart = "window_start"
        case windowEnd = "window_end"
        case totals
        case byTier = "by_tier"
        case daily
    }

    var isEmpty: Bool {
        totals.processed == 0
    }

    /// Device UTC offset in minutes, clamped to the server-accepted `-720...840` range.
    static func clampedTimezoneOffsetMinutes(for timeZone: TimeZone = .current) -> Int {
        let rawMinutes = timeZone.secondsFromGMT() / 60
        return min(840, max(-720, rawMinutes))
    }

    static func clampedTimezoneOffsetMinutes(rawMinutes: Int) -> Int {
        min(840, max(-720, rawMinutes))
    }
}

struct StatsOutcomeShare: Identifiable, Equatable, Sendable {
    let outcome: StatsOutcome
    let count: Int
    let fraction: Double

    var id: StatsOutcome { outcome }

    var percentageText: String {
        let percent = Int((fraction * 100.0).rounded())
        return "\(percent)%"
    }
}

struct StatsTierRow: Identifiable, Equatable, Sendable {
    let tier: StatsTier
    let counts: StatsCounts

    var id: StatsTier { tier }
}

@MainActor
final class StatsViewModel: ObservableObject {
    typealias FetchHandler = @MainActor (StatsRange, Int) async throws -> StatsResponse

    @Published var selectedRange: StatsRange
    @Published private(set) var stats: StatsResponse?
    @Published private(set) var isLoading = false
    @Published private(set) var errorMessage: String?

    private let fetchHandler: FetchHandler
    private let timezoneOffsetProvider: @Sendable () -> Int
    private var loadGeneration: UInt64 = 0

    init(
        initialRange: StatsRange = .default,
        timezoneOffsetProvider: @escaping @Sendable () -> Int = { StatsResponse.clampedTimezoneOffsetMinutes() },
        fetchHandler: @escaping FetchHandler
    ) {
        self.selectedRange = initialRange
        self.timezoneOffsetProvider = timezoneOffsetProvider
        self.fetchHandler = fetchHandler
    }

    var isEmpty: Bool {
        stats?.isEmpty ?? false
    }

    var outcomeShares: [StatsOutcomeShare] {
        guard let totals = stats?.totals else { return [] }
        let denominator = max(totals.processed, 0)
        return StatsOutcome.allCases.map { outcome in
            let count = totals.count(for: outcome)
            let fraction = denominator > 0 ? Double(count) / Double(denominator) : 0.0
            return StatsOutcomeShare(outcome: outcome, count: count, fraction: fraction)
        }
    }

    var tierBreakdownRows: [StatsTierRow] {
        guard let byTier = stats?.byTier else { return [] }
        return StatsTier.allCases.map { tier in
            StatsTierRow(tier: tier, counts: byTier.counts(for: tier))
        }
    }

    func selectRange(_ range: StatsRange) async {
        selectedRange = range
        stats = nil
        errorMessage = nil
        await load()
    }

    func load() async {
        loadGeneration &+= 1
        let capturedGeneration = loadGeneration
        let range = selectedRange
        let tzOffset = StatsResponse.clampedTimezoneOffsetMinutes(rawMinutes: timezoneOffsetProvider())

        isLoading = true
        errorMessage = nil

        do {
            let response = try await fetchHandler(range, tzOffset)
            guard capturedGeneration == loadGeneration else { return }
            stats = response
            isLoading = false
        } catch {
            guard capturedGeneration == loadGeneration else { return }
            errorMessage = error.localizedDescription
            isLoading = false
        }
    }

    func clearError() {
        errorMessage = nil
    }
}
