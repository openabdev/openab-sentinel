import Foundation
import UserNotifications

#if canImport(UIKit)
import UIKit
#endif

#if canImport(CallKit)
import CallKit
#endif

/// Abstracted haptic intensity style matching the 3 gate risk tiers (#224).
enum CardHapticStyle: String, Equatable {
    case light
    case medium
    case heavy
}

/// Graded haptic pattern metadata aligned with gate risk tiers (#224 / #228):
/// - Tier 1 (`.none` / no scan hits): 1 short light pulse
/// - Tier 2 (`.orange` / sensitive category hit): 2 medium pulses
/// - Tier 3 (`.red` / highest risk, credential-class): 3 heavy pulses
struct CardHapticPattern: Equatable {
    let tier: Int
    let pulseCount: Int
    let style: CardHapticStyle
}

/// Pure policy helper checking whether foreground haptic feedback is permitted (#224).
/// Respects platform conventions: suppress during active calls or when not in foreground.
/// On iOS, `UIImpactFeedbackGenerator` automatically honors System Haptics and silent/Focus modes.
enum HapticPolicy {
    static func shouldVibrate(isInCall: Bool, isForeground: Bool) -> Bool {
        isForeground && !isInCall
    }
}

/// Abstracts active-call detection for unit testing.
protocol CallStateChecking {
    var isInCall: Bool { get }
}

/// Live CallKit call state checker. Returns `true` when any phone/VoIP call is active.
final class SystemCallStateChecker: CallStateChecking {
    #if canImport(CallKit)
    private let callObserver = CXCallObserver()
    #endif

    var isInCall: Bool {
        #if canImport(CallKit)
        return callObserver.calls.contains { !$0.hasEnded }
        #else
        return false
        #endif
    }
}

/// Injectable haptic playback interface for unit testing production arrival wiring.
protocol CardHapticsPlaying: AnyObject {
    @MainActor func play(for risk: GateEvent.RiskLevel)
}

/// Production haptic player backed by `UIImpactFeedbackGenerator`.
final class SystemCardHapticsPlayer: CardHapticsPlaying {
    @MainActor func play(for risk: GateEvent.RiskLevel) {
        NewCardHaptics.play(for: risk)
    }
}

/// Shared 3-tier haptic mapping and playback used by both live arrivals (#224)
/// and Demo Mode (#228).
enum NewCardHaptics {
    static let pulseIntervalNanoseconds: UInt64 = 180_000_000

    static func pattern(for risk: GateEvent.RiskLevel) -> CardHapticPattern {
        switch risk {
        case .none:
            return CardHapticPattern(tier: 1, pulseCount: 1, style: .light)
        case .orange:
            return CardHapticPattern(tier: 2, pulseCount: 2, style: .medium)
        case .red:
            return CardHapticPattern(tier: 3, pulseCount: 3, style: .heavy)
        }
    }

    static func severityRank(for risk: GateEvent.RiskLevel) -> Int {
        switch risk {
        case .none: return 1
        case .orange: return 2
        case .red: return 3
        }
    }

    /// Returns the highest-severity risk level in `events`, or `nil` when empty.
    static func highestRisk(in events: [GateEvent]) -> GateEvent.RiskLevel? {
        events.map(\.risk).max { severityRank(for: $0) < severityRank(for: $1) }
    }

    #if canImport(UIKit)
    @MainActor
    static func play(for risk: GateEvent.RiskLevel) {
        let resolved = pattern(for: risk)
        let uiStyle: UIImpactFeedbackGenerator.FeedbackStyle
        switch resolved.style {
        case .light:
            uiStyle = .light
        case .medium:
            uiStyle = .medium
        case .heavy:
            uiStyle = .heavy
        }
        let generator = UIImpactFeedbackGenerator(style: uiStyle)
        generator.prepare()
        let count = resolved.pulseCount
        Task { @MainActor in
            for i in 0..<count {
                generator.impactOccurred()
                if i + 1 < count {
                    try? await Task.sleep(nanoseconds: pulseIntervalNanoseconds)
                }
            }
        }
    }
    #endif
}

/// Tracks seen event IDs for the current active endpoint session so initial snapshots,
/// reconnect replays, list refreshes, duplicate WS frames, and state updates to
/// already-seen cards NEVER trigger spurious vibrations (#224).
///
/// Mirrors Android `NewCardTracker`.
final class NewCardTracker {
    private var seenIds: Set<String> = []
    private(set) var isSeeded: Bool = false

    func reset() {
        seenIds.removeAll()
        isSeeded = false
    }

    /// Marks every event from an initial or reconnect snapshot as already seen.
    /// Never returns events to vibrate for.
    func seedFromSnapshot(_ snapshot: [GateEvent]) {
        for evt in snapshot {
            seenIds.insert(evt.id)
        }
        isSeeded = true
    }

    /// Fallback seeding when explicitly requested outside the snapshot flow.
    /// Production `AppState` keeps the tracker unseeded until a successful REST snapshot completes
    /// so WebSocket backlog replays can never trigger false vibrations.
    func markSeededIfUnseeded() {
        if !isSeeded {
            isSeeded = true
        }
    }

    /// Reconciles a foreground wake-up resync snapshot.
    /// - If the session has not yet been seeded, behaves like `seedFromSnapshot` (no spam).
    /// - If already seeded, marks all IDs seen and returns ONLY genuinely new, pending,
    ///   unexpired events so wake-up arrivals trigger one graded pulse.
    func reconcileWakeupSnapshot(_ snapshot: [GateEvent], now: Date = Date()) -> [GateEvent] {
        if !isSeeded {
            seedFromSnapshot(snapshot)
            return []
        }
        var newlyArrived: [GateEvent] = []
        for evt in snapshot {
            let isNew = seenIds.insert(evt.id).inserted
            if isNew && evt.status == .pending && !evt.isExpired(at: now) {
                newlyArrived.append(evt)
            }
        }
        return newlyArrived
    }

    /// Processes live WebSocket events and returns ONLY genuinely new, pending, unexpired
    /// events that arrived after the session was seeded.
    func onLiveEvents(_ incoming: [GateEvent], now: Date = Date()) -> [GateEvent] {
        var newlyArrived: [GateEvent] = []
        for evt in incoming {
            let isNew = seenIds.insert(evt.id).inserted
            if isSeeded && isNew && evt.status == .pending && !evt.isExpired(at: now) {
                newlyArrived.append(evt)
            }
        }
        return newlyArrived
    }

    func hasSeen(eventId: String) -> Bool {
        seenIds.contains(eventId)
    }
}

/// Strictly generic wake-up notification content matching #224 Scenario 1 (heads-up)
/// and Scenario 2 (lock screen: generic text only, never exposes action/target/caller/payload).
struct GenericWakeupNotificationContent: Equatable {
    let title: String
    let body: String
}

/// Builds generic iOS notification content and categories for wake-up notifications (#224).
/// Per-event identifiers mirror Android #237 so rapid holds do not silently collapse into one slot.
enum WakeupNotificationBuilder {
    static let categoryIdentifier = "sentinel_approval_wakeup"
    static let categoryIdentifierGreen = "sentinel_approval_wakeup_green"
    static let categoryIdentifierOrange = "sentinel_approval_wakeup_orange"
    static let categoryIdentifierRed = "sentinel_approval_wakeup_red"
    static let allCategoryIdentifiers: Set<String> = [
        categoryIdentifier,
        categoryIdentifierGreen,
        categoryIdentifierOrange,
        categoryIdentifierRed,
    ]
    static let genericIdentifier = "sentinel_event_generic"
    static let eventIdentifierPrefix = "sentinel_event_"

    static func categoryIdentifier(for risk: GateEvent.RiskLevel?) -> String {
        guard let risk else { return categoryIdentifier }
        switch risk {
        case .none: return categoryIdentifierGreen
        case .orange: return categoryIdentifierOrange
        case .red: return categoryIdentifierRed
        }
    }

    static func hiddenPreviewsBodyPlaceholder(
        language: AppLanguage,
        risk: GateEvent.RiskLevel? = nil
    ) -> String {
        guard let risk else { return L10n.t("notif_wakeup_body", language) }
        switch risk {
        case .none: return L10n.t("notif_wakeup_placeholder_green", language)
        case .orange: return L10n.t("notif_wakeup_placeholder_orange", language)
        case .red: return L10n.t("notif_wakeup_placeholder_red", language)
        }
    }

    static func notificationIdentifier(for eventId: String?) -> String {
        guard let trimmed = eventId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !trimmed.isEmpty else {
            return genericIdentifier
        }
        return "\(eventIdentifierPrefix)\(trimmed)"
    }

    static func canonicalTier(for risk: GateEvent.RiskLevel) -> String {
        switch risk {
        case .none: return "green"
        case .orange: return "orange"
        case .red: return "red"
        }
    }

    static func genericContent(
        language: AppLanguage,
        risk: GateEvent.RiskLevel? = nil
    ) -> GenericWakeupNotificationContent {
        let titleKey: String
        if let risk {
            switch risk {
            case .none:
                titleKey = "notif_wakeup_title_green"
            case .orange:
                titleKey = "notif_wakeup_title_orange"
            case .red:
                titleKey = "notif_wakeup_title_red"
            }
        } else {
            titleKey = "notif_wakeup_title"
        }
        return GenericWakeupNotificationContent(
            title: L10n.t(titleKey, language),
            body: L10n.t("notif_wakeup_body", language)
        )
    }

    static func makeContent(
        language: AppLanguage,
        eventId: String? = nil,
        risk: GateEvent.RiskLevel? = nil
    ) -> UNMutableNotificationContent {
        let generic = genericContent(language: language, risk: risk)
        let content = UNMutableNotificationContent()
        content.title = generic.title
        content.body = generic.body
        content.sound = .default
        content.categoryIdentifier = categoryIdentifier(for: risk)
        content.interruptionLevel = .active
        var info: [AnyHashable: Any] = [:]
        if let trimmed = eventId?.trimmingCharacters(in: .whitespacesAndNewlines),
           !trimmed.isEmpty {
            info["event_id"] = trimmed
        }
        if let risk {
            info["final_tier"] = canonicalTier(for: risk)
        }
        if !info.isEmpty {
            content.userInfo = info
        }
        return content
    }

    static func makeCategory(
        language: AppLanguage,
        risk: GateEvent.RiskLevel? = nil
    ) -> UNNotificationCategory {
        let placeholder = hiddenPreviewsBodyPlaceholder(language: language, risk: risk)
        return UNNotificationCategory(
            identifier: categoryIdentifier(for: risk),
            actions: [],
            intentIdentifiers: [],
            hiddenPreviewsBodyPlaceholder: placeholder,
            options: [.hiddenPreviewsShowTitle]
        )
    }

    /// Builds all wake-up categories (neutral fallback + green/orange/red tiers) so iOS lock-screen
    /// public previews display the risk tier when `Show Previews` is "When Unlocked" or "Never" (`#281`).
    static func makeCategories(language: AppLanguage) -> Set<UNNotificationCategory> {
        [
            makeCategory(language: language, risk: nil),
            makeCategory(language: language, risk: .some(.none)),
            makeCategory(language: language, risk: .some(.orange)),
            makeCategory(language: language, risk: .some(.red)),
        ]
    }

    /// Merges all wake-up categories into `existing` without clobbering unrelated categories.
    /// Replaces any prior registration for `allCategoryIdentifiers` so locale changes take effect.
    static func mergingCategory(
        into existing: Set<UNNotificationCategory>,
        language: AppLanguage
    ) -> Set<UNNotificationCategory> {
        var merged = existing.filter { !allCategoryIdentifiers.contains($0.identifier) }
        merged.formUnion(makeCategories(language: language))
        return merged
    }
}

/// Abstracts local notification scheduling for unit testing.
protocol WakeupNotificationScheduling: AnyObject {
    func schedule(identifier: String, content: UNNotificationContent)
}

/// Production local notification scheduler backed by `UNUserNotificationCenter`.
final class SystemWakeupNotificationScheduler: WakeupNotificationScheduling {
    func schedule(identifier: String, content: UNNotificationContent) {
        let request = UNNotificationRequest(identifier: identifier, content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request) { _ in }
    }
}
