import Foundation

/// Bilingual UI language preference (`#297`).
/// Fresh installs default to Traditional Chinese (`.zhHant`).
enum AppLanguage: String, Codable, Equatable, CaseIterable, Identifiable {
    case zhHant = "zh-Hant"
    case en = "en"

    static let `default`: AppLanguage = .zhHant

    var id: String { rawValue }

    var displayName: String {
        switch self {
        case .zhHant: return "繁體中文"
        case .en: return "English"
        }
    }

    var locale: Locale {
        Locale(identifier: rawValue)
    }

    static func fromWire(_ raw: String?) -> AppLanguage {
        guard let normalized = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !normalized.isEmpty else {
            return .default
        }
        switch normalized {
        case "en", "en-us", "en-gb":
            return .en
        case "zh-hant", "zh-tw", "zh-hk", "zh-mo":
            return .zhHant
        default:
            return .default
        }
    }
}

/// Deterministic bundle-backed localization lookup so switching language updates
/// all SwiftUI views and status banners immediately without requiring an app restart.
enum L10n {
    private static func bundle(for language: AppLanguage) -> Bundle {
        if let path = Bundle.main.path(forResource: language.rawValue, ofType: "lproj"),
           let bundle = Bundle(path: path) {
            return bundle
        }
        if language == .zhHant,
           let path = Bundle.main.path(forResource: "zh-Hant", ofType: "lproj"),
           let bundle = Bundle(path: path) {
            return bundle
        }
        return .main
    }

    static func t(_ key: String, _ language: AppLanguage) -> String {
        let targetBundle = bundle(for: language)
        let localized = targetBundle.localizedString(forKey: key, value: nil, table: nil)
        if localized != key {
            return localized
        }
        // Fallback to English bundle if a key is missing in the selected bundle.
        if language != .en,
           let enPath = Bundle.main.path(forResource: "en", ofType: "lproj"),
           let enBundle = Bundle(path: enPath) {
            return enBundle.localizedString(forKey: key, value: key, table: nil)
        }
        return localized
    }

    static func f(_ key: String, _ language: AppLanguage, _ args: CVarArg...) -> String {
        String(format: t(key, language), locale: language.locale, arguments: args)
    }

    static func themeName(_ theme: ThemeID, _ language: AppLanguage) -> String {
        switch theme {
        case .styleA: return t("theme_style_a", language)
        case .styleB: return t("theme_style_b", language)
        case .styleC: return t("theme_style_c", language)
        case .styleD: return t("theme_style_d", language)
        }
    }

    static func faceIDPolicyName(_ policy: FaceIDPolicy, _ language: AppLanguage) -> String {
        switch policy {
        case .all: return t("faceid_all_name", language)
        case .none: return t("faceid_none_name", language)
        case .mediumAndHigh: return t("faceid_medium_high_name", language)
        case .highOnly: return t("faceid_high_only_name", language)
        }
    }

    static func faceIDPolicyDescription(_ policy: FaceIDPolicy, _ language: AppLanguage) -> String {
        switch policy {
        case .all: return t("faceid_all_desc", language)
        case .none: return t("faceid_none_desc", language)
        case .mediumAndHigh: return t("faceid_medium_high_desc", language)
        case .highOnly: return t("faceid_high_only_desc", language)
        }
    }

    static func connectionModeName(_ mode: ConnectionMode, _ language: AppLanguage) -> String {
        switch mode {
        case .apns: return t("conn_apns_name", language)
        case .websocket: return t("conn_ws_name", language)
        }
    }

    static func connectionModeDescription(_ mode: ConnectionMode, _ language: AppLanguage) -> String {
        switch mode {
        case .apns: return t("conn_apns_desc", language)
        case .websocket: return t("conn_ws_desc", language)
        }
    }

    static func riskLabel(_ risk: GateEvent.RiskLevel, _ language: AppLanguage) -> String {
        switch risk {
        case .none: return t("risk_none", language)
        case .orange: return t("risk_orange", language)
        case .red: return t("risk_red", language)
        }
    }

    static func visibilityLabel(_ raw: String?, _ language: AppLanguage) -> String? {
        guard let normalized = raw?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !normalized.isEmpty else {
            return nil
        }
        switch normalized {
        case "private", "私人 repo":
            return t("visibility_private", language)
        case "public", "公開 repo":
            return t("visibility_public", language)
        default:
            return nil
        }
    }
}
