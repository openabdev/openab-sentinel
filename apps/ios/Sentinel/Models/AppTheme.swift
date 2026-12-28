import SwiftUI
import UIKit

extension Color {
    init(hex: UInt32, opacity: Double = 1.0) {
        self.init(
            .sRGB,
            red: Double((hex >> 16) & 0xFF) / 255.0,
            green: Double((hex >> 8) & 0xFF) / 255.0,
            blue: Double(hex & 0xFF) / 255.0,
            opacity: opacity
        )
    }
}

extension UIColor {
    convenience init(hex: UInt32, alpha: CGFloat = 1.0) {
        self.init(
            red: CGFloat((hex >> 16) & 0xFF) / 255.0,
            green: CGFloat((hex >> 8) & 0xFF) / 255.0,
            blue: CGFloat(hex & 0xFF) / 255.0,
            alpha: alpha
        )
    }
}

/// Canonical palette tokens matching DeepSRT News 1.1.17 (`oablab/deepsrt-x-bar`
/// `Sources/Shared/AppTheme.swift`) and `apps/shared/themes.json`.
struct CanonicalPalette: Sendable, Equatable {
    let appBackgroundHex: UInt32
    let surfaceBackgroundHex: UInt32
    let surfaceBorderHex: UInt32
    let dividerHex: UInt32
    let primaryHex: UInt32
    let onPrimaryHex: UInt32
    let titleTextHex: UInt32
    let accentHex: UInt32
    let badgeBackgroundHex: UInt32
    let badgeBorderHex: UInt32
    let badgeTextHex: UInt32
    let textPrimaryHex: UInt32
    let textSecondaryHex: UInt32
    let textMutedHex: UInt32
    let selectedSurfaceHex: UInt32

    var appBackground: Color { Color(hex: appBackgroundHex) }
    var surfaceBackground: Color { Color(hex: surfaceBackgroundHex) }
    var surfaceBorder: Color { Color(hex: surfaceBorderHex) }
    var divider: Color { Color(hex: dividerHex) }
    var primary: Color { Color(hex: primaryHex) }
    var onPrimary: Color { Color(hex: onPrimaryHex) }
    var titleText: Color { Color(hex: titleTextHex) }
    var accent: Color { Color(hex: accentHex) }
    var badgeBackground: Color { Color(hex: badgeBackgroundHex) }
    var badgeBorder: Color { Color(hex: badgeBorderHex) }
    var badgeText: Color { Color(hex: badgeTextHex) }
    var textPrimary: Color { Color(hex: textPrimaryHex) }
    var textSecondary: Color { Color(hex: textSecondaryHex) }
    var textMuted: Color { Color(hex: textMutedHex) }
    var selectedSurface: Color { Color(hex: selectedSurfaceHex) }

    var uiAppBackground: UIColor { UIColor(hex: appBackgroundHex) }
    var uiSurfaceBackground: UIColor { UIColor(hex: surfaceBackgroundHex) }
    var uiTextPrimary: UIColor { UIColor(hex: textPrimaryHex) }
    var uiPrimary: UIColor { UIColor(hex: primaryHex) }

    static func hexString(_ value: UInt32) -> String {
        String(format: "#%06X", value & 0xFFFFFF)
    }

    func webViewPayload(theme: AppTheme, appearance: AppearanceMode, isDark: Bool) -> [String: Any] {
        [
            "themeId": theme.rawValue,
            "mode": isDark ? "dark" : "light",
            "appearance": appearance.rawValue,
            "isDark": isDark,
            "bg": Self.hexString(appBackgroundHex),
            "surface": Self.hexString(surfaceBackgroundHex),
            "surface2": Self.hexString(selectedSurfaceHex),
            "border": Self.hexString(surfaceBorderHex),
            "divider": Self.hexString(dividerHex),
            "primary": Self.hexString(primaryHex),
            "onPrimary": Self.hexString(onPrimaryHex),
            "title": Self.hexString(titleTextHex),
            "accent": Self.hexString(accentHex),
            "badgeBg": Self.hexString(badgeBackgroundHex),
            "badgeBorder": Self.hexString(badgeBorderHex),
            "badgeText": Self.hexString(badgeTextHex),
            "text": Self.hexString(textPrimaryHex),
            "textSecondary": Self.hexString(textSecondaryHex),
            "muted": Self.hexString(textMutedHex)
        ]
    }
}

/// Canonical 6-theme palette matching x-deepsrt-android 1.1.17 (b5b817c) /
/// `oablab/deepsrt-x-bar` `Sources/Shared/AppTheme.swift`.
enum AppTheme: String, CaseIterable, Identifiable, Codable, Sendable {
    case `default` = "default"
    case warmSun = "warm_sun"
    case seaSalt = "sea_salt"
    case matcha = "matcha"
    case duskPurple = "dusk_purple"
    case porcelain = "porcelain"

    var id: String { rawValue }

    static let prefKey = "app_theme"
    static let defaultTheme: AppTheme = .warmSun

    var displayName: String {
        switch self {
        case .default: return "經典"
        case .warmSun: return "暖陽"
        case .seaSalt: return "海鹽"
        case .matcha: return "抹茶"
        case .duskPurple: return "暮紫"
        case .porcelain: return "青花"
        }
    }

    static func from(storageKey: String?) -> AppTheme {
        guard let storageKey else { return .defaultTheme }
        return allCases.first { $0.rawValue == storageKey } ?? .defaultTheme
    }

    func palette(isDark: Bool) -> CanonicalPalette {
        isDark ? darkPalette : lightPalette
    }

    var lightPalette: CanonicalPalette {
        switch self {
        case .default:
            return CanonicalPalette(
                appBackgroundHex: 0xF6F8FA,
                surfaceBackgroundHex: 0xFFFFFF,
                surfaceBorderHex: 0xD0D7DE,
                dividerHex: 0xE1E4E8,
                primaryHex: 0x0366D6,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x24292E,
                accentHex: 0x0366D6,
                badgeBackgroundHex: 0xEAECEF,
                badgeBorderHex: 0xD0D7DE,
                badgeTextHex: 0x57606A,
                textPrimaryHex: 0x24292E,
                textSecondaryHex: 0x57606A,
                textMutedHex: 0x6E7781,
                selectedSurfaceHex: 0xEAECEF
            )
        case .warmSun:
            return CanonicalPalette(
                appBackgroundHex: 0xFFF5EB,
                surfaceBackgroundHex: 0xFFFDF8,
                surfaceBorderHex: 0xEEDCC9,
                dividerHex: 0xEAD8C5,
                primaryHex: 0x0E7A74,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x0E7A74,
                accentHex: 0xF97316,
                badgeBackgroundHex: 0xE6F3F2,
                badgeBorderHex: 0xA8D5D2,
                badgeTextHex: 0x0B615C,
                textPrimaryHex: 0x23272E,
                textSecondaryHex: 0x5C4E44,
                textMutedHex: 0x7A6A5F,
                selectedSurfaceHex: 0xE6F3F2
            )
        case .seaSalt:
            return CanonicalPalette(
                appBackgroundHex: 0xEFF5F6,
                surfaceBackgroundHex: 0xFFFFFF,
                surfaceBorderHex: 0xD4E3E7,
                dividerHex: 0xDDE9EC,
                primaryHex: 0x1D6A85,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x1D6A85,
                accentHex: 0xF0714A,
                badgeBackgroundHex: 0xE2F0F4,
                badgeBorderHex: 0xA7CBD6,
                badgeTextHex: 0x165268,
                textPrimaryHex: 0x22303A,
                textSecondaryHex: 0x4A5E69,
                textMutedHex: 0x6B7F8A,
                selectedSurfaceHex: 0xE2F0F4
            )
        case .matcha:
            return CanonicalPalette(
                appBackgroundHex: 0xF4F6EC,
                surfaceBackgroundHex: 0xFEFEF9,
                surfaceBorderHex: 0xDCE2CE,
                dividerHex: 0xE1E6D4,
                primaryHex: 0x47663F,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x47663F,
                accentHex: 0xD97B3F,
                badgeBackgroundHex: 0xECEEE6,
                badgeBorderHex: 0xC6CCBA,
                badgeTextHex: 0x4A5243,
                textPrimaryHex: 0x2C3327,
                textSecondaryHex: 0x555C49,
                textMutedHex: 0x7A7F6E,
                selectedSurfaceHex: 0xE8EFE2
            )
        case .duskPurple:
            return CanonicalPalette(
                appBackgroundHex: 0xF5F1F8,
                surfaceBackgroundHex: 0xFFFFFF,
                surfaceBorderHex: 0xE1D8E8,
                dividerHex: 0xE6DFEC,
                primaryHex: 0x5E548E,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x5E548E,
                accentHex: 0xF4845F,
                badgeBackgroundHex: 0xECE8F4,
                badgeBorderHex: 0xC6BCE0,
                badgeTextHex: 0x4A3F78,
                textPrimaryHex: 0x2E2A38,
                textSecondaryHex: 0x5A516E,
                textMutedHex: 0x7E7690,
                selectedSurfaceHex: 0xECE8F4
            )
        case .porcelain:
            return CanonicalPalette(
                appBackgroundHex: 0xF3F6FA,
                surfaceBackgroundHex: 0xFFFFFF,
                surfaceBorderHex: 0xD6DFEB,
                dividerHex: 0xDEE6F0,
                primaryHex: 0x2C4A7C,
                onPrimaryHex: 0xFFFFFF,
                titleTextHex: 0x2C4A7C,
                accentHex: 0xC8462B,
                badgeBackgroundHex: 0xE4ECF6,
                badgeBorderHex: 0xB3C6DF,
                badgeTextHex: 0x233B66,
                textPrimaryHex: 0x232A35,
                textSecondaryHex: 0x4D5A6B,
                textMutedHex: 0x6E7A8A,
                selectedSurfaceHex: 0xE4ECF6
            )
        }
    }

    var darkPalette: CanonicalPalette {
        switch self {
        case .default:
            return CanonicalPalette(
                appBackgroundHex: 0x0D1117,
                surfaceBackgroundHex: 0x161B22,
                surfaceBorderHex: 0x30363D,
                dividerHex: 0x30363D,
                primaryHex: 0x58A6FF,
                onPrimaryHex: 0x0D1117,
                titleTextHex: 0xE6EDF3,
                accentHex: 0x58A6FF,
                badgeBackgroundHex: 0x21262D,
                badgeBorderHex: 0x30363D,
                badgeTextHex: 0x8B949E,
                textPrimaryHex: 0xE6EDF3,
                textSecondaryHex: 0x8B949E,
                textMutedHex: 0x6E7681,
                selectedSurfaceHex: 0x21262D
            )
        case .warmSun:
            return CanonicalPalette(
                appBackgroundHex: 0x1A1613,
                surfaceBackgroundHex: 0x25201C,
                surfaceBorderHex: 0x3D342D,
                dividerHex: 0x383029,
                primaryHex: 0x2FB4AC,
                onPrimaryHex: 0x0B201F,
                titleTextHex: 0x5DD3CB,
                accentHex: 0xFB923C,
                badgeBackgroundHex: 0x192E2C,
                badgeBorderHex: 0x2D5955,
                badgeTextHex: 0x7FE0D9,
                textPrimaryHex: 0xF5ECE3,
                textSecondaryHex: 0xB8A89B,
                textMutedHex: 0x9A8A7E,
                selectedSurfaceHex: 0x1E3331
            )
        case .seaSalt:
            return CanonicalPalette(
                appBackgroundHex: 0x12191D,
                surfaceBackgroundHex: 0x1B242A,
                surfaceBorderHex: 0x2D3C45,
                dividerHex: 0x26333B,
                primaryHex: 0x4BA3C3,
                onPrimaryHex: 0x0A1F28,
                titleTextHex: 0x7BC4DD,
                accentHex: 0xF58A67,
                badgeBackgroundHex: 0x182B34,
                badgeBorderHex: 0x2C5163,
                badgeTextHex: 0x8AD0E8,
                textPrimaryHex: 0xE8F0F3,
                textSecondaryHex: 0x9FB2BC,
                textMutedHex: 0x8196A1,
                selectedSurfaceHex: 0x19303B
            )
        case .matcha:
            return CanonicalPalette(
                appBackgroundHex: 0x151913,
                surfaceBackgroundHex: 0x1F241C,
                surfaceBorderHex: 0x343D2F,
                dividerHex: 0x2D3528,
                primaryHex: 0x7DA870,
                onPrimaryHex: 0x101F0C,
                titleTextHex: 0xA2C996,
                accentHex: 0xE5945E,
                badgeBackgroundHex: 0x252922,
                badgeBorderHex: 0x444B3D,
                badgeTextHex: 0xC5CCB9,
                textPrimaryHex: 0xEDF1E7,
                textSecondaryHex: 0xACB2A1,
                textMutedHex: 0x8E9583,
                selectedSurfaceHex: 0x22311E
            )
        case .duskPurple:
            return CanonicalPalette(
                appBackgroundHex: 0x17141D,
                surfaceBackgroundHex: 0x221E2A,
                surfaceBorderHex: 0x393246,
                dividerHex: 0x312B3D,
                primaryHex: 0x9F92D6,
                onPrimaryHex: 0x18122E,
                titleTextHex: 0xBFB4EB,
                accentHex: 0xF79B7C,
                badgeBackgroundHex: 0x251F35,
                badgeBorderHex: 0x493D6B,
                badgeTextHex: 0xC7BDF0,
                textPrimaryHex: 0xF1ECF7,
                textSecondaryHex: 0xB5ACC4,
                textMutedHex: 0x968DA6,
                selectedSurfaceHex: 0x2A243D
            )
        case .porcelain:
            return CanonicalPalette(
                appBackgroundHex: 0x11161F,
                surfaceBackgroundHex: 0x1A2230,
                surfaceBorderHex: 0x2E3B50,
                dividerHex: 0x263245,
                primaryHex: 0x6D95D4,
                onPrimaryHex: 0x0C1A33,
                titleTextHex: 0x99B8E8,
                accentHex: 0xDE664B,
                badgeBackgroundHex: 0x1A2638,
                badgeBorderHex: 0x334B6E,
                badgeTextHex: 0xA6C2EE,
                textPrimaryHex: 0xECF1F7,
                textSecondaryHex: 0xA3B0C2,
                textMutedHex: 0x8391A6,
                selectedSurfaceHex: 0x1C2B42
            )
        }
    }
}

/// 3-way appearance toggle matching `oablab/deepsrt-x-bar` `Sources/Shared/AppTheme.swift`.
enum AppearanceMode: String, CaseIterable, Identifiable, Codable, Sendable {
    case system = "system"
    case light = "light"
    case dark = "dark"

    var id: String { rawValue }

    static let prefKey = "app_appearance"
    static let defaultMode: AppearanceMode = .system

    var displayName: String {
        switch self {
        case .system: return "跟隨系統"
        case .light: return "淺色"
        case .dark: return "深色"
        }
    }

    var colorScheme: ColorScheme? {
        switch self {
        case .system: return nil
        case .light: return .light
        case .dark: return .dark
        }
    }

    var uiUserInterfaceStyle: UIUserInterfaceStyle {
        switch self {
        case .system: return .unspecified
        case .light: return .light
        case .dark: return .dark
        }
    }

    func isDark(systemIsDark: Bool) -> Bool {
        switch self {
        case .system: return systemIsDark
        case .light: return false
        case .dark: return true
        }
    }

    static func from(storageKey: String?) -> AppearanceMode {
        guard let storageKey else { return .defaultMode }
        return allCases.first { $0.rawValue == storageKey } ?? .defaultMode
    }
}

/// Fixed semantic colors for risk tiers and connection indicators so palette selection
/// never washes out risk signalling or connection state.
enum SentinelSemanticColors {
    static let approve = Color(hex: 0x16A34A)
    static let deny = Color(hex: 0xDC2626)

    static func riskColor(_ risk: GateEvent.RiskLevel, isDark: Bool) -> Color {
        switch risk {
        case .red: return Color(hex: isDark ? 0xEF4444 : 0xDC2626)
        case .orange: return Color(hex: isDark ? 0xF59E0B : 0xD97706)
        case .none: return Color(hex: isDark ? 0x22C55E : 0x16A34A)
        }
    }

    /// Risk label foreground colors aligned with WebView (`placeholder-card.html`
    /// `--red-text` / `--orange-text` / `--green-text`) for >= 4.5:1 contrast.
    static func riskTextColor(_ risk: GateEvent.RiskLevel, isDark: Bool) -> Color {
        switch risk {
        case .red: return Color(hex: isDark ? 0xFCA5A5 : 0xB91C1C)
        case .orange: return Color(hex: isDark ? 0xFCD34D : 0x92400E)
        case .none: return Color(hex: isDark ? 0x86EFAC : 0x166534)
        }
    }

    static func statusErrorText(isDark: Bool) -> Color {
        Color(hex: isDark ? 0xFCA5A5 : 0xB91C1C)
    }

    static func warningText(isDark: Bool) -> Color {
        Color(hex: isDark ? 0xFCD34D : 0x92400E)
    }

    static func connectionToneColor(_ tone: ConnectionIndicatorTone, isDark: Bool = true) -> Color {
        switch tone {
        case .green: return Color(hex: isDark ? 0x22C55E : 0x15803D)
        case .amber: return Color(hex: isDark ? 0xF59E0B : 0xB45309)
        case .red: return Color(hex: isDark ? 0xEF4444 : 0xDC2626)
        case .grey: return Color(hex: isDark ? 0x9CA3AF : 0x52525B)
        }
    }
}
