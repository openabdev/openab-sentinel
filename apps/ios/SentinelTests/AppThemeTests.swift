import SwiftUI
import XCTest
@testable import Sentinel

final class AppThemeTests: XCTestCase {
    func testCanonicalSixThemesMatchNamesAndOrder() {
        XCTAssertEqual(
            AppTheme.allCases.map(\.rawValue),
            ["default", "warm_sun", "sea_salt", "matcha", "dusk_purple", "porcelain"]
        )
        XCTAssertEqual(
            AppTheme.allCases.map(\.displayName),
            ["經典", "暖陽", "海鹽", "抹茶", "暮紫", "青花"]
        )
        XCTAssertEqual(AppTheme.allCases.count, 6)
    }

    func testDefaultThemeIsWarmSunForFreshInstallAndUnknownKeys() {
        XCTAssertEqual(AppTheme.defaultTheme, .warmSun)
        XCTAssertEqual(AppTheme.prefKey, "app_theme")
        XCTAssertEqual(AppTheme.from(storageKey: nil), .warmSun)
        XCTAssertEqual(AppTheme.from(storageKey: ""), .warmSun)
        XCTAssertEqual(AppTheme.from(storageKey: "unknown_theme"), .warmSun)
    }

    func testCanonicalHexPalettesMatchExpectedValues() {
        let warmLight = AppTheme.warmSun.palette(isDark: false)
        XCTAssertEqual(warmLight.appBackgroundHex, 0xFFF5EB)
        XCTAssertEqual(warmLight.surfaceBackgroundHex, 0xFFFDF8)
        XCTAssertEqual(warmLight.primaryHex, 0x0E7A74)
        XCTAssertEqual(warmLight.accentHex, 0xF97316)

        let warmDark = AppTheme.warmSun.palette(isDark: true)
        XCTAssertEqual(warmDark.appBackgroundHex, 0x1A1613)
        XCTAssertEqual(warmDark.surfaceBackgroundHex, 0x25201C)
        XCTAssertEqual(warmDark.primaryHex, 0x2FB4AC)
        XCTAssertEqual(warmDark.accentHex, 0xFB923C)

        XCTAssertEqual(AppTheme.default.lightPalette.appBackgroundHex, 0xF6F8FA)
        XCTAssertEqual(AppTheme.default.darkPalette.appBackgroundHex, 0x0D1117)
        XCTAssertEqual(AppTheme.seaSalt.lightPalette.appBackgroundHex, 0xEFF5F6)
        XCTAssertEqual(AppTheme.seaSalt.darkPalette.appBackgroundHex, 0x12191D)
        XCTAssertEqual(AppTheme.matcha.lightPalette.appBackgroundHex, 0xF4F6EC)
        XCTAssertEqual(AppTheme.matcha.darkPalette.appBackgroundHex, 0x151913)
        XCTAssertEqual(AppTheme.duskPurple.lightPalette.appBackgroundHex, 0xF5F1F8)
        XCTAssertEqual(AppTheme.duskPurple.darkPalette.appBackgroundHex, 0x17141D)
        XCTAssertEqual(AppTheme.porcelain.lightPalette.appBackgroundHex, 0xF3F6FA)
        XCTAssertEqual(AppTheme.porcelain.darkPalette.appBackgroundHex, 0x11161F)
    }

    func testAppearanceModeDefaultsToSystemAndMapsCorrectly() {
        XCTAssertEqual(AppearanceMode.defaultMode, .system)
        XCTAssertEqual(AppearanceMode.prefKey, "app_appearance")
        XCTAssertEqual(AppearanceMode.allCases.map(\.rawValue), ["system", "light", "dark"])
        XCTAssertEqual(AppearanceMode.allCases.map(\.displayName), ["跟隨系統", "淺色", "深色"])
        XCTAssertEqual(AppearanceMode.from(storageKey: nil), .system)
        XCTAssertEqual(AppearanceMode.from(storageKey: "invalid"), .system)

        XCTAssertNil(AppearanceMode.system.colorScheme)
        XCTAssertEqual(AppearanceMode.light.colorScheme, .light)
        XCTAssertEqual(AppearanceMode.dark.colorScheme, .dark)

        XCTAssertTrue(AppearanceMode.system.isDark(systemIsDark: true))
        XCTAssertFalse(AppearanceMode.system.isDark(systemIsDark: false))
        XCTAssertFalse(AppearanceMode.light.isDark(systemIsDark: true))
        XCTAssertFalse(AppearanceMode.light.isDark(systemIsDark: false))
        XCTAssertTrue(AppearanceMode.dark.isDark(systemIsDark: true))
        XCTAssertTrue(AppearanceMode.dark.isDark(systemIsDark: false))
    }

    @MainActor
    func testThemeAndAppearancePersistInUserDefaults() throws {
        let suiteName = "com.ttmuse.sentinel.tests.theme-\(UUID().uuidString)"
        let defaults = try XCTUnwrap(UserDefaults(suiteName: suiteName))
        defer { defaults.removePersistentDomain(forName: suiteName) }

        let tempQueueURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("sentinel-theme-persist-\(UUID().uuidString).json")
        defer { try? FileManager.default.removeItem(at: tempQueueURL) }

        let state1 = AppState(
            signingService: MockSigningService(),
            decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
            userDefaults: defaults
        )
        XCTAssertEqual(state1.appTheme, .warmSun)
        XCTAssertEqual(state1.appearanceMode, .system)

        for theme in AppTheme.allCases {
            state1.appTheme = theme
            let state2 = AppState(
                signingService: MockSigningService(),
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                userDefaults: defaults
            )
            XCTAssertEqual(state2.appTheme, theme)
        }

        for mode in AppearanceMode.allCases {
            state1.appearanceMode = mode
            let state2 = AppState(
                signingService: MockSigningService(),
                decisionQueue: OfflineDecisionQueue(fileURL: tempQueueURL),
                userDefaults: defaults
            )
            XCTAssertEqual(state2.appearanceMode, mode)
        }
    }

    func testWebViewColorPaletteBridgeEncodesPayloadSafely() throws {
        let js = SentinelBridge.applyColorPaletteJavaScript(
            theme: .warmSun,
            appearance: .light,
            isDark: false
        )
        let prefix = "window.SentinelApp && typeof window.SentinelApp.applyColorPalette === 'function' && window.SentinelApp.applyColorPalette("
        let suffix = ");"
        XCTAssertTrue(js.hasPrefix(prefix))
        XCTAssertTrue(js.hasSuffix(suffix))
        XCTAssertFalse(js.contains("</script>"))

        let jsonSlice = String(js.dropFirst(prefix.count).dropLast(suffix.count))
        let obj = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(jsonSlice.utf8)) as? [String: Any])
        XCTAssertEqual(obj["themeId"] as? String, "warm_sun")
        XCTAssertEqual(obj["mode"] as? String, "light")
        XCTAssertEqual(obj["appearance"] as? String, "light")
        XCTAssertEqual(obj["isDark"] as? Bool, false)
        XCTAssertEqual(obj["bg"] as? String, "#FFF5EB")
        XCTAssertEqual(obj["surface"] as? String, "#FFFDF8")
        XCTAssertEqual(obj["primary"] as? String, "#0E7A74")
    }

    private func repoRootURL() -> URL {
        // apps/ios/SentinelTests/AppThemeTests.swift -> repo root is 4 levels up
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func extractSection(from text: String, startMarker: String, endMarker: String) throws -> String {
        let startRange = try XCTUnwrap(text.range(of: startMarker), "Missing marker '\(startMarker)'")
        let endRange = try XCTUnwrap(
            text.range(of: endMarker, range: startRange.upperBound..<text.endIndex),
            "Missing end marker '\(endMarker)' after '\(startMarker)'"
        )
        return String(text[startRange.lowerBound..<endRange.upperBound])
    }

    func testSharedThemesJsonMatchesIOSDefinitions() throws {
        let url = repoRootURL().appendingPathComponent("apps/shared/themes.json")
        let data = try Data(contentsOf: url)
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])

        XCTAssertEqual(json["themePrefKey"] as? String, AppTheme.prefKey)
        XCTAssertEqual(json["defaultTheme"] as? String, AppTheme.defaultTheme.rawValue)
        XCTAssertEqual(json["appearancePrefKey"] as? String, AppearanceMode.prefKey)
        XCTAssertEqual(json["defaultAppearance"] as? String, AppearanceMode.defaultMode.rawValue)

        let appearances = try XCTUnwrap(json["appearances"] as? [[String: String]])
        XCTAssertEqual(appearances.count, AppearanceMode.allCases.count)
        for (idx, item) in appearances.enumerated() {
            let mode = AppearanceMode.allCases[idx]
            XCTAssertEqual(item["id"], mode.rawValue, "appearance[\(idx)].id")
            XCTAssertEqual(item["displayName"], mode.displayName, "appearance[\(idx)].displayName")
        }

        let themes = try XCTUnwrap(json["themes"] as? [[String: Any]])
        XCTAssertEqual(themes.count, AppTheme.allCases.count)
        for (idx, item) in themes.enumerated() {
            let theme = AppTheme.allCases[idx]
            XCTAssertEqual(item["id"] as? String, theme.rawValue, "theme[\(idx)].id")
            XCTAssertEqual(item["displayName"] as? String, theme.displayName, "theme[\(idx)].displayName")

            let pairs: [(String, CanonicalPalette)] = [("light", theme.lightPalette), ("dark", theme.darkPalette)]
            for (modeKey, palette) in pairs {
                let p = try XCTUnwrap(item[modeKey] as? [String: String], "\(theme.rawValue).\(modeKey)")
                let ctx = "\(theme.rawValue).\(modeKey)"
                XCTAssertEqual(p["appBackground"], CanonicalPalette.hexString(palette.appBackgroundHex), "\(ctx).appBackground")
                XCTAssertEqual(p["surfaceBackground"], CanonicalPalette.hexString(palette.surfaceBackgroundHex), "\(ctx).surfaceBackground")
                XCTAssertEqual(p["surfaceBorder"], CanonicalPalette.hexString(palette.surfaceBorderHex), "\(ctx).surfaceBorder")
                XCTAssertEqual(p["divider"], CanonicalPalette.hexString(palette.dividerHex), "\(ctx).divider")
                XCTAssertEqual(p["primary"], CanonicalPalette.hexString(palette.primaryHex), "\(ctx).primary")
                XCTAssertEqual(p["onPrimary"], CanonicalPalette.hexString(palette.onPrimaryHex), "\(ctx).onPrimary")
                XCTAssertEqual(p["titleText"], CanonicalPalette.hexString(palette.titleTextHex), "\(ctx).titleText")
                XCTAssertEqual(p["accent"], CanonicalPalette.hexString(palette.accentHex), "\(ctx).accent")
                XCTAssertEqual(p["badgeBackground"], CanonicalPalette.hexString(palette.badgeBackgroundHex), "\(ctx).badgeBackground")
                XCTAssertEqual(p["badgeBorder"], CanonicalPalette.hexString(palette.badgeBorderHex), "\(ctx).badgeBorder")
                XCTAssertEqual(p["badgeText"], CanonicalPalette.hexString(palette.badgeTextHex), "\(ctx).badgeText")
                XCTAssertEqual(p["textPrimary"], CanonicalPalette.hexString(palette.textPrimaryHex), "\(ctx).textPrimary")
                XCTAssertEqual(p["textSecondary"], CanonicalPalette.hexString(palette.textSecondaryHex), "\(ctx).textSecondary")
                XCTAssertEqual(p["textMuted"], CanonicalPalette.hexString(palette.textMutedHex), "\(ctx).textMuted")
                XCTAssertEqual(p["selectedSurface"], CanonicalPalette.hexString(palette.selectedSurfaceHex), "\(ctx).selectedSurface")
            }
        }
    }

    func testPlaceholderCardThemeTokensMatchBetweenIOSAndAndroid() throws {
        let root = repoRootURL()
        let androidHtml = try String(
            contentsOf: root.appendingPathComponent("apps/android/app/src/main/assets/placeholder-card.html"),
            encoding: .utf8
        )
        let iosHtml = try String(
            contentsOf: root.appendingPathComponent("apps/ios/Sentinel/Resources/placeholder-card.html"),
            encoding: .utf8
        )

        XCTAssertEqual(
            try extractSection(from: androidHtml, startMarker: ":root {", endMarker: "}"),
            try extractSection(from: iosHtml, startMarker: ":root {", endMarker: "}"),
            "CSS :root tokens drifted between Android and iOS placeholder-card.html"
        )
        XCTAssertEqual(
            try extractSection(from: androidHtml, startMarker: "body[data-mode=\"light\"] {", endMarker: "}"),
            try extractSection(from: iosHtml, startMarker: "body[data-mode=\"light\"] {", endMarker: "}"),
            "CSS body[data-mode=\"light\"] tokens drifted between Android and iOS placeholder-card.html"
        )
        XCTAssertEqual(
            try extractSection(from: androidHtml, startMarker: "function applyPaletteVars(palette) {", endMarker: "\n  }"),
            try extractSection(from: iosHtml, startMarker: "function applyPaletteVars(palette) {", endMarker: "\n  }"),
            "JS applyPaletteVars drifted between Android and iOS placeholder-card.html"
        )
    }

    func testLightModeMutedSecondarySeparationAndConnectionTones() {
        for theme in AppTheme.allCases {
            XCTAssertNotEqual(
                theme.lightPalette.textSecondaryHex,
                theme.lightPalette.textMutedHex,
                "\(theme.rawValue).light textSecondary and textMuted must be distinct"
            )
        }
        let lightColors = Set([
            SentinelSemanticColors.connectionToneColor(.green, isDark: false),
            SentinelSemanticColors.connectionToneColor(.amber, isDark: false),
            SentinelSemanticColors.connectionToneColor(.red, isDark: false),
            SentinelSemanticColors.connectionToneColor(.grey, isDark: false)
        ])
        XCTAssertEqual(lightColors.count, 4)
    }

    func testAutopilotBannerUsesAdaptiveGreenTokensWithWCAGAAContrast() throws {
        let root = repoRootURL()
        let iosHtml = try String(
            contentsOf: root.appendingPathComponent("apps/ios/Sentinel/Resources/placeholder-card.html"),
            encoding: .utf8
        )

        let bannerCss = try extractSection(from: iosHtml, startMarker: ".autopilot-banner {", endMarker: "}")
        XCTAssertTrue(bannerCss.contains("color: var(--green-text);"), "Banner text must use adaptive --green-text")
        XCTAssertTrue(bannerCss.contains("background: var(--green-bg);"), "Banner background must use adaptive --green-bg")
        XCTAssertTrue(bannerCss.contains("border: 1px solid var(--green-border);"), "Banner border must use adaptive --green-border")
        XCTAssertFalse(bannerCss.contains("#a7f3d0"), "Hardcoded pale green #a7f3d0 washes out in light mode")

        let lightCountdownCss = try extractSection(
            from: iosHtml,
            startMarker: "body[data-mode=\"light\"] .autopilot-countdown {",
            endMarker: "}"
        )
        XCTAssertTrue(lightCountdownCss.contains("color: #ffffff;"))
        XCTAssertTrue(lightCountdownCss.contains("background: var(--green-text);"))

        func rgb(_ hex: UInt32) -> (Double, Double, Double) {
            (
                Double((hex >> 16) & 0xFF),
                Double((hex >> 8) & 0xFF),
                Double(hex & 0xFF)
            )
        }
        func composite(fg: (Double, Double, Double), alpha: Double, bg: (Double, Double, Double)) -> (Double, Double, Double) {
            (
                fg.0 * alpha + bg.0 * (1.0 - alpha),
                fg.1 * alpha + bg.1 * (1.0 - alpha),
                fg.2 * alpha + bg.2 * (1.0 - alpha)
            )
        }
        func luminance(_ c: (Double, Double, Double)) -> Double {
            func ch(_ v: Double) -> Double {
                let s = v / 255.0
                return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * ch(c.0) + 0.7152 * ch(c.1) + 0.0722 * ch(c.2)
        }
        func contrast(_ a: (Double, Double, Double), _ b: (Double, Double, Double)) -> Double {
            let la = luminance(a)
            let lb = luminance(b)
            return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
        }

        // Verify WCAG AA (>= 4.5:1) across all 6 canonical themes in both light and dark modes
        for theme in AppTheme.allCases {
            let lightBannerBg = composite(fg: rgb(0x16A34A), alpha: 0.14, bg: rgb(theme.lightPalette.surfaceBackgroundHex))
            let lightRatio = contrast(rgb(0x166534), lightBannerBg)
            XCTAssertGreaterThanOrEqual(
                lightRatio,
                4.5,
                "\(theme.rawValue).light autopilot banner contrast \(lightRatio) < 4.5:1"
            )

            let darkBannerBg = composite(fg: rgb(0x22C55E), alpha: 0.18, bg: rgb(theme.darkPalette.surfaceBackgroundHex))
            let darkRatio = contrast(rgb(0x86EFAC), darkBannerBg)
            XCTAssertGreaterThanOrEqual(
                darkRatio,
                4.5,
                "\(theme.rawValue).dark autopilot banner contrast \(darkRatio) < 4.5:1"
            )
        }

        let lightPillRatio = contrast(rgb(0xFFFFFF), rgb(0x166534))
        XCTAssertGreaterThanOrEqual(lightPillRatio, 4.5, "Light mode countdown pill contrast must be >= 4.5:1")
    }

    func testRiskBadgeStaysSingleLineWithoutWrapping() throws {
        let root = repoRootURL()
        let iosHtml = try String(
            contentsOf: root.appendingPathComponent("apps/ios/Sentinel/Resources/placeholder-card.html"),
            encoding: .utf8
        )

        let riskBadgeCss = try extractSection(from: iosHtml, startMarker: ".risk-badge {", endMarker: "}")
        XCTAssertTrue(riskBadgeCss.contains("white-space: nowrap;"), ".risk-badge must not wrap across lines")
        XCTAssertTrue(riskBadgeCss.contains("flex-shrink: 0;"), ".risk-badge must not shrink in flex header")

        let headerMetaCss = try extractSection(from: iosHtml, startMarker: ".header-row .meta-line {", endMarker: "}")
        XCTAssertTrue(headerMetaCss.contains("min-width: 0;"))
        XCTAssertTrue(headerMetaCss.contains("text-overflow: ellipsis;"))
    }

    func testSiblingTierBadgesAndStatusPillsMeetWCAGAAContrastInLightAndDarkModes() throws {
        let root = repoRootURL()
        let iosHtml = try String(
            contentsOf: root.appendingPathComponent("apps/ios/Sentinel/Resources/placeholder-card.html"),
            encoding: .utf8
        )

        let lightVars = try extractSection(from: iosHtml, startMarker: "body[data-mode=\"light\"] {", endMarker: "}")
        XCTAssertTrue(lightVars.contains("--orange-text: #92400e;"), "Light orange text must be #92400e for >= 4.5:1 on --orange-bg")
        XCTAssertTrue(lightVars.contains("--red-text: #b91c1c;"))
        XCTAssertTrue(lightVars.contains("--green-text: #166534;"))

        // Defensive prefers-color-scheme: light fallback prevents pre-JS pale-on-light flash
        XCTAssertTrue(iosHtml.contains("@media (prefers-color-scheme: light)"), "Missing prefers-color-scheme: light fallback")
        XCTAssertTrue(iosHtml.contains("body:not([data-mode=\"dark\"]) .autopilot-countdown"), "Missing light media fallback for autopilot countdown")

        // Expired section heading must use adaptive --muted rather than hardcoded pale #9ca3af
        let expiredHeadingCss = try extractSection(from: iosHtml, startMarker: ".expired-section-heading {", endMarker: "}")
        XCTAssertTrue(expiredHeadingCss.contains("color: var(--muted);"))
        XCTAssertFalse(expiredHeadingCss.contains("#9ca3af"))

        // Discard swipe stamp must define a dark-ink Light-mode override
        let lightDiscardCss = try extractSection(
            from: iosHtml,
            startMarker: "body[data-mode=\"light\"] .swipe-stamp.discard {",
            endMarker: "}"
        )
        XCTAssertTrue(lightDiscardCss.contains("color: #374151;"))

        func rgb(_ hex: UInt32) -> (Double, Double, Double) {
            (Double((hex >> 16) & 0xFF), Double((hex >> 8) & 0xFF), Double(hex & 0xFF))
        }
        func composite(fg: (Double, Double, Double), alpha: Double, bg: (Double, Double, Double)) -> (Double, Double, Double) {
            (
                fg.0 * alpha + bg.0 * (1.0 - alpha),
                fg.1 * alpha + bg.1 * (1.0 - alpha),
                fg.2 * alpha + bg.2 * (1.0 - alpha)
            )
        }
        func luminance(_ c: (Double, Double, Double)) -> Double {
            func ch(_ v: Double) -> Double {
                let s = v / 255.0
                return s <= 0.03928 ? s / 12.92 : pow((s + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * ch(c.0) + 0.7152 * ch(c.1) + 0.0722 * ch(c.2)
        }
        func contrast(_ a: (Double, Double, Double), _ b: (Double, Double, Double)) -> Double {
            let la = luminance(a)
            let lb = luminance(b)
            return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
        }

        // Verify all 3 semantic tier badges/pills (green, orange, red) achieve WCAG AA (>= 4.5:1)
        // across all 6 canonical themes in BOTH Light and Dark modes.
        for theme in AppTheme.allCases {
            let lightSurface = rgb(theme.lightPalette.surfaceBackgroundHex)
            let lightGreenBg = composite(fg: rgb(0x16A34A), alpha: 0.14, bg: lightSurface)
            let lightOrangeBg = composite(fg: rgb(0xD97706), alpha: 0.14, bg: lightSurface)
            let lightRedBg = composite(fg: rgb(0xDC2626), alpha: 0.14, bg: lightSurface)
            let lightDiscardBg = composite(fg: rgb(0x6B7280), alpha: 0.16, bg: lightSurface)

            XCTAssertGreaterThanOrEqual(contrast(rgb(0x166534), lightGreenBg), 4.5, "\(theme.rawValue).light green badge < 4.5:1")
            XCTAssertGreaterThanOrEqual(contrast(rgb(0x92400E), lightOrangeBg), 4.5, "\(theme.rawValue).light orange badge < 4.5:1")
            XCTAssertGreaterThanOrEqual(contrast(rgb(0xB91C1C), lightRedBg), 4.5, "\(theme.rawValue).light red badge < 4.5:1")
            XCTAssertGreaterThanOrEqual(contrast(rgb(0x374151), lightDiscardBg), 4.5, "\(theme.rawValue).light discard stamp < 4.5:1")

            let darkSurface = rgb(theme.darkPalette.surfaceBackgroundHex)
            let darkGreenBg = composite(fg: rgb(0x22C55E), alpha: 0.18, bg: darkSurface)
            let darkOrangeBg = composite(fg: rgb(0xF59E0B), alpha: 0.18, bg: darkSurface)
            let darkRedBg = composite(fg: rgb(0xEF4444), alpha: 0.22, bg: darkSurface)

            XCTAssertGreaterThanOrEqual(contrast(rgb(0x86EFAC), darkGreenBg), 4.5, "\(theme.rawValue).dark green badge < 4.5:1")
            XCTAssertGreaterThanOrEqual(contrast(rgb(0xFCD34D), darkOrangeBg), 4.5, "\(theme.rawValue).dark orange badge < 4.5:1")
            XCTAssertGreaterThanOrEqual(contrast(rgb(0xFCA5A5), darkRedBg), 4.5, "\(theme.rawValue).dark red badge < 4.5:1")
        }

        // Verify SwiftUI semantic color tokens stay aligned with WebView --orange-text
        XCTAssertEqual(SentinelSemanticColors.riskTextColor(.orange, isDark: false), Color(hex: 0x92400E))
        XCTAssertEqual(SentinelSemanticColors.warningText(isDark: false), Color(hex: 0x92400E))
    }
}
