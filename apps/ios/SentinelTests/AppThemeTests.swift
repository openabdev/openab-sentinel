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
            ["預設", "暖陽", "海鹽", "抹茶", "暮紫", "青花"]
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
}
