import XCTest
@testable import Sentinel

@MainActor
final class AppLanguageTests: XCTestCase {
    private var suiteName: String!
    private var defaults: UserDefaults!

    override func setUp() {
        super.setUp()
        suiteName = "com.ttmuse.sentinel.tests.language.\(UUID().uuidString)"
        defaults = UserDefaults(suiteName: suiteName)!
        defaults.removePersistentDomain(forName: suiteName)
    }

    override func tearDown() {
        defaults.removePersistentDomain(forName: suiteName)
        defaults = nil
        suiteName = nil
        super.tearDown()
    }

    func testDefaultLanguageIsTraditionalChinese() {
        let state = AppState(userDefaults: defaults)
        XCTAssertEqual(state.appLanguage, .zhHant)
        XCTAssertEqual(state.appLanguage.rawValue, "zh-Hant")
        XCTAssertEqual(state.appLanguage.displayName, "繁體中文")
    }

    func testLanguageSwitchPersistsAcrossAppStateRestart() {
        let first = AppState(userDefaults: defaults)
        XCTAssertEqual(first.appLanguage, .zhHant)

        first.appLanguage = .en
        let second = AppState(userDefaults: defaults)
        XCTAssertEqual(second.appLanguage, .en)
        XCTAssertEqual(second.appLanguage.displayName, "English")

        second.appLanguage = .zhHant
        let third = AppState(userDefaults: defaults)
        XCTAssertEqual(third.appLanguage, .zhHant)
    }

    func testFromWireNormalizesAndFallsBackToZhHant() {
        XCTAssertEqual(AppLanguage.fromWire(nil), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire(""), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire("zh-Hant"), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire("zh-TW"), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire("zh-hk"), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire("ja-JP"), .zhHant)
        XCTAssertEqual(AppLanguage.fromWire("en"), .en)
        XCTAssertEqual(AppLanguage.fromWire("EN-US"), .en)
    }

    func testLocalizedStringsResolveDistinctZhHantAndEnValues() {
        XCTAssertEqual(L10n.t("nav_title_settings", .zhHant), "設定")
        XCTAssertEqual(L10n.t("nav_title_settings", .en), "Settings")

        XCTAssertEqual(L10n.t("settings_section_language", .zhHant), "語言")
        XCTAssertEqual(L10n.t("settings_section_language", .en), "Language")

        XCTAssertEqual(L10n.t("detail_expired_banner", .zhHant), "此請求已過期")
        XCTAssertEqual(L10n.t("detail_expired_banner", .en), "This request has expired")

        XCTAssertEqual(L10n.t("detail_reason_missing", .zhHant), "未提供理由")
        XCTAssertEqual(L10n.t("detail_reason_missing", .en), "No reason provided")

        XCTAssertEqual(L10n.t("risk_red", .zhHant), "紅色鎖定")
        XCTAssertEqual(L10n.t("risk_red", .en), "Locked (Red)")

        XCTAssertEqual(L10n.t("history_empty_title", .zhHant), "尚無決定紀錄")
        XCTAssertEqual(L10n.t("history_empty_title", .en), "No decisions yet")
    }

    func testBridgeSetLocaleJavaScriptEncodesWireValue() {
        XCTAssertTrue(SentinelBridge.setLocaleJavaScript(language: .zhHant).contains("setLocale(\"zh-Hant\")"))
        XCTAssertTrue(SentinelBridge.setLocaleJavaScript(language: .en).contains("setLocale(\"en\")"))
    }
}
