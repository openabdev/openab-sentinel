import JavaScriptCore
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

        XCTAssertEqual(L10n.t("risk_none", .zhHant), "低風險")
        XCTAssertEqual(L10n.t("risk_none", .en), "Low risk")
        XCTAssertEqual(L10n.t("risk_orange", .zhHant), "中風險")
        XCTAssertEqual(L10n.t("risk_orange", .en), "Medium risk")
        XCTAssertEqual(L10n.t("risk_red", .zhHant), "紅色鎖定")
        XCTAssertEqual(L10n.t("risk_red", .en), "Locked (Red)")
        XCTAssertEqual(L10n.t("detail_tier_source_label", .zhHant), "分級來源")
        XCTAssertEqual(L10n.t("detail_tier_source_label", .en), "Tier source")

        XCTAssertEqual(L10n.t("history_empty_title", .zhHant), "尚無決定紀錄")
        XCTAssertEqual(L10n.t("history_empty_title", .en), "No decisions yet")

        XCTAssertEqual(L10n.t("settings_icon_pushou_title", .zhHant), "鋪首獸面 K")
        XCTAssertEqual(L10n.t("settings_icon_pushou_title", .en), "Pu-Shou K")
        XCTAssertEqual(L10n.t("settings_icon_shaobing_title", .zhHant), "原版燒餅")
        XCTAssertEqual(L10n.t("settings_icon_shaobing_title", .en), "Classic Shaobing")
        XCTAssertEqual(L10n.t("settings_app_version", .zhHant), "版本")
        XCTAssertEqual(L10n.t("settings_app_version", .en), "Version")
        XCTAssertNil(L10n.t("settings_icon_pushou_title", .en).range(of: "[\\u4e00-\\u9fff]", options: .regularExpression))
        XCTAssertNil(L10n.t("settings_icon_shaobing_title", .en).range(of: "[\\u4e00-\\u9fff]", options: .regularExpression))

        XCTAssertEqual(L10n.t("settings_section_autopilot", .zhHant), "7. 自動允許模式（#296）")
        XCTAssertEqual(L10n.t("settings_section_autopilot", .en), "7. Autopilot (#296)")
        XCTAssertEqual(L10n.t("settings_theme_picker", .zhHant), "顯示方式")
        XCTAssertEqual(L10n.t("settings_theme_picker", .en), "Display Style")
        XCTAssertEqual(L10n.t("settings_section_swipe", .zhHant), "2. 滑動方向")
        XCTAssertEqual(L10n.t("settings_section_swipe", .en), "2. Swipe Direction")
        XCTAssertFalse(L10n.t("settings_section_autopilot", .zhHant).localizedCaseInsensitiveContains("Autopilot"))
        XCTAssertFalse(L10n.t("settings_autopilot_note", .zhHant).localizedCaseInsensitiveContains("Autopilot"))
        XCTAssertNil(L10n.t("settings_section_autopilot", .en).range(of: "[\\u4e00-\\u9fff]", options: .regularExpression))
        XCTAssertNil(L10n.t("settings_autopilot_note", .en).range(of: "[\\u4e00-\\u9fff]", options: .regularExpression))
    }

    func testBridgeSetLocaleJavaScriptEncodesWireValue() {
        XCTAssertTrue(SentinelBridge.setLocaleJavaScript(language: .zhHant).contains("setLocale(\"zh-Hant\")"))
        XCTAssertTrue(SentinelBridge.setLocaleJavaScript(language: .en).contains("setLocale(\"en\")"))
    }

    func testLocalizedPasskeyAndAuthMethodLabels() {
        XCTAssertEqual(
            PasskeyError.notPaired.localizedDescription(for: .en),
            L10n.t("passkey_err_not_paired", .en)
        )
        XCTAssertEqual(
            PasskeyError.notPaired.localizedDescription(for: .zhHant),
            L10n.t("passkey_err_not_paired", .zhHant)
        )
        XCTAssertNotEqual(
            PasskeyError.sessionExpired.localizedDescription(for: .en),
            PasskeyError.sessionExpired.localizedDescription(for: .zhHant)
        )

        XCTAssertEqual(
            L10n.authMethodLabel(LocalAuthSigningService.fallbackAuthMethodLabel, .en),
            L10n.t("auth_method_fallback", .en)
        )
        XCTAssertEqual(
            L10n.authMethodLabel(LocalAuthSigningService.policyBypassAuthMethodLabel, .zhHant),
            L10n.t("auth_method_policy_bypass", .zhHant)
        )
        XCTAssertEqual(
            L10n.authMethodLabel(LocalAuthSigningService.rejectBypassAuthMethodLabel, .en),
            L10n.t("auth_method_reject_bypass", .en)
        )
    }

    func testMissingKeyFallsBackToRawKeyWithoutCrashingWhenAssertDisabled() {
        XCTAssertEqual(L10n.t("nonexistent_key_xyz", .zhHant, assertOnMissing: false), "nonexistent_key_xyz")
        XCTAssertEqual(L10n.t("nonexistent_key_xyz", .en, assertOnMissing: false), "nonexistent_key_xyz")
    }

    func testLocalizableStringsKeyParityBetweenZhHantAndEn() throws {
        let zhURL = try XCTUnwrap(Bundle.main.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "zh-Hant"))
        let enURL = try XCTUnwrap(Bundle.main.url(forResource: "Localizable", withExtension: "strings", subdirectory: nil, localization: "en"))
        let zhDict = try XCTUnwrap(NSDictionary(contentsOf: zhURL) as? [String: String])
        let enDict = try XCTUnwrap(NSDictionary(contentsOf: enURL) as? [String: String])
        XCTAssertEqual(Set(zhDict.keys), Set(enDict.keys), "zh-Hant and en Localizable.strings must have exact key parity")
    }

    func testHtmlSetLocaleUsesStrictNormalization() throws {
        let url = try XCTUnwrap(Bundle.main.url(forResource: "placeholder-card", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)
        XCTAssertFalse(html.contains(".startsWith('en')"), "setLocale must not prefix-match 'en'")
        XCTAssertTrue(html.contains(".trim().toLowerCase()"))
        XCTAssertTrue(html.contains("normalized === 'en' ? 'en' : 'zh-Hant'"))
        XCTAssertFalse(html.contains("EXPIRED_LABEL"), "EXPIRED_LABEL must not remain hardcoded outside i18n table")
        XCTAssertTrue(html.contains("expiredLabel: '已過期'"))
        XCTAssertTrue(html.contains("expiredLabel: 'Expired'"))
    }

    func testHtmlRiskStatusSentenceAndScanRowsReadEscalatedAndTierSource516() throws {
        let url = try XCTUnwrap(Bundle.main.url(forResource: "placeholder-card", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)

        // Structural guards: must NOT infer escalation from hits > 0 or action string prefixes.
        XCTAssertTrue(html.contains("function riskStatusSentence(event)"))
        XCTAssertFalse(html.contains("function totalScanHits("))
        XCTAssertFalse(html.contains("actionStr.startsWith('刪除')"))
        XCTAssertFalse(html.contains("rawStr.includes('/MERGE')"))
        XCTAssertTrue(html.contains("event?.scan?.escalated"))
        XCTAssertTrue(html.contains("event?.tier_source"))

        // Execute the actual I18N + renderScanRows + riskStatusSentence JS in JavaScriptCore.
        let i18nStart = try XCTUnwrap(html.range(of: "  const I18N = {")).lowerBound
        let trEnd = try XCTUnwrap(html.range(of: "  function parseRfc3339Ms(")).lowerBound
        let scanStart = try XCTUnwrap(html.range(of: "  function formatScanCategory(")).lowerBound
        let scanEnd = try XCTUnwrap(html.range(of: "  const GH_HTTP_METHOD_RE")).lowerBound

        let script = """
        let state = { locale: 'zh-Hant' };
        function escapeHtml(s) {
          return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }
        \(html[i18nStart..<trEnd])
        \(html[scanStart..<scanEnd])
        """

        let ctx = try XCTUnwrap(JSContext())
        var jsException: String?
        ctx.exceptionHandler = { _, exc in jsException = exc?.toString() }
        ctx.evaluateScript(script)
        XCTAssertNil(jsException, "JS evaluation failed: \(jsException ?? "")")

        // B5 exact scenario: red + hits > 0 + escalated: false + tier_source: "override: delete"
        // MUST NOT show "命中密集，已升級" / "Dense hits, escalated".
        let redTieZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            riskStatusSentence({
              risk: 'red',
              action: '任意動作',
              scan: { hits: { infra_private_ip: 1 }, escalated: false },
              tier_source: 'override: delete'
            });
        """)?.toString()
        XCTAssertEqual(redTieZh, "刪除操作屬高風險類別——核准前須開啟")
        XCTAssertFalse(redTieZh?.contains("命中密集") ?? true)

        let redTieEn = ctx.evaluateScript("""
            state.locale = 'en';
            riskStatusSentence({
              risk: 'red',
              action: 'Any action',
              scan: { hits: { infra_private_ip: 1 }, escalated: false },
              tier_source: 'override: delete'
            });
        """)?.toString()
        XCTAssertEqual(redTieEn, "Delete is high risk — open before approving")
        XCTAssertFalse(redTieEn?.contains("Dense hits") ?? true)

        // Tie on orange (hits > 0 + escalated: false + override: merge) -> merge override wording.
        let orangeTieEn = ctx.evaluateScript("""
            state.locale = 'en';
            riskStatusSentence({
              risk: 'orange',
              scan: { hits: { infra_tailnet_ip: 1 }, escalated: false },
              tier_source: 'override: merge'
            });
        """)?.toString()
        XCTAssertEqual(orangeTieEn, "Merge is sensitive — review details recommended")
        XCTAssertFalse(orangeTieEn?.contains("Sensitive items detected") ?? true)

        // Pattern-escalated orange (escalated: true) -> pattern wording.
        let orangePatEn = ctx.evaluateScript("""
            state.locale = 'en';
            riskStatusSentence({
              risk: 'orange',
              scan: { hits: { infra_tailnet_ip: 1 }, escalated: true },
              tier_source: 'pattern: infra_tailnet_ip'
            });
        """)?.toString()
        XCTAssertEqual(orangePatEn, "Sensitive items detected — review details recommended")

        // B4-F2: Style B renderScanRows(event) renders tier_source even when hits are empty.
        let rowsHtmlZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            renderScanRows({
              risk: 'orange',
              scan: { hits: {}, escalated: false },
              tier_source: 'override: merge'
            });
        """)?.toString() ?? ""
        XCTAssertTrue(rowsHtmlZh.contains("分級來源"), "renderScanRows must include tier source label: \(rowsHtmlZh)")
        XCTAssertTrue(rowsHtmlZh.contains("override: merge"), "renderScanRows must include tier_source value: \(rowsHtmlZh)")
        XCTAssertTrue(rowsHtmlZh.contains("×0"), "renderScanRows must still show zero scan hits: \(rowsHtmlZh)")
    }

    func testCardReadabilityHierarchyTierBadgesAndIdentityFallback537() throws {
        // 1. Native L10n.tierBadgeLabel: zero-hit merge card NEVER shows 基礎設施警示; actual infra hit DOES.
        let zeroHitMerge = GateEvent(
            id: "evt-537-merge",
            caller: "muse-github-pilot",
            target: "openabdev/openab-sentinel",
            action: "合併 PR #535",
            title: "test(autopilot): pin GraphQL createIssue/updateIssue/createPullRequest/updatePullRequest as Green (#533) (#535)",
            reason: "CI green",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(hits: [:], escalated: false),
            risk: .orange,
            expiry: Date(timeIntervalSinceNow: 600),
            tierSource: "override: merge",
            githubLogin: nil
        )
        XCTAssertEqual(L10n.tierBadgeLabel(for: zeroHitMerge, .zhHant), "合併規則")
        XCTAssertEqual(L10n.tierBadgeLabel(for: zeroHitMerge, .en), "Merge rule")
        XCTAssertNotEqual(L10n.tierBadgeLabel(for: zeroHitMerge, .zhHant), "基礎設施警示")

        let zeroHitUnexplained = GateEvent(
            id: "evt-537-orange-plain",
            caller: "muse-github-pilot",
            target: "openabdev/openab-sentinel",
            action: "合併 PR #535",
            title: "Some long PR title",
            reason: "",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(hits: [:], escalated: false),
            risk: .orange,
            expiry: Date(timeIntervalSinceNow: 600),
            tierSource: nil,
            githubLogin: nil
        )
        XCTAssertEqual(L10n.tierBadgeLabel(for: zeroHitUnexplained, .zhHant), "需核准")
        XCTAssertEqual(L10n.tierBadgeLabel(for: zeroHitUnexplained, .en), "Approval required")
        XCTAssertNotEqual(L10n.tierBadgeLabel(for: zeroHitUnexplained, .zhHant), "基礎設施警示")

        let realInfraHit = GateEvent(
            id: "evt-537-infra",
            caller: "agent",
            target: "openabdev/openab-sentinel",
            action: "留言",
            title: "Issue #537",
            reason: "status update",
            bodyRef: nil,
            scan: GateEvent.ScanSummary(hits: ["infra_tailnet_ip": 1], escalated: false),
            risk: .orange,
            expiry: Date(timeIntervalSinceNow: 600),
            tierSource: "pattern: infra_tailnet_ip",
            githubLogin: "oab-sentinel-gate[bot]"
        )
        XCTAssertEqual(L10n.tierBadgeLabel(for: realInfraHit, .zhHant), "基礎設施警示")
        XCTAssertEqual(L10n.tierBadgeLabel(for: realInfraHit, .en), "Infra warning")

        // 2. GateEvent decodes github_login cleanly and SentinelBridge forwards it to SPA.
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let withLoginJson = """
        {
          "id": "evt-537-gh",
          "caller": "muse-github-pilot",
          "target": "openabdev/openab-sentinel",
          "action": "合併 PR #535",
          "title": "PR title",
          "reason": "CI green",
          "risk": "orange",
          "scan": { "hits": {}, "escalated": false },
          "tier_source": "override: merge",
          "github_login": "oab-sentinel-gate[bot]",
          "expiry": "2099-01-01T00:00:00Z"
        }
        """.data(using: .utf8)!
        let decodedWithLogin = try decoder.decode(GateEvent.self, from: withLoginJson)
        XCTAssertEqual(decodedWithLogin.githubLogin, "oab-sentinel-gate[bot]")
        let bridgeJs = try XCTUnwrap(SentinelBridge.setEventsJavaScript(events: [decodedWithLogin]))
        XCTAssertTrue(bridgeJs.contains("oab-sentinel-gate[bot]"))

        // 3. HTML/CSS hierarchy + JS tierBadgeLabel & renderIdentityHtml via JavaScriptCore.
        let url = try XCTUnwrap(Bundle.main.url(forResource: "placeholder-card", withExtension: "html"))
        let html = try String(contentsOf: url, encoding: .utf8)
        XCTAssertFalse(html.contains("GitHub 身分未知"), "Card HTML must never render GitHub 身分未知")
        XCTAssertFalse(html.contains("GitHub identity unknown"), "Card HTML must never render GitHub identity unknown")
        XCTAssertTrue(html.contains("body[data-theme=\"style-b\"] .hero-action"))
        XCTAssertTrue(html.contains("font-size: 30px;"))
        XCTAssertTrue(html.contains("body[data-theme=\"style-b\"] .card-title"))
        XCTAssertTrue(html.contains("font-size: 14px;"))
        XCTAssertTrue(html.contains("-webkit-line-clamp: 2;"))

        let i18nStart = try XCTUnwrap(html.range(of: "  const I18N = {")).lowerBound
        let trEnd = try XCTUnwrap(html.range(of: "  function parseRfc3339Ms(")).lowerBound
        let scanStart = try XCTUnwrap(html.range(of: "  function formatScanCategory(")).lowerBound
        let scanEnd = try XCTUnwrap(html.range(of: "  const GH_HTTP_METHOD_RE")).lowerBound
        let script = """
        let state = { locale: 'zh-Hant' };
        function escapeHtml(s) {
          return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }
        \(html[i18nStart..<trEnd])
        \(html[scanStart..<scanEnd])
        """
        let ctx = try XCTUnwrap(JSContext())
        var jsException: String?
        ctx.exceptionHandler = { _, exc in jsException = exc?.toString() }
        ctx.evaluateScript(script)
        XCTAssertNil(jsException, "JS evaluation failed: \(jsException ?? "")")

        let mergeBadgeZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            tierBadgeLabel({ risk: 'orange', scan: { hits: {}, escalated: false }, tier_source: 'override: merge' });
        """)?.toString()
        XCTAssertEqual(mergeBadgeZh, "合併規則")
        XCTAssertNotEqual(mergeBadgeZh, "基礎設施警示")

        let infraBadgeZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            tierBadgeLabel({ risk: 'orange', scan: { hits: { infra_tailnet_ip: 1 }, escalated: false }, tier_source: 'pattern: infra_tailnet_ip' });
        """)?.toString()
        XCTAssertEqual(infraBadgeZh, "基礎設施警示")

        let fallbackIdentityZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            renderIdentityHtml({ caller: 'muse-github-pilot', github_login: null });
        """)?.toString() ?? ""
        XCTAssertTrue(fallbackIdentityZh.contains("呼叫者：muse-github-pilot"), "Expected caller fallback: \(fallbackIdentityZh)")
        XCTAssertFalse(fallbackIdentityZh.contains("GitHub 身分未知"))

        let botIdentityZh = ctx.evaluateScript("""
            state.locale = 'zh-Hant';
            renderIdentityHtml({ caller: 'muse-github-pilot', github_login: 'oab-sentinel-gate[bot]' });
        """)?.toString() ?? ""
        XCTAssertTrue(botIdentityZh.contains("以 GitHub 身分 oab-sentinel-gate[bot] 執行"), "Expected bot login: \(botIdentityZh)")
    }
}
