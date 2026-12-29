package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.ui.AppLocalizer
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import javax.xml.parsers.DocumentBuilderFactory

class AppLanguageTest {

    @Test
    fun defaultLanguageIsTraditionalChinese() {
        val store = ProfileStore(InMemoryPreferencesStore())
        assertEquals(AppLanguage.ZH_HANT, store.appLanguage)
        assertEquals("zh-Hant", store.appLanguage.wireValue)
        assertEquals("繁體中文", store.appLanguage.displayName)
    }

    @Test
    fun languageSwitchPersistsAcrossStoreRestart() {
        val prefs = InMemoryPreferencesStore()
        val firstSession = ProfileStore(prefs)
        assertEquals(AppLanguage.ZH_HANT, firstSession.appLanguage)

        firstSession.appLanguage = AppLanguage.EN
        val secondSession = ProfileStore(prefs)
        assertEquals(AppLanguage.EN, secondSession.appLanguage)
        assertEquals("English", secondSession.appLanguage.displayName)

        secondSession.appLanguage = AppLanguage.ZH_HANT
        val thirdSession = ProfileStore(prefs)
        assertEquals(AppLanguage.ZH_HANT, thirdSession.appLanguage)
    }

    @Test
    fun fromWireNormalizesKnownTagsAndFallsBackToZhHant() {
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire(null))
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire(""))
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire("zh-Hant"))
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire("zh-TW"))
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire("zh-hk"))
        assertEquals(AppLanguage.ZH_HANT, AppLanguage.fromWire("fr-FR"))
        assertEquals(AppLanguage.EN, AppLanguage.fromWire("en"))
        assertEquals(AppLanguage.EN, AppLanguage.fromWire("EN-US"))
        assertEquals(AppLanguage.EN, AppLanguage.fromWire("en-gb"))
    }

    @Test
    fun bridgeSetLocaleJavaScriptEncodesWireValue() {
        val zhJs = SentinelBridge.setLocaleJavaScript(AppLanguage.ZH_HANT)
        assertTrue(zhJs.contains("setLocale(\"zh-Hant\")"))

        val enJs = SentinelBridge.setLocaleJavaScript(AppLanguage.EN)
        assertTrue(enJs.contains("setLocale(\"en\")"))
    }

    @Test
    fun stringTablesHaveKeyParityAndLocalizedValues() {
        val enMap = loadStringXml("src/main/res/values/strings.xml")
        val zhMap = loadStringXml("src/main/res/values-zh-rTW/strings.xml")

        assertEquals("Missing keys between en and zh-rTW strings.xml", enMap.keys, zhMap.keys)
        assertEquals("Settings", enMap["settings_title"])
        assertEquals("設定", zhMap["settings_title"])
        assertEquals("Language", enMap["settings_section_language"])
        assertEquals("語言", zhMap["settings_section_language"])
        assertEquals("This request has expired", enMap["detail_expired_banner"])
        assertEquals("此請求已過期", zhMap["detail_expired_banner"])
        assertEquals("No reason provided", enMap["detail_reason_missing"])
        assertEquals("未提供理由", zhMap["detail_reason_missing"])
        assertEquals("Approve", enMap["toast_decision_approve"])
        assertEquals("核准", zhMap["toast_decision_approve"])
        assertEquals("Deny", enMap["toast_decision_deny"])
        assertEquals("駁回", zhMap["toast_decision_deny"])
        assertEquals("Pu-Shou K (Default)", enMap["icon_pushou_name"])
        assertEquals("鋪首獸面 K（預設）", zhMap["icon_pushou_name"])
        assertEquals("Classic Shaobing", enMap["icon_shaobing_name"])
        assertEquals("原版燒餅", zhMap["icon_shaobing_name"])
        assertEquals("Add Pairing Endpoint", enMap["action_pair_endpoint"])
        assertEquals("新增配對端點", zhMap["action_pair_endpoint"])
        assertFalse(enMap.containsKey("action_remove_local_only"))
        assertFalse(zhMap.containsKey("action_remove_local_only"))
        assertEquals("Delete", enMap["action_delete"])
        assertEquals("刪除", zhMap["action_delete"])
        assertEquals("Details", enMap["action_details"])
        assertEquals("詳細資訊", zhMap["action_details"])
        assertEquals("More profile actions", enMap["cd_more_profile_actions"])
        assertEquals("更多設定檔操作", zhMap["cd_more_profile_actions"])
        assertEquals("Switch to Green", enMap["settings_autopilot_switch_to_green"])
        assertEquals("切換為綠燈", zhMap["settings_autopilot_switch_to_green"])
        assertEquals("Switch to Off", enMap["settings_autopilot_switch_to_off"])
        assertEquals("切換為關閉", zhMap["settings_autopilot_switch_to_off"])
        assertEquals("Updating…", enMap["settings_autopilot_updating"])
        assertEquals("更新中…", zhMap["settings_autopilot_updating"])
        assertEquals("Refresh", enMap["settings_autopilot_refresh"])
        assertEquals("重新整理", zhMap["settings_autopilot_refresh"])
        assertEquals("Current Endpoint", enMap["settings_section_current_endpoint"])
        assertEquals("目前端點", zhMap["settings_section_current_endpoint"])
        assertEquals("Endpoint", enMap["settings_label_endpoint"])
        assertEquals("端點", zhMap["settings_label_endpoint"])
        assertEquals("Pairing Status", enMap["settings_label_pairing_status"])
        assertEquals("配對狀態", zhMap["settings_label_pairing_status"])
        assertEquals("Device ID", enMap["settings_label_device_id"])
        assertEquals("裝置 ID", zhMap["settings_label_device_id"])
        assertEquals("RP ID", enMap["settings_label_rp_id"])
        assertEquals("RP ID", zhMap["settings_label_rp_id"])
        assertEquals("Version", enMap["settings_label_version"])
        assertEquals("版本", zhMap["settings_label_version"])
        assertEquals("Paired", enMap["settings_status_paired"])
        assertEquals("已配對", zhMap["settings_status_paired"])
        assertEquals("Unpaired", enMap["settings_status_unpaired"])
        assertEquals("未配對", zhMap["settings_status_unpaired"])
        assertEquals("—", enMap["settings_value_placeholder"])
        assertEquals("—", zhMap["settings_value_placeholder"])
        assertFalse(enMap["icon_pushou_name"]!!.any { it in '\u4e00'..'\u9fff' })
        assertFalse(enMap["icon_shaobing_name"]!!.any { it in '\u4e00'..'\u9fff' })
        assertEquals("Mode: %1\$s", enMap["autopilot_mode_prefix"])
        assertEquals("模式：%1\$s", zhMap["autopilot_mode_prefix"])
        assertFalse(enMap["autopilot_mode_prefix"]!!.any { it in '\u4e00'..'\u9fff' })
        assertFalse(enMap["action_pair_endpoint"]!!.any { it in '\u4e00'..'\u9fff' })
        assertFalse(enMap["action_delete"]!!.any { it in '\u4e00'..'\u9fff' })
        assertFalse(enMap["cd_more_profile_actions"]!!.any { it in '\u4e00'..'\u9fff' })
        assertTrue(enMap["toast_unpair_unreachable"]!!.contains("▽ → Delete"))
        assertTrue(zhMap["toast_unpair_unreachable"]!!.contains("▽ → 刪除"))
        assertFalse(enMap["toast_remove_local_failed"]!!.any { it in '\u4e00'..'\u9fff' })
        assertTrue(zhMap["toast_remove_local_failed"]!!.contains("刪除"))
        assertTrue(enMap["dialog_remove_local_message"]!!.contains("orphaned"))
        assertTrue(zhMap["dialog_remove_local_message"]!!.contains("孤兒"))
        assertEquals("Autopilot (#296)", enMap["settings_section_autopilot"])
        assertEquals("自動允許模式（#296）", zhMap["settings_section_autopilot"])
        assertFalse(zhMap["settings_section_autopilot"]!!.contains("Autopilot", ignoreCase = true))
        assertFalse(zhMap["settings_autopilot_note"]!!.contains("Autopilot", ignoreCase = true))
        assertFalse(
            "English Autopilot section title must not contain CJK characters",
            enMap["settings_section_autopilot"]!!.any { it in '\u4e00'..'\u9fff' }
        )
        assertFalse(
            "English Autopilot note must not contain CJK characters (#322)",
            enMap["settings_autopilot_note"]!!.any { it in '\u4e00'..'\u9fff' }
        )
        assertFalse(
            "English Autopilot button labels must not contain CJK characters",
            listOf(
                "settings_autopilot_mode_label",
                "settings_autopilot_switch_to_green",
                "settings_autopilot_switch_to_off",
                "settings_autopilot_updating",
                "settings_autopilot_refresh",
                "action_details",
                "dialog_profile_details_title",
                "dialog_profile_details_message",
                "settings_section_current_endpoint",
                "settings_label_endpoint",
                "settings_label_pairing_status",
                "settings_label_device_id",
                "settings_label_rp_id",
                "settings_label_version",
                "settings_status_paired",
                "settings_status_unpaired"
            ).any { key -> enMap[key]!!.any { it in '\u4e00'..'\u9fff' } }
        )

        // Drawer menu bilingual assertions (#326)
        assertEquals("Menu", enMap["action_menu"])
        assertEquals("選單", zhMap["action_menu"])
        assertEquals("Close menu", enMap["action_close_menu"])
        assertEquals("關閉選單", zhMap["action_close_menu"])
        assertEquals("Cards", enMap["nav_cards"])
        assertEquals("卡片", zhMap["nav_cards"])
        assertEquals("History", enMap["nav_history"])
        assertEquals("紀錄", zhMap["nav_history"])
        assertEquals("Settings", enMap["nav_settings"])
        assertEquals("設定", zhMap["nav_settings"])
        assertEquals("Simulate Event", enMap["drawer_simulate_event"])
        assertEquals("模擬事件", zhMap["drawer_simulate_event"])
        assertEquals("Display Style", enMap["settings_display_style_label"])
        assertEquals("顯示方式", zhMap["settings_display_style_label"])
        assertEquals("Exit Demo", enMap["drawer_exit_demo"])
        assertEquals("離開 Demo", zhMap["drawer_exit_demo"])
    }

    @Test
    fun missingKeyFallbackFollowsSelectedThenEnglishThenRawKeyWithDebugAssert() {
        val selected = mapOf("k_zh" to "中文")
        val english = mapOf("k_zh" to "EN", "k_en_only" to "Fallback EN")
        val asserted = mutableListOf<String>()

        assertEquals(
            "中文",
            AppLocalizer.resolveWithFallback("k_zh", selected, english) { asserted.add(it) }
        )
        assertEquals(
            "Fallback EN",
            AppLocalizer.resolveWithFallback("k_en_only", selected, english) { asserted.add(it) }
        )
        assertTrue(asserted.isEmpty())

        assertEquals(
            "k_missing",
            AppLocalizer.resolveWithFallback("k_missing", selected, english) { asserted.add(it) }
        )
        assertEquals(listOf("k_missing"), asserted)
    }

    @Test
    fun htmlSetLocaleUsesStrictTrimmedEquality() {
        val html = File("src/main/assets/placeholder-card.html").readText()
        assertFalse("must not use startsWith('en')", html.contains(".startsWith('en')"))
        assertTrue(html.contains(".trim().toLowerCase()"))
        assertTrue(html.contains("normalized === 'en' ? 'en' : 'zh-Hant'"))
        assertFalse("EXPIRED_LABEL must not remain hardcoded outside i18n table", html.contains("EXPIRED_LABEL"))
        assertTrue(html.contains("expiredLabel: '已過期'"))
        assertTrue(html.contains("expiredLabel: 'Expired'"))
    }

    @Test
    fun htmlRiskStatusSentenceAndScanRowsReadEscalatedAndTierSource516() {
        val html = File("src/main/assets/placeholder-card.html").readText()

        // B5-F1: riskStatusSentence must read event.scan.escalated and event.tier_source directly,
        // never inferring from hits > 0 or action string prefixes.
        assertTrue("must define riskStatusSentence(event)", html.contains("function riskStatusSentence(event)"))
        assertFalse("must not infer escalation from totalScanHits", html.contains("function totalScanHits("))
        assertFalse("must not infer delete from action prefix", html.contains("actionStr.startsWith('刪除')"))
        assertFalse("must not infer merge from raw_action string", html.contains("rawStr.includes('/MERGE')"))
        assertTrue("must read event.scan.escalated", html.contains("const escalated = Boolean(event?.scan?.escalated);"))
        assertTrue("must read event.tier_source", html.contains("const isPatternDriver = escalated || tierSource.startsWith('pattern:');"))
        assertTrue("must derive override category from tier_source", html.contains("tierSource.startsWith('override:')"))
        assertTrue("red override delete uses neutral redDelete", html.contains("if (overrideCat === 'delete') return t.redDelete;"))
        assertTrue("orange override merge uses neutral orangeMerge", html.contains("if (overrideCat === 'merge') return t.orangeMerge;"))

        // B4-F2: Style B renderScanRows(event) must render tier_source row when present.
        assertTrue("must define tierSourceLabel zh-Hant", html.contains("tierSourceLabel: '分級來源'"))
        assertTrue("must define tierSourceLabel en", html.contains("tierSourceLabel: 'Tier source'"))
        assertTrue("renderScanRows must emit sg-tier-source row", html.contains("sg-scan-item sg-tier-source"))
        assertTrue("renderScanRows must render tierSource", html.contains("escapeHtml(tierSource)"))
    }

    @Test
    fun eventsStreamUrlIncludesLocaleWhenProvided() {
        val withLocale = com.ttmuse.sentinel.net.UrlNormalizer.buildEventsStreamUrl(
            baseUrl = "https://gate.example.com",
            sinceCursor = 7L,
            locale = "en"
        )
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=7&locale=en", withLocale)

        val localeOnly = com.ttmuse.sentinel.net.UrlNormalizer.buildEventsStreamUrl(
            baseUrl = "https://gate.example.com",
            sinceCursor = null,
            locale = "zh-Hant"
        )
        assertEquals("wss://gate.example.com/api/v1/events/stream?locale=zh-Hant", localeOnly)

        val withoutLocale = com.ttmuse.sentinel.net.UrlNormalizer.buildEventsStreamUrl(
            baseUrl = "https://gate.example.com",
            sinceCursor = 3L
        )
        assertEquals("wss://gate.example.com/api/v1/events/stream?since=3", withoutLocale)
    }

    private fun loadStringXml(relativePath: String): Map<String, String> {
        val file = File(relativePath)
        val doc = DocumentBuilderFactory.newInstance().newDocumentBuilder().parse(file)
        val nodes = doc.getElementsByTagName("string")
        val map = mutableMapOf<String, String>()
        for (i in 0 until nodes.length) {
            val node = nodes.item(i)
            val name = node.attributes.getNamedItem("name").nodeValue
            map[name] = node.textContent
        }
        return map
    }
}
