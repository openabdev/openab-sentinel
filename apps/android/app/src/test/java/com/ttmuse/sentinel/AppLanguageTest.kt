package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import org.junit.Assert.assertEquals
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
