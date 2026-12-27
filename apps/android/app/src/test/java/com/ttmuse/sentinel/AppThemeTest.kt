package com.ttmuse.sentinel

import com.ttmuse.sentinel.bridge.SentinelBridge
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.AppearanceMode
import com.ttmuse.sentinel.model.ConnectionIndicatorTone
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.store.InMemoryPreferencesStore
import com.ttmuse.sentinel.store.ProfileStore
import org.json.JSONObject
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppThemeTest {

    @Test
    fun canonicalSixThemesMatchNamesAndOrder() {
        assertEquals(
            listOf("default", "warm_sun", "sea_salt", "matcha", "dusk_purple", "porcelain"),
            AppTheme.entries.map { it.storageKey }
        )
        assertEquals(
            listOf("預設", "暖陽", "海鹽", "抹茶", "暮紫", "青花"),
            AppTheme.entries.map { it.displayName }
        )
        assertEquals(6, AppTheme.entries.size)
    }

    @Test
    fun defaultThemeIsWarmSunForFreshInstallAndUnknownKeys() {
        assertEquals(AppTheme.WARM_SUN, AppTheme.DEFAULT_THEME)
        assertEquals(AppTheme.WARM_SUN, AppTheme.fromStorageKey(null))
        assertEquals(AppTheme.WARM_SUN, AppTheme.fromStorageKey(""))
        assertEquals(AppTheme.WARM_SUN, AppTheme.fromStorageKey("unknown_theme"))
        assertEquals("app_theme", AppTheme.PREF_KEY)

        val store = ProfileStore(InMemoryPreferencesStore())
        assertEquals(AppTheme.WARM_SUN, store.appTheme)
    }

    @Test
    fun warmSunAndAllThemesHaveExactCanonicalHexPalettes() {
        val warmLight = AppTheme.WARM_SUN.palette(isDark = false)
        assertEquals("#FFF5EB", warmLight.appBackgroundHex)
        assertEquals("#FFFDF8", warmLight.surfaceBackgroundHex)
        assertEquals("#0E7A74", warmLight.primaryHex)
        assertEquals("#F97316", warmLight.accentHex)

        val warmDark = AppTheme.WARM_SUN.palette(isDark = true)
        assertEquals("#1A1613", warmDark.appBackgroundHex)
        assertEquals("#25201C", warmDark.surfaceBackgroundHex)
        assertEquals("#2FB4AC", warmDark.primaryHex)
        assertEquals("#FB923C", warmDark.accentHex)

        assertEquals("#F6F8FA", AppTheme.DEFAULT.lightPalette.appBackgroundHex)
        assertEquals("#0D1117", AppTheme.DEFAULT.darkPalette.appBackgroundHex)
        assertEquals("#EFF5F6", AppTheme.SEA_SALT.lightPalette.appBackgroundHex)
        assertEquals("#12191D", AppTheme.SEA_SALT.darkPalette.appBackgroundHex)
        assertEquals("#F4F6EC", AppTheme.MATCHA.lightPalette.appBackgroundHex)
        assertEquals("#151913", AppTheme.MATCHA.darkPalette.appBackgroundHex)
        assertEquals("#F5F1F8", AppTheme.DUSK_PURPLE.lightPalette.appBackgroundHex)
        assertEquals("#17141D", AppTheme.DUSK_PURPLE.darkPalette.appBackgroundHex)
        assertEquals("#F3F6FA", AppTheme.PORCELAIN.lightPalette.appBackgroundHex)
        assertEquals("#11161F", AppTheme.PORCELAIN.darkPalette.appBackgroundHex)
    }

    @Test
    fun appearanceModeDefaultsToSystemAndMapsLightDarkCorrectly() {
        assertEquals(AppearanceMode.SYSTEM, AppearanceMode.DEFAULT_MODE)
        assertEquals("app_appearance", AppearanceMode.PREF_KEY)
        assertEquals(
            listOf("system", "light", "dark"),
            AppearanceMode.entries.map { it.storageKey }
        )
        assertEquals(
            listOf("跟隨系統", "淺色", "深色"),
            AppearanceMode.entries.map { it.displayName }
        )
        assertEquals(AppearanceMode.SYSTEM, AppearanceMode.fromStorageKey(null))
        assertEquals(AppearanceMode.SYSTEM, AppearanceMode.fromStorageKey("bogus"))

        assertTrue(AppearanceMode.SYSTEM.isDark(systemIsDark = true))
        assertFalse(AppearanceMode.SYSTEM.isDark(systemIsDark = false))
        assertFalse(AppearanceMode.LIGHT.isDark(systemIsDark = true))
        assertFalse(AppearanceMode.LIGHT.isDark(systemIsDark = false))
        assertTrue(AppearanceMode.DARK.isDark(systemIsDark = true))
        assertTrue(AppearanceMode.DARK.isDark(systemIsDark = false))
    }

    @Test
    fun themeAndAppearancePersistAcrossProfileStoreInstances() {
        val prefs = InMemoryPreferencesStore()
        val store1 = ProfileStore(prefs)
        assertEquals(AppTheme.WARM_SUN, store1.appTheme)
        assertEquals(AppearanceMode.SYSTEM, store1.appearanceMode)

        for (theme in AppTheme.entries) {
            store1.appTheme = theme
            val reloaded = ProfileStore(prefs)
            assertEquals(theme, reloaded.appTheme)
        }
        for (mode in AppearanceMode.entries) {
            store1.appearanceMode = mode
            val reloaded = ProfileStore(prefs)
            assertEquals(mode, reloaded.appearanceMode)
        }
    }

    @Test
    fun webViewColorPaletteBridgeEncodesPayloadSafely() {
        val js = SentinelBridge.applyColorPaletteJavaScript(
            theme = AppTheme.WARM_SUN,
            appearance = AppearanceMode.LIGHT,
            isDark = false
        )
        val prefix = "window.SentinelApp && typeof window.SentinelApp.applyColorPalette === 'function' && window.SentinelApp.applyColorPalette("
        val suffix = ");"
        assertTrue(js.startsWith(prefix))
        assertTrue(js.endsWith(suffix))
        assertFalse(js.contains("</script>"))

        val json = JSONObject(js.removePrefix(prefix).removeSuffix(suffix))
        assertEquals("warm_sun", json.getString("themeId"))
        assertEquals("light", json.getString("mode"))
        assertEquals("light", json.getString("appearance"))
        assertFalse(json.getBoolean("isDark"))
        assertEquals("#FFF5EB", json.getString("bg"))
        assertEquals("#FFFDF8", json.getString("surface"))
        assertEquals("#0E7A74", json.getString("primary"))
    }

    @Test
    fun riskTierAndConnectionColorsRemainDistinctAcrossModes() {
        for (isDark in listOf(false, true)) {
            val riskHexes = RiskLevel.entries.map { SemanticColors.riskColorHex(it, isDark) }.toSet()
            assertEquals(3, riskHexes.size)
            for (theme in AppTheme.entries) {
                val p = theme.palette(isDark)
                assertFalse(riskHexes.contains(p.appBackgroundHex))
                assertFalse(riskHexes.contains(p.surfaceBackgroundHex))
            }
        }
        val statusHexes = ConnectionIndicatorTone.entries.map { it.colorHex }.toSet()
        assertEquals(4, statusHexes.size)
    }
}
