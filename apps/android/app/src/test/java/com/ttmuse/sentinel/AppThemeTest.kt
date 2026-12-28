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
import java.io.File
import kotlin.math.max
import kotlin.math.min
import kotlin.math.pow

class AppThemeTest {

    @Test
    fun canonicalSixThemesMatchNamesAndOrder() {
        assertEquals(
            listOf("default", "warm_sun", "sea_salt", "matcha", "dusk_purple", "porcelain"),
            AppTheme.entries.map { it.storageKey }
        )
        assertEquals(
            listOf("經典", "暖陽", "海鹽", "抹茶", "暮紫", "青花"),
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
        val lightStatusHexes = ConnectionIndicatorTone.entries.map { SemanticColors.connectionToneHex(it, isDark = false) }.toSet()
        assertEquals(4, lightStatusHexes.size)
        assertEquals(
            setOf("#15803D", "#B45309", "#DC2626", "#52525B"),
            lightStatusHexes
        )
        assertEquals("#92400E", SemanticColors.riskTextHex(RiskLevel.ORANGE, isDark = false))
        assertEquals("#FCD34D", SemanticColors.riskTextHex(RiskLevel.ORANGE, isDark = true))
        assertEquals("#92400E", SemanticColors.warningTextHex(isDark = false))
        assertEquals("#FCD34D", SemanticColors.warningTextHex(isDark = true))
        for (theme in AppTheme.entries) {
            assertFalse(
                "${theme.storageKey}.light textSecondary and textMuted must be distinct",
                theme.lightPalette.textSecondaryHex.equals(theme.lightPalette.textMutedHex, ignoreCase = true)
            )
        }
    }

    private fun repoRoot(): File {
        var dir: File? = File(System.getProperty("user.dir") ?: ".").absoluteFile
        while (dir != null) {
            if (File(dir, "apps/shared/themes.json").isFile) return dir
            dir = dir.parentFile
        }
        throw AssertionError("Could not locate apps/shared/themes.json from ${System.getProperty("user.dir")}")
    }

    private fun extractSection(text: String, startMarker: String, endMarker: String): String {
        val start = text.indexOf(startMarker)
        assertTrue("Missing marker '$startMarker'", start >= 0)
        val end = text.indexOf(endMarker, start + startMarker.length)
        assertTrue("Missing end marker '$endMarker' after '$startMarker'", end > start)
        return text.substring(start, end + endMarker.length)
    }

    @Test
    fun sharedThemesJsonMatchesAndroidDefinitions() {
        val json = JSONObject(File(repoRoot(), "apps/shared/themes.json").readText(Charsets.UTF_8))

        assertEquals(json.getString("themePrefKey"), AppTheme.PREF_KEY)
        assertEquals(json.getString("defaultTheme"), AppTheme.DEFAULT_THEME.storageKey)
        assertEquals(json.getString("appearancePrefKey"), AppearanceMode.PREF_KEY)
        assertEquals(json.getString("defaultAppearance"), AppearanceMode.DEFAULT_MODE.storageKey)

        val appearances = json.getJSONArray("appearances")
        assertEquals(appearances.length(), AppearanceMode.entries.size)
        for (i in 0 until appearances.length()) {
            val item = appearances.getJSONObject(i)
            val mode = AppearanceMode.entries[i]
            assertEquals("appearance[$i].id", item.getString("id"), mode.storageKey)
            assertEquals("appearance[$i].displayName", item.getString("displayName"), mode.displayName)
        }

        val themes = json.getJSONArray("themes")
        assertEquals(themes.length(), AppTheme.entries.size)
        for (i in 0 until themes.length()) {
            val item = themes.getJSONObject(i)
            val theme = AppTheme.entries[i]
            assertEquals("theme[$i].id", item.getString("id"), theme.storageKey)
            assertEquals("theme[$i].displayName", item.getString("displayName"), theme.displayName)

            for ((modeKey, palette) in listOf("light" to theme.lightPalette, "dark" to theme.darkPalette)) {
                val p = item.getJSONObject(modeKey)
                val ctx = "${theme.storageKey}.$modeKey"
                assertEquals("$ctx.appBackground", p.getString("appBackground"), palette.appBackgroundHex)
                assertEquals("$ctx.surfaceBackground", p.getString("surfaceBackground"), palette.surfaceBackgroundHex)
                assertEquals("$ctx.surfaceBorder", p.getString("surfaceBorder"), palette.surfaceBorderHex)
                assertEquals("$ctx.divider", p.getString("divider"), palette.dividerHex)
                assertEquals("$ctx.primary", p.getString("primary"), palette.primaryHex)
                assertEquals("$ctx.onPrimary", p.getString("onPrimary"), palette.onPrimaryHex)
                assertEquals("$ctx.titleText", p.getString("titleText"), palette.titleTextHex)
                assertEquals("$ctx.accent", p.getString("accent"), palette.accentHex)
                assertEquals("$ctx.badgeBackground", p.getString("badgeBackground"), palette.badgeBackgroundHex)
                assertEquals("$ctx.badgeBorder", p.getString("badgeBorder"), palette.badgeBorderHex)
                assertEquals("$ctx.badgeText", p.getString("badgeText"), palette.badgeTextHex)
                assertEquals("$ctx.textPrimary", p.getString("textPrimary"), palette.textPrimaryHex)
                assertEquals("$ctx.textSecondary", p.getString("textSecondary"), palette.textSecondaryHex)
                assertEquals("$ctx.textMuted", p.getString("textMuted"), palette.textMutedHex)
                assertEquals("$ctx.selectedSurface", p.getString("selectedSurface"), palette.selectedSurfaceHex)
            }
        }
    }

    @Test
    fun placeholderCardThemeTokensMatchBetweenAndroidAndIos() {
        val root = repoRoot()
        val androidHtml = File(root, "apps/android/app/src/main/assets/placeholder-card.html").readText(Charsets.UTF_8)
        val iosHtml = File(root, "apps/ios/Sentinel/Resources/placeholder-card.html").readText(Charsets.UTF_8)

        assertEquals(
            "CSS :root tokens drifted between Android and iOS placeholder-card.html",
            extractSection(androidHtml, ":root {", "}"),
            extractSection(iosHtml, ":root {", "}")
        )
        assertEquals(
            "CSS body[data-mode=\"light\"] tokens drifted between Android and iOS placeholder-card.html",
            extractSection(androidHtml, "body[data-mode=\"light\"] {", "}"),
            extractSection(iosHtml, "body[data-mode=\"light\"] {", "}")
        )
        assertEquals(
            "JS applyPaletteVars drifted between Android and iOS placeholder-card.html",
            extractSection(androidHtml, "function applyPaletteVars(palette) {", "\n  }"),
            extractSection(iosHtml, "function applyPaletteVars(palette) {", "\n  }")
        )
    }

    @Test
    fun autopilotBannerUsesAdaptiveGreenTokensWithWCAGAAContrast() {
        val root = repoRoot()
        val androidHtml = File(root, "apps/android/app/src/main/assets/placeholder-card.html").readText(Charsets.UTF_8)

        val autopilotCardCss = extractSection(androidHtml, ".card.is-autopilot {", "}")
        assertTrue(
            "Autopilot card shadow must use --green-border and --card-shadow",
            autopilotCardCss.contains("box-shadow: 0 0 0 1px var(--green-border), var(--card-shadow);")
        )

        val bannerCss = extractSection(androidHtml, ".autopilot-banner {", "}")
        assertTrue("Banner text must use adaptive --green-text", bannerCss.contains("color: var(--green-text);"))
        assertTrue("Banner background must use adaptive --green-bg", bannerCss.contains("background: var(--green-bg);"))
        assertTrue(
            "Banner border must use adaptive --green-border",
            bannerCss.contains("border: 1px solid var(--green-border);")
        )
        assertFalse("Hardcoded pale green #a7f3d0 washes out in light mode", bannerCss.contains("#a7f3d0"))

        val badgeDotCss = extractSection(androidHtml, ".autopilot-badge::before {", "}")
        assertTrue("Autopilot dot must use adaptive --green", badgeDotCss.contains("background: var(--green);"))
        assertTrue("Autopilot dot must not shrink", badgeDotCss.contains("flex-shrink: 0;"))

        val lightCountdownCss = extractSection(
            androidHtml,
            "body[data-mode=\"light\"] .autopilot-countdown {",
            "}"
        )
        assertTrue(lightCountdownCss.contains("color: #ffffff;"))
        assertTrue(lightCountdownCss.contains("background: var(--green-text);"))

        fun rgb(hex: String): Triple<Double, Double, Double> {
            val v = hex.removePrefix("#").toInt(16)
            return Triple(
                ((v shr 16) and 0xFF).toDouble(),
                ((v shr 8) and 0xFF).toDouble(),
                (v and 0xFF).toDouble()
            )
        }

        fun composite(
            fg: Triple<Double, Double, Double>,
            alpha: Double,
            bg: Triple<Double, Double, Double>
        ): Triple<Double, Double, Double> = Triple(
            fg.first * alpha + bg.first * (1.0 - alpha),
            fg.second * alpha + bg.second * (1.0 - alpha),
            fg.third * alpha + bg.third * (1.0 - alpha)
        )

        fun luminance(c: Triple<Double, Double, Double>): Double {
            fun ch(v: Double): Double {
                val s = v / 255.0
                return if (s <= 0.03928) s / 12.92 else ((s + 0.055) / 1.055).pow(2.4)
            }
            return 0.2126 * ch(c.first) + 0.7152 * ch(c.second) + 0.0722 * ch(c.third)
        }

        fun contrast(a: Triple<Double, Double, Double>, b: Triple<Double, Double, Double>): Double {
            val la = luminance(a)
            val lb = luminance(b)
            return (max(la, lb) + 0.05) / (min(la, lb) + 0.05)
        }

        // Verify WCAG AA (>= 4.5:1) across all 6 canonical themes in both light and dark modes
        for (theme in AppTheme.entries) {
            val lightBannerBg = composite(rgb("#16A34A"), 0.14, rgb(theme.lightPalette.surfaceBackgroundHex))
            val lightRatio = contrast(rgb("#166534"), lightBannerBg)
            assertTrue(
                "${theme.storageKey}.light autopilot banner contrast $lightRatio < 4.5:1",
                lightRatio >= 4.5
            )

            val darkBannerBg = composite(rgb("#22C55E"), 0.18, rgb(theme.darkPalette.surfaceBackgroundHex))
            val darkRatio = contrast(rgb("#86EFAC"), darkBannerBg)
            assertTrue(
                "${theme.storageKey}.dark autopilot banner contrast $darkRatio < 4.5:1",
                darkRatio >= 4.5
            )
        }

        val lightPillRatio = contrast(rgb("#FFFFFF"), rgb("#166534"))
        assertTrue("Light mode countdown pill contrast must be >= 4.5:1", lightPillRatio >= 4.5)
    }

    @Test
    fun riskBadgeAndChipsStaySingleLineWithoutWrapping() {
        val root = repoRoot()
        val androidHtml = File(root, "apps/android/app/src/main/assets/placeholder-card.html").readText(Charsets.UTF_8)

        val riskBadgeCss = extractSection(androidHtml, ".risk-badge {", "}")
        assertTrue(".risk-badge must not wrap across lines", riskBadgeCss.contains("white-space: nowrap;"))
        assertTrue(".risk-badge must not shrink in flex header", riskBadgeCss.contains("flex-shrink: 0;"))

        val headerMetaCss = extractSection(androidHtml, ".header-row .meta-line {", "}")
        assertTrue(headerMetaCss.contains("min-width: 0;"))
        assertTrue(headerMetaCss.contains("text-overflow: ellipsis;"))
        assertTrue(headerMetaCss.contains("white-space: nowrap;"))

        val scanChipCss = extractSection(androidHtml, ".scan-chip {", "}")
        assertTrue(".scan-chip must stay single-line", scanChipCss.contains("white-space: nowrap;"))

        val expiredBadgeCss = extractSection(androidHtml, ".expired-badge {", "}")
        assertTrue(".expired-badge must stay single-line", expiredBadgeCss.contains("white-space: nowrap;"))
    }
}
