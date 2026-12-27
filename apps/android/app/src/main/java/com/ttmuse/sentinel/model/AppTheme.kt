package com.ttmuse.sentinel.model

import android.content.Context
import android.content.res.Configuration
import android.graphics.Color
import org.json.JSONObject

/**
 * Canonical palette tokens matching DeepSRT News 1.1.17 (`oablab/deepsrt-x-bar`
 * `Sources/Shared/AppTheme.swift`) and `apps/shared/themes.json`.
 */
data class CanonicalPalette(
    val appBackgroundHex: String,
    val surfaceBackgroundHex: String,
    val surfaceBorderHex: String,
    val dividerHex: String,
    val primaryHex: String,
    val onPrimaryHex: String,
    val titleTextHex: String,
    val accentHex: String,
    val badgeBackgroundHex: String,
    val badgeBorderHex: String,
    val badgeTextHex: String,
    val textPrimaryHex: String,
    val textSecondaryHex: String,
    val textMutedHex: String,
    val selectedSurfaceHex: String
) {
    val appBackground: Int get() = Color.parseColor(appBackgroundHex)
    val surfaceBackground: Int get() = Color.parseColor(surfaceBackgroundHex)
    val surfaceBorder: Int get() = Color.parseColor(surfaceBorderHex)
    val divider: Int get() = Color.parseColor(dividerHex)
    val primary: Int get() = Color.parseColor(primaryHex)
    val onPrimary: Int get() = Color.parseColor(onPrimaryHex)
    val titleText: Int get() = Color.parseColor(titleTextHex)
    val accent: Int get() = Color.parseColor(accentHex)
    val badgeBackground: Int get() = Color.parseColor(badgeBackgroundHex)
    val badgeBorder: Int get() = Color.parseColor(badgeBorderHex)
    val badgeText: Int get() = Color.parseColor(badgeTextHex)
    val textPrimary: Int get() = Color.parseColor(textPrimaryHex)
    val textSecondary: Int get() = Color.parseColor(textSecondaryHex)
    val textMuted: Int get() = Color.parseColor(textMutedHex)
    val selectedSurface: Int get() = Color.parseColor(selectedSurfaceHex)

    fun toWebViewJson(theme: AppTheme, appearance: AppearanceMode, isDark: Boolean): JSONObject =
        JSONObject()
            .put("themeId", theme.storageKey)
            .put("mode", if (isDark) "dark" else "light")
            .put("appearance", appearance.storageKey)
            .put("isDark", isDark)
            .put("bg", appBackgroundHex)
            .put("surface", surfaceBackgroundHex)
            .put("surface2", selectedSurfaceHex)
            .put("border", surfaceBorderHex)
            .put("divider", dividerHex)
            .put("primary", primaryHex)
            .put("onPrimary", onPrimaryHex)
            .put("title", titleTextHex)
            .put("accent", accentHex)
            .put("badgeBg", badgeBackgroundHex)
            .put("badgeBorder", badgeBorderHex)
            .put("badgeText", badgeTextHex)
            .put("text", textPrimaryHex)
            .put("textSecondary", textSecondaryHex)
            .put("muted", textMutedHex)
}

/**
 * Canonical 6-theme palette matching x-deepsrt-android 1.1.17 (b5b817c) /
 * `oablab/deepsrt-x-bar` `Sources/Shared/AppTheme.swift`.
 */
enum class AppTheme(
    val storageKey: String,
    val displayName: String,
    val lightPalette: CanonicalPalette,
    val darkPalette: CanonicalPalette
) {
    DEFAULT(
        storageKey = "default",
        displayName = "預設",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#F6F8FA",
            surfaceBackgroundHex = "#FFFFFF",
            surfaceBorderHex = "#D0D7DE",
            dividerHex = "#E1E4E8",
            primaryHex = "#0366D6",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#24292E",
            accentHex = "#0366D6",
            badgeBackgroundHex = "#EAECEF",
            badgeBorderHex = "#D0D7DE",
            badgeTextHex = "#57606A",
            textPrimaryHex = "#24292E",
            textSecondaryHex = "#57606A",
            textMutedHex = "#6E7781",
            selectedSurfaceHex = "#EAECEF"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#0D1117",
            surfaceBackgroundHex = "#161B22",
            surfaceBorderHex = "#30363D",
            dividerHex = "#30363D",
            primaryHex = "#58A6FF",
            onPrimaryHex = "#0D1117",
            titleTextHex = "#E6EDF3",
            accentHex = "#58A6FF",
            badgeBackgroundHex = "#21262D",
            badgeBorderHex = "#30363D",
            badgeTextHex = "#8B949E",
            textPrimaryHex = "#E6EDF3",
            textSecondaryHex = "#8B949E",
            textMutedHex = "#6E7681",
            selectedSurfaceHex = "#21262D"
        )
    ),
    WARM_SUN(
        storageKey = "warm_sun",
        displayName = "暖陽",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#FFF5EB",
            surfaceBackgroundHex = "#FFFDF8",
            surfaceBorderHex = "#EEDCC9",
            dividerHex = "#EAD8C5",
            primaryHex = "#0E7A74",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#0E7A74",
            accentHex = "#F97316",
            badgeBackgroundHex = "#FFF0E4",
            badgeBorderHex = "#F6A08C",
            badgeTextHex = "#C2410C",
            textPrimaryHex = "#23272E",
            textSecondaryHex = "#7A6A5F",
            textMutedHex = "#7A6A5F",
            selectedSurfaceHex = "#E6F3F2"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#1A1613",
            surfaceBackgroundHex = "#25201C",
            surfaceBorderHex = "#3D342D",
            dividerHex = "#383029",
            primaryHex = "#2FB4AC",
            onPrimaryHex = "#0B201F",
            titleTextHex = "#5DD3CB",
            accentHex = "#FB923C",
            badgeBackgroundHex = "#3A2416",
            badgeBorderHex = "#6B3B1C",
            badgeTextHex = "#FDBA74",
            textPrimaryHex = "#F5ECE3",
            textSecondaryHex = "#B8A89B",
            textMutedHex = "#9A8A7E",
            selectedSurfaceHex = "#1E3331"
        )
    ),
    SEA_SALT(
        storageKey = "sea_salt",
        displayName = "海鹽",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#EFF5F6",
            surfaceBackgroundHex = "#FFFFFF",
            surfaceBorderHex = "#D4E3E7",
            dividerHex = "#DDE9EC",
            primaryHex = "#1D6A85",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#1D6A85",
            accentHex = "#F0714A",
            badgeBackgroundHex = "#FDF0EB",
            badgeBorderHex = "#F4A988",
            badgeTextHex = "#B8431F",
            textPrimaryHex = "#22303A",
            textSecondaryHex = "#6B7F8A",
            textMutedHex = "#6B7F8A",
            selectedSurfaceHex = "#E2F0F4"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#12191D",
            surfaceBackgroundHex = "#1B242A",
            surfaceBorderHex = "#2D3C45",
            dividerHex = "#26333B",
            primaryHex = "#4BA3C3",
            onPrimaryHex = "#0A1F28",
            titleTextHex = "#7BC4DD",
            accentHex = "#F58A67",
            badgeBackgroundHex = "#341F18",
            badgeBorderHex = "#633728",
            badgeTextHex = "#FAB59D",
            textPrimaryHex = "#E8F0F3",
            textSecondaryHex = "#9FB2BC",
            textMutedHex = "#8196A1",
            selectedSurfaceHex = "#19303B"
        )
    ),
    MATCHA(
        storageKey = "matcha",
        displayName = "抹茶",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#F4F6EC",
            surfaceBackgroundHex = "#FEFEF9",
            surfaceBorderHex = "#DCE2CE",
            dividerHex = "#E1E6D4",
            primaryHex = "#47663F",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#47663F",
            accentHex = "#D97B3F",
            badgeBackgroundHex = "#FBF1E8",
            badgeBorderHex = "#E8A598",
            badgeTextHex = "#9E4E1B",
            textPrimaryHex = "#2C3327",
            textSecondaryHex = "#7A7F6E",
            textMutedHex = "#7A7F6E",
            selectedSurfaceHex = "#E8EFE2"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#151913",
            surfaceBackgroundHex = "#1F241C",
            surfaceBorderHex = "#343D2F",
            dividerHex = "#2D3528",
            primaryHex = "#7DA870",
            onPrimaryHex = "#101F0C",
            titleTextHex = "#A2C996",
            accentHex = "#E5945E",
            badgeBackgroundHex = "#312217",
            badgeBorderHex = "#5D3D27",
            badgeTextHex = "#F2BE96",
            textPrimaryHex = "#EDF1E7",
            textSecondaryHex = "#ACB2A1",
            textMutedHex = "#8E9583",
            selectedSurfaceHex = "#22311E"
        )
    ),
    DUSK_PURPLE(
        storageKey = "dusk_purple",
        displayName = "暮紫",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#F5F1F8",
            surfaceBackgroundHex = "#FFFFFF",
            surfaceBorderHex = "#E1D8E8",
            dividerHex = "#E6DFEC",
            primaryHex = "#5E548E",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#5E548E",
            accentHex = "#F4845F",
            badgeBackgroundHex = "#FEF1EC",
            badgeBorderHex = "#F2A0B5",
            badgeTextHex = "#B54422",
            textPrimaryHex = "#2E2A38",
            textSecondaryHex = "#7E7690",
            textMutedHex = "#7E7690",
            selectedSurfaceHex = "#ECE8F4"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#17141D",
            surfaceBackgroundHex = "#221E2A",
            surfaceBorderHex = "#393246",
            dividerHex = "#312B3D",
            primaryHex = "#9F92D6",
            onPrimaryHex = "#18122E",
            titleTextHex = "#BFB4EB",
            accentHex = "#F79B7C",
            badgeBackgroundHex = "#35211E",
            badgeBorderHex = "#663C32",
            badgeTextHex = "#FAC0AC",
            textPrimaryHex = "#F1ECF7",
            textSecondaryHex = "#B5ACC4",
            textMutedHex = "#968DA6",
            selectedSurfaceHex = "#2A243D"
        )
    ),
    PORCELAIN(
        storageKey = "porcelain",
        displayName = "青花",
        lightPalette = CanonicalPalette(
            appBackgroundHex = "#F3F6FA",
            surfaceBackgroundHex = "#FFFFFF",
            surfaceBorderHex = "#D6DFEB",
            dividerHex = "#DEE6F0",
            primaryHex = "#2C4A7C",
            onPrimaryHex = "#FFFFFF",
            titleTextHex = "#2C4A7C",
            accentHex = "#C8462B",
            badgeBackgroundHex = "#FBEFE9",
            badgeBorderHex = "#EFA08A",
            badgeTextHex = "#9A2F19",
            textPrimaryHex = "#232A35",
            textSecondaryHex = "#6E7A8A",
            textMutedHex = "#6E7A8A",
            selectedSurfaceHex = "#E4ECF6"
        ),
        darkPalette = CanonicalPalette(
            appBackgroundHex = "#11161F",
            surfaceBackgroundHex = "#1A2230",
            surfaceBorderHex = "#2E3B50",
            dividerHex = "#263245",
            primaryHex = "#6D95D4",
            onPrimaryHex = "#0C1A33",
            titleTextHex = "#99B8E8",
            accentHex = "#DE664B",
            badgeBackgroundHex = "#331D19",
            badgeBorderHex = "#64342B",
            badgeTextHex = "#F4A997",
            textPrimaryHex = "#ECF1F7",
            textSecondaryHex = "#A3B0C2",
            textMutedHex = "#8391A6",
            selectedSurfaceHex = "#1C2B42"
        )
    );

    fun palette(isDark: Boolean): CanonicalPalette = if (isDark) darkPalette else lightPalette

    companion object {
        const val PREF_KEY = "app_theme"
        val DEFAULT_THEME: AppTheme = WARM_SUN

        fun fromStorageKey(storageKey: String?): AppTheme {
            if (storageKey == null) return DEFAULT_THEME
            return entries.firstOrNull { it.storageKey == storageKey } ?: DEFAULT_THEME
        }
    }
}

/**
 * 3-way appearance toggle matching `oablab/deepsrt-x-bar` `Sources/Shared/AppTheme.swift`.
 */
enum class AppearanceMode(
    val storageKey: String,
    val displayName: String
) {
    SYSTEM("system", "跟隨系統"),
    LIGHT("light", "淺色"),
    DARK("dark", "深色");

    fun isDark(systemIsDark: Boolean): Boolean = when (this) {
        SYSTEM -> systemIsDark
        LIGHT -> false
        DARK -> true
    }

    companion object {
        const val PREF_KEY = "app_appearance"
        val DEFAULT_MODE: AppearanceMode = SYSTEM

        fun fromStorageKey(storageKey: String?): AppearanceMode {
            if (storageKey == null) return DEFAULT_MODE
            return entries.firstOrNull { it.storageKey == storageKey } ?: DEFAULT_MODE
        }

        fun isSystemDark(context: Context): Boolean {
            val nightMask = context.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
            return nightMask == Configuration.UI_MODE_NIGHT_YES
        }
    }
}

/**
 * Fixed semantic colors for risk tiers and error/warning surfaces so palette selection
 * never washes out risk signalling.
 */
object SemanticColors {
    fun riskColorHex(level: RiskLevel, isDark: Boolean): String = when (level) {
        RiskLevel.RED -> if (isDark) "#EF4444" else "#DC2626"
        RiskLevel.ORANGE -> if (isDark) "#F59E0B" else "#D97706"
        RiskLevel.NONE -> if (isDark) "#22C55E" else "#16A34A"
    }

    fun errorTextHex(isDark: Boolean): String = if (isDark) "#FCA5A5" else "#B91C1C"
    fun warningTextHex(isDark: Boolean): String = if (isDark) "#FCD34D" else "#B45309"
    fun expiredBannerBgHex(isDark: Boolean): String = if (isDark) "#3F1D1D" else "#FEE2E2"
    const val APPROVE_BUTTON_HEX = "#16A34A"
    const val DENY_BUTTON_HEX = "#DC2626"
}
