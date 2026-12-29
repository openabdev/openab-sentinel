package com.ttmuse.sentinel.ui

import android.content.Context
import android.content.res.Configuration
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ThemeID
import java.util.Locale

/**
 * Deterministic locale resolver for immediate, restart-free switching between
 * Traditional Chinese (`zh-Hant`, default) and English (`en`).
 *
 * String-table governance (B2 F1): Android and iOS intentionally maintain separate
 * platform-native string tables (`values/strings.xml` + `values-zh-rTW/strings.xml`
 * on Android; `en.lproj` + `zh-Hant.lproj` `Localizable.strings` on iOS). Per-platform
 * key parity tests are the gate keeping both languages complete.
 *
 * Missing-key fallback policy (B2 F2, aligned with iOS `L10n`):
 * selected locale -> `en` (`values/strings.xml`) -> raw key name (+ debug `assert`).
 */
object AppLocalizer {
    /**
     * Resolves a key from a locale-keyed map using the shared fallback policy:
     * selected locale -> `en` -> raw key string (+ debug assert).
     * Pure Kotlin so JVM unit tests verify exact fallback behavior deterministically.
     */
    internal fun resolveWithFallback(
        key: String,
        selected: Map<String, String>,
        english: Map<String, String>,
        onMissingDebug: (String) -> Unit = { missing -> assert(false) { "Missing localized string key: $missing" } }
    ): String {
        val primary = selected[key]
        if (!primary.isNullOrEmpty()) return primary
        val fallback = english[key]
        if (!fallback.isNullOrEmpty()) return fallback
        onMissingDebug(key)
        return key
    }

    fun contextFor(base: Context, language: AppLanguage): Context {
        val locale = when (language) {
            AppLanguage.ZH_HANT -> Locale.TRADITIONAL_CHINESE
            AppLanguage.EN -> Locale.ENGLISH
        }
        val config = Configuration(base.resources.configuration)
        config.setLocale(locale)
        return base.createConfigurationContext(config)
    }

    fun applyAppLocale(language: AppLanguage) {
        val tag = when (language) {
            AppLanguage.ZH_HANT -> "zh-TW"
            AppLanguage.EN -> "en"
        }
        AppCompatDelegate.setApplicationLocales(LocaleListCompat.forLanguageTags(tag))
    }

    fun riskLabel(ctx: Context, risk: RiskLevel): String = when (risk) {
        RiskLevel.NONE -> ctx.getString(R.string.risk_none)
        RiskLevel.ORANGE -> ctx.getString(R.string.risk_orange)
        RiskLevel.RED -> ctx.getString(R.string.risk_red)
    }

    /**
     * Context-aware tier/warning badge label (#537).
     * Never displays `基礎設施警示` / `Infra warning` on a zero-hit scan; uses actual infra
     * scan hits or the named policy escalation source (`override: merge` / `delete`) instead.
     */
    fun tierBadgeLabel(ctx: Context, event: GateEvent): String = when (event.risk) {
        RiskLevel.NONE -> ctx.getString(R.string.risk_none)
        RiskLevel.RED -> ctx.getString(R.string.risk_red)
        RiskLevel.ORANGE -> {
            if (event.scan.hasInfraHit) {
                ctx.getString(R.string.tier_badge_infra_warning)
            } else {
                val rawSource = event.tierSource?.trim().orEmpty()
                if (rawSource.lowercase().startsWith("override:")) {
                    when (rawSource.substring("override:".length).trim().lowercase()) {
                        "merge" -> ctx.getString(R.string.tier_badge_merge_rule)
                        "delete" -> ctx.getString(R.string.tier_badge_delete_rule)
                        else -> ctx.getString(R.string.tier_badge_policy_rule)
                    }
                } else {
                    ctx.getString(R.string.tier_badge_approval_required)
                }
            }
        }
    }

    fun themeLabel(ctx: Context, theme: ThemeID): String = when (theme) {
        ThemeID.STYLE_A -> ctx.getString(R.string.theme_style_a)
        ThemeID.STYLE_B -> ctx.getString(R.string.theme_style_b)
        ThemeID.STYLE_C -> ctx.getString(R.string.theme_style_c)
        ThemeID.STYLE_D -> ctx.getString(R.string.theme_style_d)
    }

    fun biometricName(ctx: Context, policy: BiometricPolicy): String = when (policy) {
        BiometricPolicy.ALL -> ctx.getString(R.string.bio_all_name)
        BiometricPolicy.NONE -> ctx.getString(R.string.bio_none_name)
        BiometricPolicy.MEDIUM_AND_HIGH -> ctx.getString(R.string.bio_medium_high_name)
        BiometricPolicy.HIGH_ONLY -> ctx.getString(R.string.bio_high_only_name)
    }

    fun biometricDescription(ctx: Context, policy: BiometricPolicy): String = when (policy) {
        BiometricPolicy.ALL -> ctx.getString(R.string.bio_all_desc)
        BiometricPolicy.NONE -> ctx.getString(R.string.bio_none_desc)
        BiometricPolicy.MEDIUM_AND_HIGH -> ctx.getString(R.string.bio_medium_high_desc)
        BiometricPolicy.HIGH_ONLY -> ctx.getString(R.string.bio_high_only_desc)
    }

    fun appIconName(ctx: Context, choice: AppIconChoice): String = when (choice) {
        AppIconChoice.PUSHOU -> ctx.getString(R.string.icon_pushou_name)
        AppIconChoice.SHAOBING -> ctx.getString(R.string.icon_shaobing_name)
    }
}
