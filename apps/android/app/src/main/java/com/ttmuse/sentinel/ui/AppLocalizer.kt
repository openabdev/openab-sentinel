package com.ttmuse.sentinel.ui

import android.content.Context
import android.content.res.Configuration
import androidx.appcompat.app.AppCompatDelegate
import androidx.core.os.LocaleListCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.ThemeID
import java.util.Locale

/**
 * Deterministic locale resolver for immediate, restart-free switching between
 * Traditional Chinese (`zh-Hant`, default) and English (`en`).
 */
object AppLocalizer {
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
