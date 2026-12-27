package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Handler
import android.os.Looper
import android.view.Gravity
import android.view.View
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.store.ExpiryPolicy

/**
 * Native event detail sheet.
 * Per owner ruling (2026-12-24): detail-view decision buttons use pure universal symbols
 * `✓` / `✗` ONLY, with zero text, across all locales.
 */
object EventDetailDialog {
    fun show(
        context: Context,
        event: GateEvent,
        isDemo: Boolean,
        language: AppLanguage = AppLanguage.DEFAULT,
        palette: CanonicalPalette,
        isDark: Boolean,
        onDecision: (DecisionKind) -> Unit,
        onExpired: (() -> Unit)? = null
    ) {
        val lctx = AppLocalizer.contextFor(context, language)
        val pad = (16 * context.resources.displayMetrics.density).toInt()
        val smallPad = (8 * context.resources.displayMetrics.density).toInt()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.surfaceBackground)
            setPadding(pad, pad, pad, pad)
        }

        if (isDemo) {
            root.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_demo_badge)
                textSize = 11f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
                setPadding(0, 0, 0, smallPad)
            })
        }

        val riskColor = SemanticColors.riskColorHex(event.risk, isDark)

        root.addView(TextView(context).apply {
            text = "${event.action}  •  ${AppLocalizer.riskLabel(lctx, event.risk)}"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor(riskColor))
        })

        if (event.title.isNotBlank()) {
            root.addView(TextView(context).apply {
                text = event.title
                textSize = 19f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.textPrimary)
                setPadding(0, smallPad, 0, smallPad)
            })
        }

        val visibilityLabel = when (event.visibility?.trim()?.lowercase()) {
            "private", "私人 repo" -> lctx.getString(R.string.detail_visibility_private)
            "public", "公開 repo" -> lctx.getString(R.string.detail_visibility_public)
            else -> null
        }

        root.addView(metaLine(context, lctx.getString(R.string.detail_label_caller), event.caller, palette))
        val ghIdentity = event.githubLogin?.trim()?.takeIf { it.isNotEmpty() }
            ?: lctx.getString(R.string.detail_github_unknown)
        root.addView(metaLine(context, lctx.getString(R.string.detail_label_github), ghIdentity, palette))
        root.addView(metaLine(context, lctx.getString(R.string.detail_label_target), event.target, palette))
        if (visibilityLabel != null) {
            root.addView(metaLine(context, lctx.getString(R.string.detail_label_visibility), visibilityLabel, palette))
        }
        if (!event.rawAction.isNullOrBlank()) {
            root.addView(metaLine(context, lctx.getString(R.string.detail_label_request), event.rawAction, palette))
        }
        root.addView(metaLine(context, lctx.getString(R.string.detail_label_event_id), event.id, palette))
        root.addView(metaLine(context, lctx.getString(R.string.detail_label_expires), event.expiry, palette))

        val trimmedReason = event.reason.trim()
        if (trimmedReason.isEmpty() || trimmedReason == "未提供理由") {
            root.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_reason_missing)
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
                setPadding(0, pad, 0, smallPad)
            })
        } else {
            root.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_reason_label, trimmedReason)
                textSize = 14f
                setTextColor(palette.textPrimary)
                setPadding(0, pad, 0, smallPad)
            })
        }

        if (event.scan.hits.isNotEmpty()) {
            val hitsText = event.scan.hits.toSortedMap().entries
                .joinToString("\n") { "• ${it.key}: ${it.value}" }
            val escalatedSuffix = if (event.scan.escalated) lctx.getString(R.string.detail_scan_escalated) else ""
            root.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_scan_hits) + escalatedSuffix + "\n$hitsText"
                textSize = 13f
                setTextColor(Color.parseColor(SemanticColors.errorTextHex(isDark)))
                setPadding(0, smallPad, 0, pad)
            })
        }

        // Decoded request payload (plain text only, untrusted input quote isolation) (#272)
        val payload = event.payload
        if (payload != null && payload.fields.isNotEmpty()) {
            root.addView(TextView(context).apply {
                text = lctx.getString(R.string.detail_payload_heading)
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(palette.titleText)
                setPadding(0, smallPad, 0, smallPad / 2)
            })

            payload.fields.forEach { field ->
                val isJson = payload.kind == "json_fallback"
                val box = LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    background = GradientDrawable().apply {
                        setColor(palette.appBackground)
                        setStroke((1 * context.resources.displayMetrics.density).toInt(), palette.surfaceBorder)
                        cornerRadius = 8f * context.resources.displayMetrics.density
                    }
                    setPadding(smallPad, smallPad, smallPad, smallPad)
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = smallPad }
                }
                box.addView(TextView(context).apply {
                    text = field.label
                    textSize = 11f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(palette.textSecondary)
                    setPadding(0, 0, 0, 4)
                })
                val quotedFull = DecodedPayload.quoteLinesForDisplay(field.value)
                val valueView = TextView(context).apply {
                    text = quotedFull
                    textSize = if (isJson) 12f else 13f
                    typeface = Typeface.MONOSPACE
                    setTextColor(palette.textPrimary)
                    setTextIsSelectable(true)
                }
                box.addView(valueView)
                root.addView(box)
            }

            if (payload.truncated) {
                root.addView(TextView(context).apply {
                    text = lctx.getString(R.string.detail_payload_truncated)
                    textSize = 11f
                    setTextColor(Color.parseColor(SemanticColors.warningTextHex(isDark)))
                    setPadding(0, 0, 0, smallPad)
                })
            }
        }

        val scroll = ScrollView(context).apply {
            setBackgroundColor(palette.surfaceBackground)
            addView(root)
        }

        val dialog = AlertDialog.Builder(context)
            .setView(scroll)
            .create()

        val expiredBanner = TextView(context).apply {
            text = lctx.getString(R.string.detail_expired_banner)
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor(SemanticColors.errorTextHex(isDark)))
            setBackgroundColor(Color.parseColor(SemanticColors.expiredBannerBgHex(isDark)))
            gravity = Gravity.CENTER
            setPadding(pad, smallPad, pad, smallPad)
            visibility = View.GONE
        }
        root.addView(expiredBanner)

        // Pure universal symbols ONLY: ✗ / ✓ (no text labels, all locales)
        val buttonRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER
            setPadding(0, pad, 0, 0)
        }

        var markedExpired = false
        lateinit var denyBtn: Button
        lateinit var approveBtn: Button

        fun markExpiredInert(notifyCallback: Boolean) {
            if (markedExpired) return
            markedExpired = true
            expiredBanner.visibility = View.VISIBLE
            denyBtn.isEnabled = false
            denyBtn.alpha = 0.4f
            approveBtn.isEnabled = false
            approveBtn.alpha = 0.4f
            if (notifyCallback) {
                onExpired?.invoke()
            }
        }

        denyBtn = Button(context).apply {
            text = "✗"
            textSize = 24f
            setTextColor(Color.WHITE)
            contentDescription = lctx.getString(R.string.detail_cd_deny)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#DC2626"))
                cornerRadius = 24f
            }
            setOnClickListener {
                if (markedExpired || event.isExpired()) {
                    markExpiredInert(notifyCallback = true)
                    dialog.dismiss()
                    return@setOnClickListener
                }
                dialog.dismiss()
                onDecision(DecisionKind.DENY)
            }
        }

        approveBtn = Button(context).apply {
            text = "✓"
            textSize = 24f
            setTextColor(Color.WHITE)
            contentDescription = lctx.getString(R.string.detail_cd_approve)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#16A34A"))
                cornerRadius = 24f
            }
            setOnClickListener {
                if (markedExpired || event.isExpired()) {
                    markExpiredInert(notifyCallback = true)
                    dialog.dismiss()
                    return@setOnClickListener
                }
                dialog.dismiss()
                onDecision(DecisionKind.APPROVE)
            }
        }

        val handler = Handler(Looper.getMainLooper())
        val expiryTicker = object : Runnable {
            override fun run() {
                if (event.isExpired()) {
                    markExpiredInert(notifyCallback = true)
                } else {
                    handler.postDelayed(this, 1000L)
                }
            }
        }
        dialog.setOnDismissListener {
            handler.removeCallbacks(expiryTicker)
        }

        val btnLpLeft = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginEnd = smallPad
        }
        val btnLpRight = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
            marginStart = smallPad
        }
        buttonRow.addView(denyBtn, btnLpLeft)
        buttonRow.addView(approveBtn, btnLpRight)
        root.addView(buttonRow)

        if (event.isExpired()) {
            markExpiredInert(notifyCallback = true)
        } else if (event.parseExpiryEpochMs() != null) {
            handler.postDelayed(expiryTicker, 1000L)
        }

        ViewCompat.setOnApplyWindowInsetsListener(scroll) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            windowInsets
        }
        dialog.show()
        dialog.window?.let { win ->
            win.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(palette.surfaceBackground))
            WindowInsetsControllerCompat(win, win.decorView).apply {
                isAppearanceLightStatusBars = !isDark
                isAppearanceLightNavigationBars = !isDark
            }
        }
        ViewCompat.requestApplyInsets(scroll)
    }

    private fun metaLine(context: Context, label: String, value: String, palette: CanonicalPalette): TextView =
        TextView(context).apply {
            text = "$label: $value"
            textSize = 12f
            setTextColor(palette.textSecondary)
            setPadding(0, 2, 0, 2)
        }
}
