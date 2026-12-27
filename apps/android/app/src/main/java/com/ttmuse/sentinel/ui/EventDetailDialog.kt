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
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.DecodedPayload
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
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
        onDecision: (DecisionKind) -> Unit,
        onExpired: (() -> Unit)? = null
    ) {
        val pad = (16 * context.resources.displayMetrics.density).toInt()
        val smallPad = (8 * context.resources.displayMetrics.density).toInt()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#171A21"))
            setPadding(pad, pad, pad, pad)
        }

        if (isDemo) {
            root.addView(TextView(context).apply {
                text = "DEMO EVENT — Local only"
                textSize = 11f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#FCD34D"))
                setPadding(0, 0, 0, smallPad)
            })
        }

        val riskColor = when (event.risk) {
            RiskLevel.RED -> "#EF4444"
            RiskLevel.ORANGE -> "#F59E0B"
            RiskLevel.NONE -> "#22C55E"
        }

        root.addView(TextView(context).apply {
            text = "${event.action}  •  ${event.risk.displayLabel}"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor(riskColor))
        })

        if (event.title.isNotBlank()) {
            root.addView(TextView(context).apply {
                text = event.title
                textSize = 19f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#F3F4F6"))
                setPadding(0, smallPad, 0, smallPad)
            })
        }

        val visibilityLabel = when (event.visibility?.trim()?.lowercase()) {
            "private", "私人 repo" -> "私人 repo"
            "public", "公開 repo" -> "公開 repo"
            else -> null
        }

        root.addView(metaLine(context, "Caller", event.caller))
        val ghIdentity = event.githubLogin?.trim()?.takeIf { it.isNotEmpty() } ?: "GitHub 身分未知"
        root.addView(metaLine(context, "GitHub", ghIdentity))
        root.addView(metaLine(context, "Target", event.target))
        if (visibilityLabel != null) {
            root.addView(metaLine(context, "Visibility", visibilityLabel))
        }
        if (!event.rawAction.isNullOrBlank()) {
            root.addView(metaLine(context, "Request", event.rawAction))
        }
        root.addView(metaLine(context, "Event ID", event.id))
        root.addView(metaLine(context, "Expires", event.expiry))

        val trimmedReason = event.reason.trim()
        if (trimmedReason.isEmpty() || trimmedReason == "未提供理由") {
            root.addView(TextView(context).apply {
                text = "未提供理由"
                textSize = 14f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#FCD34D"))
                setPadding(0, pad, 0, smallPad)
            })
        } else {
            root.addView(TextView(context).apply {
                text = "理由（agent 自述）\n「$trimmedReason」"
                textSize = 14f
                setTextColor(Color.parseColor("#D1D5DB"))
                setPadding(0, pad, 0, smallPad)
            })
        }

        if (event.scan.hits.isNotEmpty()) {
            val hitsText = event.scan.hits.toSortedMap().entries
                .joinToString("\n") { "• ${it.key}: ${it.value}" }
            root.addView(TextView(context).apply {
                text = "Scan Hits" + (if (event.scan.escalated) " (Escalated)" else "") + "\n$hitsText"
                textSize = 13f
                setTextColor(Color.parseColor("#FCA5A5"))
                setPadding(0, smallPad, 0, pad)
            })
        }

        // Decoded request payload (plain text only, untrusted input quote isolation) (#272)
        val payload = event.payload
        if (payload != null && payload.fields.isNotEmpty()) {
            root.addView(TextView(context).apply {
                text = DecodedPayload.UNTRUSTED_SECTION_HEADING
                textSize = 13f
                typeface = Typeface.DEFAULT_BOLD
                setTextColor(Color.parseColor("#93C5FD"))
                setPadding(0, smallPad, 0, smallPad / 2)
            })

            payload.fields.forEach { field ->
                val isJson = payload.kind == "json_fallback"
                val box = LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    background = GradientDrawable().apply {
                        setColor(Color.parseColor("#11151C"))
                        setStroke((1 * context.resources.displayMetrics.density).toInt(), Color.parseColor("#334155"))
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
                    setTextColor(Color.parseColor("#9CA3AF"))
                    setPadding(0, 0, 0, 4)
                })
                val isLong = field.value.codePointCount(0, field.value.length) > DecodedPayload.INITIAL_DETAIL_FIELD_CHARS
                val previewText = if (isLong) {
                    DecodedPayload.truncatePlainText(field.value, DecodedPayload.INITIAL_DETAIL_FIELD_CHARS)
                } else {
                    field.value
                }
                val quotedPreview = DecodedPayload.quoteLinesForDisplay(previewText)
                val quotedFull = DecodedPayload.quoteLinesForDisplay(field.value)
                val valueView = TextView(context).apply {
                    text = quotedPreview
                    textSize = if (isJson) 12f else 13f
                    typeface = Typeface.MONOSPACE
                    setTextColor(Color.parseColor("#E5E7EB"))
                    setTextIsSelectable(true)
                }
                box.addView(valueView)
                if (isLong) {
                    var expanded = false
                    val toggleBtn = Button(context).apply {
                        text = "顯示全文"
                        textSize = 12f
                        setTextColor(Color.parseColor("#93C5FD"))
                        setBackgroundColor(Color.TRANSPARENT)
                        gravity = Gravity.START or Gravity.CENTER_VERTICAL
                        setPadding(0, 4, 0, 0)
                        setOnClickListener {
                            expanded = !expanded
                            valueView.text = if (expanded) quotedFull else quotedPreview
                            text = if (expanded) "收合" else "顯示全文"
                        }
                    }
                    box.addView(toggleBtn)
                }
                root.addView(box)
            }

            if (payload.truncated) {
                root.addView(TextView(context).apply {
                    text = "（伺服器已截斷超長內容）"
                    textSize = 11f
                    setTextColor(Color.parseColor("#FCD34D"))
                    setPadding(0, 0, 0, smallPad)
                })
            }
        }

        val scroll = ScrollView(context).apply { addView(root) }

        val dialog = AlertDialog.Builder(context)
            .setView(scroll)
            .create()

        val expiredBanner = TextView(context).apply {
            text = ExpiryPolicy.MESSAGE_EXPIRED
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#FCA5A5"))
            setBackgroundColor(Color.parseColor("#3F1D1D"))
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
            contentDescription = "Deny"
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
            contentDescription = "Approve"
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
            WindowInsetsControllerCompat(win, win.decorView).apply {
                isAppearanceLightStatusBars = false
                isAppearanceLightNavigationBars = false
            }
        }
        ViewCompat.requestApplyInsets(scroll)
    }

    private fun metaLine(context: Context, label: String, value: String): TextView =
        TextView(context).apply {
            text = "$label: $value"
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
            setPadding(0, 2, 0, 2)
        }
}
