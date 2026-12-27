package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.view.Gravity
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.ConnectionStatusPresentation
import com.ttmuse.sentinel.model.SemanticColors

object ConnectionStatusDialog {
    fun show(
        context: Context,
        presentation: ConnectionStatusPresentation,
        palette: CanonicalPalette,
        isDark: Boolean
    ) {
        val density = context.resources.displayMetrics.density
        val pad = (16 * density).toInt()
        val smallPad = (8 * density).toInt()
        val dotSize = (10 * density).toInt()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(palette.surfaceBackground)
            setPadding(pad, pad, pad, pad)
        }

        val headerRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, 0, 0, smallPad)
        }
        headerRow.addView(android.view.View(context).apply {
            layoutParams = LinearLayout.LayoutParams(dotSize, dotSize).apply {
                marginEnd = (8 * density).toInt()
            }
            background = GradientDrawable().apply {
                shape = GradientDrawable.OVAL
                setColor(Color.parseColor(SemanticColors.connectionToneHex(presentation.tone, isDark)))
            }
        })
        headerRow.addView(TextView(context).apply {
            text = presentation.statusLabel
            textSize = 16f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.textPrimary)
        })
        root.addView(headerRow)

        fun addRow(label: String, value: String, valueColor: Int = palette.textPrimary) {
            root.addView(TextView(context).apply {
                text = label
                textSize = 11f
                setTextColor(palette.textSecondary)
                setPadding(0, smallPad, 0, (2 * density).toInt())
            })
            root.addView(TextView(context).apply {
                text = value
                textSize = 13f
                setTextColor(valueColor)
                setTextIsSelectable(true)
            })
        }

        addRow("Endpoint", presentation.endpointDisplayUrl)
        addRow("Transport", presentation.transportLabel)
        addRow("Last connected", presentation.lastConnectedText)
        presentation.lastErrorText?.let { err ->
            addRow("Last error", err, Color.parseColor(SemanticColors.errorTextHex(isDark)))
        }

        val dialog = AlertDialog.Builder(context)
            .setTitle("Connection Status")
            .setView(root)
            .setPositiveButton("Close", null)
            .create()
        dialog.show()
        dialog.window?.setBackgroundDrawable(android.graphics.drawable.ColorDrawable(palette.surfaceBackground))
        dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.setTextColor(palette.primary)
    }
}
