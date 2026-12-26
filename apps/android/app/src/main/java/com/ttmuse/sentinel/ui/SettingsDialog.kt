package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Typeface
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.Switch
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.store.ProfileStore

object SettingsDialog {
    interface Listener {
        fun onDemoModeChanged(enabled: Boolean)
        fun onThemeChanged(theme: ThemeID)
        fun onSwapSwipeChanged(swapped: Boolean)
        fun onBiometricPolicyChanged(policy: BiometricPolicy)
        fun onAppIconChanged(choice: AppIconChoice)
        fun onPairEndpoint(endpoint: String)
        fun onSelectProfile(endpoint: String)
        fun onUnpairProfile(endpoint: String)
        fun onResetDemo()
    }

    fun show(
        context: Context,
        store: ProfileStore,
        keyInfo: DeviceKeyInfo?,
        listener: Listener
    ) {
        val density = context.resources.displayMetrics.density
        val pad = (16 * density).toInt()
        val gap = (12 * density).toInt()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#171A21"))
            setPadding(pad, pad, pad, pad)
        }

        root.addView(sectionTitle(context, "Demo Mode (#149)"))
        val demoSwitch = Switch(context).apply {
            text = "Offline Demo Mode (zero network calls)"
            setTextColor(Color.parseColor("#F3F4F6"))
            isChecked = store.demoModeEnabled
            setOnCheckedChangeListener { _, checked ->
                store.demoModeEnabled = checked
                listener.onDemoModeChanged(checked)
            }
        }
        root.addView(demoSwitch)

        if (store.demoModeEnabled) {
            root.addView(Button(context).apply {
                text = "Reset 4 Demo Events"
                setOnClickListener { listener.onResetDemo() }
            })
        }

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "Biometric Policy (#130)"))
        val bioGroup = RadioGroup(context)
        BiometricPolicy.entries.forEach { policy ->
            val rb = RadioButton(context).apply {
                text = "${policy.displayName}\n${policy.description}"
                textSize = 12f
                setTextColor(Color.parseColor("#E5E7EB"))
                isChecked = store.biometricPolicy == policy
                setOnClickListener {
                    store.biometricPolicy = policy
                    listener.onBiometricPolicyChanged(policy)
                }
            }
            bioGroup.addView(rb)
        }
        root.addView(bioGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "Card Theme (Style B Default)"))
        val themeGroup = RadioGroup(context)
        ThemeID.entries.forEach { theme ->
            val rb = RadioButton(context).apply {
                text = theme.displayName
                setTextColor(Color.parseColor("#E5E7EB"))
                isChecked = store.themeId == theme
                setOnClickListener {
                    store.themeId = theme
                    listener.onThemeChanged(theme)
                }
            }
            themeGroup.addView(rb)
        }
        root.addView(themeGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "Swipe Direction"))
        val swipeSwitch = Switch(context).apply {
            text = "Swap swipe direction (left = approve, right = deny)"
            setTextColor(Color.parseColor("#F3F4F6"))
            isChecked = store.swapSwipeDirection
            setOnCheckedChangeListener { _, checked ->
                store.swapSwipeDirection = checked
                listener.onSwapSwipeChanged(checked)
            }
        }
        root.addView(swipeSwitch)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "App Icon (#141)"))
        val iconGroup = RadioGroup(context)
        AppIconChoice.entries.forEach { choice ->
            val rb = RadioButton(context).apply {
                text = choice.displayName
                setTextColor(Color.parseColor("#E5E7EB"))
                isChecked = store.appIconChoice == choice
                setOnClickListener {
                    store.appIconChoice = choice
                    listener.onAppIconChanged(choice)
                }
            }
            iconGroup.addView(rb)
        }
        root.addView(iconGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "Endpoint Profiles"))
        val profiles = store.listProfiles()
        if (profiles.isEmpty()) {
            root.addView(TextView(context).apply {
                text = "No paired endpoints yet."
                textSize = 12f
                setTextColor(Color.parseColor("#9CA3AF"))
            })
        } else {
            profiles.forEach { p ->
                val activeMark = if (p.endpoint == store.activeEndpoint) " [Active]" else ""
                root.addView(TextView(context).apply {
                    text = "${p.endpoint}$activeMark\nkey: ${p.keyId ?: "none"}  device: ${p.deviceId ?: "none"}"
                    textSize = 12f
                    setTextColor(Color.parseColor("#E5E7EB"))
                    setPadding(0, 6, 0, 2)
                })
                val row = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
                row.addView(Button(context).apply {
                    text = "Use"
                    setOnClickListener { listener.onSelectProfile(p.endpoint) }
                })
                row.addView(Button(context).apply {
                    text = "Unpair"
                    setOnClickListener { listener.onUnpairProfile(p.endpoint) }
                })
                root.addView(row)
            }
        }

        val endpointInput = EditText(context).apply {
            hint = "https://gate.example.com"
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6B7280"))
        }
        root.addView(endpointInput)

        val scroll = ScrollView(context).apply { addView(root) }
        ViewCompat.setOnApplyWindowInsetsListener(scroll) { v, windowInsets ->
            val insets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            v.setPadding(insets.left, insets.top, insets.right, insets.bottom)
            windowInsets
        }
        val dialog = AlertDialog.Builder(context)
            .setTitle("Settings")
            .setView(scroll)
            .setPositiveButton("Close", null)
            .create()

        root.addView(Button(context).apply {
            text = "Pair Endpoint"
            setOnClickListener {
                val url = endpointInput.text.toString().trim()
                if (url.isNotEmpty()) {
                    dialog.dismiss()
                    listener.onPairEndpoint(url)
                }
            }
        })

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, "Keystore Diagnostics"))
        val diagText = if (keyInfo != null) {
            "Key ID: ${keyInfo.keyId}\nSource: ${keyInfo.keySource.displayLabel}\n" +
                "Hardware backed: ${keyInfo.insideSecureHardware}\nSecurity level: ${keyInfo.securityLevelLabel}"
        } else {
            "No hardware device key enrolled yet."
        }
        root.addView(TextView(context).apply {
            text = diagText
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
        })

        dialog.show()
        dialog.window?.let { win ->
            WindowInsetsControllerCompat(win, win.decorView).apply {
                isAppearanceLightStatusBars = false
                isAppearanceLightNavigationBars = false
            }
        }
        ViewCompat.requestApplyInsets(scroll)
    }

    private fun sectionTitle(context: Context, title: String): TextView =
        TextView(context).apply {
            text = title
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(Color.parseColor("#93C5FD"))
            setPadding(0, 4, 0, 6)
        }

    private fun spacer(context: Context, heightPx: Int): TextView =
        TextView(context).apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                heightPx
            )
        }
}
