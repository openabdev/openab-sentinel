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
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.store.ProfileStore

/**
 * Immutable UI snapshot for the Endpoint Profiles and Keystore Diagnostics sections
 * of [SettingsDialog]. Pure Kotlin so unit tests can verify unpair transitions.
 */
data class SettingsProfileUiState(
    val profiles: List<EndpointProfile>,
    val activeEndpoint: String?,
    val keyInfo: DeviceKeyInfo?,
    val unpairingEndpoints: Set<String> = emptySet(),
    val unpairError: String? = null
) {
    val isEmpty: Boolean get() = profiles.isEmpty()

    fun isUnpairing(endpoint: String): Boolean = endpoint in unpairingEndpoints

    fun withUnpairStarted(endpoint: String): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints + endpoint,
            unpairError = null
        )

    fun withUnpairSucceeded(
        remainingProfiles: List<EndpointProfile>,
        newActiveEndpoint: String?,
        newKeyInfo: DeviceKeyInfo?,
        unpairedEndpoint: String
    ): SettingsProfileUiState =
        copy(
            profiles = remainingProfiles,
            activeEndpoint = newActiveEndpoint,
            keyInfo = newKeyInfo,
            unpairingEndpoints = unpairingEndpoints - unpairedEndpoint,
            unpairError = null
        )

    fun withUnpairFailed(endpoint: String, message: String): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints - endpoint,
            unpairError = message
        )

    fun formatKeyDiagnostics(): String =
        if (keyInfo != null) {
            "Key ID: ${keyInfo.keyId}\nSource: ${keyInfo.keySource.displayLabel}\n" +
                "Hardware backed: ${keyInfo.insideSecureHardware}\nSecurity level: ${keyInfo.securityLevelLabel}"
        } else {
            "No hardware device key enrolled yet."
        }
}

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

    /**
     * Live handle allowing async operations (such as unpair) to refresh the open
     * Settings dialog immediately without requiring close/reopen.
     */
    class Handle internal constructor(
        private val renderProfileState: (SettingsProfileUiState) -> Unit,
        private val isShowingProvider: () -> Boolean,
        initialState: SettingsProfileUiState
    ) {
        var state: SettingsProfileUiState = initialState
            private set

        fun updateProfileState(next: SettingsProfileUiState) {
            state = next
            if (isShowingProvider()) {
                renderProfileState(next)
            }
        }
    }

    fun show(
        context: Context,
        store: ProfileStore,
        keyInfo: DeviceKeyInfo?,
        listener: Listener,
        onDismiss: () -> Unit = {}
    ): Handle {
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
        val profilesContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(profilesContainer)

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
        val diagView = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
        }
        root.addView(diagView)

        val initialState = SettingsProfileUiState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = keyInfo
        )
        lateinit var handle: Handle

        val renderProfileState: (SettingsProfileUiState) -> Unit = { state ->
            profilesContainer.removeAllViews()
            if (!state.unpairError.isNullOrBlank()) {
                profilesContainer.addView(TextView(context).apply {
                    text = state.unpairError
                    textSize = 12f
                    setTextColor(Color.parseColor("#FCA5A5"))
                    setPadding(0, 2, 0, 6)
                })
            }
            if (state.isEmpty) {
                profilesContainer.addView(TextView(context).apply {
                    text = "No paired endpoints yet."
                    textSize = 12f
                    setTextColor(Color.parseColor("#9CA3AF"))
                })
            } else {
                state.profiles.forEach { p ->
                    val activeMark = if (p.endpoint == state.activeEndpoint) " [Active]" else ""
                    val unpairing = state.isUnpairing(p.endpoint)
                    profilesContainer.addView(TextView(context).apply {
                        text = "${p.endpoint}$activeMark\nkey: ${p.keyId ?: "none"}  device: ${p.deviceId ?: "none"}"
                        textSize = 12f
                        setTextColor(Color.parseColor("#E5E7EB"))
                        setPadding(0, 6, 0, 2)
                    })
                    val row = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
                    row.addView(Button(context).apply {
                        text = "Use"
                        isEnabled = !unpairing
                        setOnClickListener { listener.onSelectProfile(p.endpoint) }
                    })
                    row.addView(Button(context).apply {
                        text = if (unpairing) "Unpairing…" else "Unpair"
                        isEnabled = !unpairing
                        setOnClickListener {
                            // Disable immediately to prevent duplicate unpair taps while async revoke runs.
                            handle.updateProfileState(handle.state.withUnpairStarted(p.endpoint))
                            listener.onUnpairProfile(p.endpoint)
                        }
                    })
                    profilesContainer.addView(row)
                }
            }
            diagView.text = state.formatKeyDiagnostics()
        }

        handle = Handle(
            renderProfileState = renderProfileState,
            isShowingProvider = { dialog.isShowing },
            initialState = initialState
        )
        renderProfileState(initialState)

        dialog.setOnDismissListener { onDismiss() }
        dialog.show()
        dialog.window?.let { win ->
            WindowInsetsControllerCompat(win, win.decorView).apply {
                isAppearanceLightStatusBars = false
                isAppearanceLightNavigationBars = false
            }
        }
        ViewCompat.requestApplyInsets(scroll)
        return handle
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
