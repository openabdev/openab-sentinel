package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Rect
import android.graphics.Typeface
import android.os.Build
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.PopupMenu
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.ScrollView
import android.widget.SeekBar
import android.widget.Switch
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.demo.DemoEventGenerator
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult

/**
 * Immutable UI snapshot for the Endpoint Profiles and Keystore Diagnostics sections
 * of [SettingsDialog]. Pure Kotlin so unit tests can verify unpair transitions.
 */
data class SettingsProfileUiState(
    val profiles: List<EndpointProfile>,
    val activeEndpoint: String?,
    val keyInfo: DeviceKeyInfo?,
    val unpairingEndpoints: Set<String> = emptySet(),
    val unpairErrorsByEndpoint: Map<String, String> = emptyMap(),
    val unreachableEndpoints: Set<String> = emptySet()
) {
    val isEmpty: Boolean get() = profiles.isEmpty()

    fun isUnpairing(endpoint: String): Boolean = endpoint in unpairingEndpoints

    fun isUnreachable(endpoint: String): Boolean = endpoint in unreachableEndpoints

    fun canSelect(endpoint: String): Boolean =
        endpoint != activeEndpoint && !isUnpairing(endpoint)

    fun errorFor(endpoint: String): String? = unpairErrorsByEndpoint[endpoint]

    fun withUnpairStarted(endpoint: String): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints + endpoint,
            unpairErrorsByEndpoint = unpairErrorsByEndpoint - endpoint,
            unreachableEndpoints = unreachableEndpoints - endpoint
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
            unpairErrorsByEndpoint = unpairErrorsByEndpoint - unpairedEndpoint,
            unreachableEndpoints = unreachableEndpoints - unpairedEndpoint
        )

    fun withUnpairFailed(
        endpoint: String,
        message: String,
        unreachable: Boolean = false
    ): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints - endpoint,
            unpairErrorsByEndpoint = unpairErrorsByEndpoint + (endpoint to message),
            unreachableEndpoints = if (unreachable) unreachableEndpoints + endpoint else unreachableEndpoints - endpoint
        )

    fun formatKeyDiagnostics(context: Context? = null): String {
        if (context == null) {
            return if (keyInfo != null) {
                "Key ID: ${keyInfo.keyId}\nSource: ${keyInfo.keySource.displayLabel}\n" +
                    "Hardware backed: ${keyInfo.insideSecureHardware}\nSecurity level: ${keyInfo.securityLevelLabel}"
            } else {
                "No hardware device key enrolled yet."
            }
        }
        return if (keyInfo != null) {
            context.getString(
                R.string.settings_keystore_info,
                keyInfo.keyId,
                keyInfo.keySource.displayLabel,
                keyInfo.insideSecureHardware.toString(),
                keyInfo.securityLevelLabel
            )
        } else {
            context.getString(R.string.settings_keystore_empty)
        }
    }
}

/**
 * Session-scoped coordinator that owns in-flight unpair tracking and per-endpoint
 * error messages independently of the [SettingsDialog] lifecycle.
 *
 * Ensures duplicate `revokeDevice` calls cannot be launched for the same endpoint
 * even if the user dismisses and reopens Settings while revocation is in flight (#185).
 */
/**
 * Process/session-scoped registry holding in-flight unpair endpoints and per-endpoint
 * error messages so state survives both [SettingsDialog] dismiss/reopen and Activity
 * recreation / configuration changes (#185).
 *
 * Injectable into [UnpairCoordinator] so unit tests remain isolated and deterministic.
 */
class UnpairSessionRegistry {
    companion object {
        /** Shared process-scoped registry used by [MainActivity]. */
        val shared: UnpairSessionRegistry = UnpairSessionRegistry()
    }

    private val _inFlightEndpoints = mutableSetOf<String>()
    private val _errorsByEndpoint = mutableMapOf<String, String>()
    private val _unreachableEndpoints = mutableSetOf<String>()

    @get:Synchronized
    val inFlightEndpoints: Set<String>
        get() = _inFlightEndpoints.toSet()

    @get:Synchronized
    val errorsByEndpoint: Map<String, String>
        get() = _errorsByEndpoint.toMap()

    @get:Synchronized
    val unreachableEndpoints: Set<String>
        get() = _unreachableEndpoints.toSet()

    @Synchronized
    fun isUnpairing(endpoint: String): Boolean = endpoint in _inFlightEndpoints

    @Synchronized
    fun isUnreachable(endpoint: String): Boolean = endpoint in _unreachableEndpoints

    @Synchronized
    fun tryStart(endpoint: String): Boolean {
        if (!_inFlightEndpoints.add(endpoint)) return false
        _errorsByEndpoint.remove(endpoint)
        _unreachableEndpoints.remove(endpoint)
        return true
    }

    @Synchronized
    fun clearInFlight(endpoint: String) {
        _inFlightEndpoints.remove(endpoint)
    }

    @Synchronized
    fun recordSuccess(endpoint: String) {
        _inFlightEndpoints.remove(endpoint)
        _errorsByEndpoint.remove(endpoint)
        _unreachableEndpoints.remove(endpoint)
    }

    @Synchronized
    fun recordFailure(endpoint: String, message: String, unreachable: Boolean = false) {
        _inFlightEndpoints.remove(endpoint)
        _errorsByEndpoint[endpoint] = message
        if (unreachable) {
            _unreachableEndpoints.add(endpoint)
        } else {
            _unreachableEndpoints.remove(endpoint)
        }
    }
}

class UnpairCoordinator(
    private val registry: UnpairSessionRegistry = UnpairSessionRegistry()
) {
    companion object {
        const val DEMO_MODE_UNPAIR_MESSAGE =
            "Disable Demo Mode before unpairing a live endpoint."

        fun formatFailureMessage(error: Throwable): String =
            "Unpair failed — server did not revoke device (${error.message}). Local key kept; please retry."
    }

    val inFlightEndpoints: Set<String>
        get() = registry.inFlightEndpoints

    val errorsByEndpoint: Map<String, String>
        get() = registry.errorsByEndpoint

    val unreachableEndpoints: Set<String>
        get() = registry.unreachableEndpoints

    fun isUnpairing(endpoint: String): Boolean = registry.isUnpairing(endpoint)

    fun isUnreachable(endpoint: String): Boolean = registry.isUnreachable(endpoint)

    fun tryStart(endpoint: String): Boolean = registry.tryStart(endpoint)

    fun recordSuccess(endpoint: String) = registry.recordSuccess(endpoint)

    fun recordFailure(endpoint: String, message: String, unreachable: Boolean = false) =
        registry.recordFailure(endpoint, message, unreachable)

    fun buildState(
        profiles: List<EndpointProfile>,
        activeEndpoint: String?,
        keyInfo: DeviceKeyInfo?
    ): SettingsProfileUiState = SettingsProfileUiState(
        profiles = profiles,
        activeEndpoint = activeEndpoint,
        keyInfo = keyInfo,
        unpairingEndpoints = registry.inFlightEndpoints,
        unpairErrorsByEndpoint = registry.errorsByEndpoint,
        unreachableEndpoints = registry.unreachableEndpoints
    )

    /**
     * Guards and executes an async unpair request.
     *
     * Returns `false` immediately without invoking [runUnpair] if Demo Mode is enabled
     * or if a revocation for [endpoint] is already in flight. Always clears the in-flight
     * slot via `try/finally` if the coroutine is cancelled or throws unexpectedly.
     */
    suspend fun unpair(
        endpoint: String,
        isDemoMode: Boolean,
        runUnpair: suspend () -> UnpairResult,
        onStarted: () -> Unit = {},
        onFinished: (UnpairResult, String?) -> Unit = { _, _ -> },
        onDemoBlocked: (String) -> Unit = {}
    ): Boolean {
        if (isDemoMode) {
            recordFailure(endpoint, DEMO_MODE_UNPAIR_MESSAGE)
            onDemoBlocked(DEMO_MODE_UNPAIR_MESSAGE)
            return false
        }
        if (!tryStart(endpoint)) {
            return false
        }
        var settled = false
        return try {
            onStarted()
            val result = runUnpair()
            val errorMessage = when (result) {
                is UnpairResult.Success -> {
                    recordSuccess(endpoint)
                    null
                }
                is UnpairResult.Failed -> {
                    val msg = formatFailureMessage(result.error)
                    recordFailure(endpoint, msg, unreachable = result.isUnreachable)
                    msg
                }
            }
            settled = true
            onFinished(result, errorMessage)
            true
        } finally {
            if (!settled) {
                registry.clearInFlight(endpoint)
            }
        }
    }

    /**
     * Guards and executes a user-confirmed local-only profile removal for an
     * unreachable/retired endpoint (#317).
     */
    suspend fun removeLocalOnly(
        endpoint: String,
        isDemoMode: Boolean,
        runRemoveLocal: suspend () -> UnpairResult,
        onStarted: () -> Unit = {},
        onFinished: (UnpairResult, String?) -> Unit = { _, _ -> },
        onDemoBlocked: (String) -> Unit = {}
    ): Boolean = unpair(
        endpoint = endpoint,
        isDemoMode = isDemoMode,
        runUnpair = runRemoveLocal,
        onStarted = onStarted,
        onFinished = onFinished,
        onDemoBlocked = onDemoBlocked
    )
}

/**
 * Pure Kotlin controller for [SettingsDialog]'s Demo Mode controls so JVM unit tests
 * can verify reactive visibility toggling and debounced SeekBar commits (#264).
 */
internal class DemoControlsController(
    initialEnabled: Boolean,
    initialRatePerHour: Int,
    private val minRate: Int = ProfileStore.DEMO_RATE_MIN_PER_HOUR,
    private val maxRate: Int = ProfileStore.DEMO_RATE_MAX_PER_HOUR,
    private val onModeChanged: (Boolean) -> Unit,
    private val onRatePreview: (Int) -> Unit,
    private val onRateCommitted: (Int) -> Unit
) {
    var controlsVisible: Boolean = initialEnabled
        private set

    var previewRatePerHour: Int = initialRatePerHour.coerceIn(minRate, maxRate)
        private set

    var committedRatePerHour: Int = initialRatePerHour.coerceIn(minRate, maxRate)
        private set

    private var isTrackingTouch: Boolean = false

    fun onToggleChanged(checked: Boolean) {
        controlsVisible = checked
        onModeChanged(checked)
    }

    fun onStartTrackingTouch() {
        isTrackingTouch = true
    }

    fun onProgressChanged(progress: Int, fromUser: Boolean) {
        val rate = (progress + minRate).coerceIn(minRate, maxRate)
        previewRatePerHour = rate
        onRatePreview(rate)
        if (fromUser && !isTrackingTouch && rate != committedRatePerHour) {
            committedRatePerHour = rate
            onRateCommitted(rate)
        }
    }

    fun onStopTrackingTouch(progress: Int) {
        val rate = (progress + minRate).coerceIn(minRate, maxRate)
        previewRatePerHour = rate
        if (isTrackingTouch) {
            isTrackingTouch = false
            if (rate != committedRatePerHour) {
                committedRatePerHour = rate
                onRateCommitted(rate)
            }
        }
    }
}

/**
 * Failure class for Autopilot status loads so the Settings summary line distinguishes
 * routing/auth failures, unconfigured control endpoints, and generic network/server errors (#321).
 */
enum class AutopilotErrorClass {
    UNAUTHORIZED,
    NOT_CONFIGURED,
    NETWORK_OR_OTHER;

    companion object {
        fun fromThrowable(err: Throwable?): AutopilotErrorClass = when {
            err is com.ttmuse.sentinel.net.GateHttpException && (err.statusCode == 401 || err.statusCode == 403) ->
                UNAUTHORIZED
            err is com.ttmuse.sentinel.net.GateHttpException && err.statusCode == 503 ->
                NOT_CONFIGURED
            else -> NETWORK_OR_OTHER
        }
    }
}

/**
 * Immutable UI snapshot for the Autopilot section of [SettingsDialog] (#296).
 * Pure Kotlin so JVM unit tests can verify formatting and state transitions.
 */
data class AutopilotUiState(
    val status: AutopilotStatusResponse? = null,
    val isLoading: Boolean = false,
    val isUpdating: Boolean = false,
    val errorMessage: String? = null,
    val errorClass: AutopilotErrorClass? = null
) {
    val isGreen: Boolean get() = status?.mode == AutopilotMode.GREEN

    fun errorSummaryRes(): Int = when (errorClass) {
        AutopilotErrorClass.UNAUTHORIZED -> R.string.autopilot_status_unauthorized
        AutopilotErrorClass.NOT_CONFIGURED -> R.string.autopilot_status_not_configured
        AutopilotErrorClass.NETWORK_OR_OTHER -> R.string.autopilot_status_network_error
        null -> R.string.autopilot_status_unavailable
    }

    fun formatModeSummary(resolveString: ((Int) -> String)? = null): String = when {
        errorClass != null -> {
            val res = errorSummaryRes()
            resolveString?.invoke(res) ?: when (res) {
                R.string.autopilot_status_unauthorized -> "Unauthorized (HTTP 401/403)"
                R.string.autopilot_status_not_configured -> "Control not configured (HTTP 503)"
                R.string.autopilot_status_network_error -> "Network or server error"
                else -> "Unavailable"
            }
        }
        status != null && status.overridden ->
            "${status.mode.displayLabel} (gen ${status.policyGeneration} · in-memory override; disk: ${status.diskMode.displayLabel})"
        status != null -> "${status.mode.displayLabel} (gen ${status.policyGeneration})"
        isLoading -> resolveString?.invoke(R.string.autopilot_status_loading) ?: "Loading…"
        else -> resolveString?.invoke(R.string.autopilot_status_unavailable) ?: "Unavailable"
    }

    fun formatModeLine(resolveString: ((Int) -> String)? = null): String {
        val summary = formatModeSummary(resolveString)
        val template = resolveString?.invoke(R.string.autopilot_mode_prefix) ?: "Mode: %1\$s"
        return String.format(java.util.Locale.ROOT, template, summary)
    }

    fun formatScopeSummary(): String {
        val current = status ?: return "Connect to a paired endpoint to inspect live Autopilot scope."
        if (current.activeScope.isEmpty()) {
            return "No grants have autopilot_tiers enabled."
        }
        return current.activeScope.joinToString("\n") { scope ->
            val methods = scope.methods.joinToString(",")
            val paths = scope.paths.joinToString(", ")
            "• ${scope.identity} → ${scope.route} [$methods] $paths"
        }
    }
}


/**
 * Pure Kotlin single-source-of-truth spec for a single-choice [RadioGroup] (#315).
 * Assigns unique non-[View.NO_ID] IDs, resolves the initial selection ID from the
 * stored/default value, and maps checked-ID callbacks back to the option value.
 */
class SingleChoiceRadioSpec<T>(
    val options: List<T>,
    val initialSelection: T,
    val labelOf: (T) -> String,
    idProvider: () -> Int
) {
    init {
        require(options.isNotEmpty()) { "RadioGroup options must not be empty" }
    }

    val idsByOption: Map<T, Int> = linkedMapOf<T, Int>().apply {
        val usedIds = mutableSetOf<Int>()
        for (option in options) {
            var id = idProvider()
            while (id == View.NO_ID || !usedIds.add(id)) {
                id = idProvider()
            }
            put(option, id)
        }
    }

    val optionsById: Map<Int, T> = idsByOption.entries.associate { (option, id) -> id to option }

    val initialCheckedId: Int = idsByOption[initialSelection]
        ?: error("Initial selection $initialSelection is not present in options $options")

    fun optionForCheckedId(checkedId: Int): T? = optionsById[checkedId]
}

/**
 * Pure Kotlin host abstraction for [bindSingleChoiceRadioGroup] so unit tests can
 * verify the exact add-unchecked -> check(id) -> setOnCheckedChangeListener sequence (#315).
 */
internal interface SingleChoiceRadioHost {
    fun addUncheckedButton(id: Int, label: String)
    fun check(id: Int)
    fun setOnCheckedChangeListener(listener: (Int) -> Unit)
}

internal fun <T> bindSingleChoiceRadioGroup(
    host: SingleChoiceRadioHost,
    spec: SingleChoiceRadioSpec<T>,
    onSelected: (T) -> Unit
) {
    for (option in spec.options) {
        host.addUncheckedButton(
            id = spec.idsByOption.getValue(option),
            label = spec.labelOf(option)
        )
    }
    host.check(spec.initialCheckedId)
    host.setOnCheckedChangeListener { checkedId ->
        val selected = spec.optionForCheckedId(checkedId) ?: return@setOnCheckedChangeListener
        onSelected(selected)
    }
}

object SettingsDialog {
    internal fun contentInsetTypes(): Int =
        WindowInsetsCompat.Type.systemBars() or
            WindowInsetsCompat.Type.displayCutout() or
            WindowInsetsCompat.Type.ime()

    internal fun shouldRevealPairButton(imeBottom: Int, endpointInputFocused: Boolean): Boolean =
        imeBottom > 0 && endpointInputFocused

    /**
     * Computes the exact bottom padding to apply to the Settings [ScrollView] so that
     * neither the system navigation bar nor the IME overlaps the scrollable content,
     * WITHOUT double-shrinking when the dialog window has already been resized above
     * the keyboard (e.g. `SOFT_INPUT_ADJUST_RESIZE` on Android 16 / `targetSdk = 36`).
     */
    internal fun computeOverlapPaddingBottom(
        viewBottomOnScreen: Int,
        windowHeight: Int,
        systemBottomInset: Int,
        imeBottomInset: Int
    ): Int {
        val effectiveBottomInset = maxOf(systemBottomInset, imeBottomInset).coerceAtLeast(0)
        val occludedTopOnScreen = windowHeight - effectiveBottomInset
        return (viewBottomOnScreen - occludedTopOnScreen).coerceAtLeast(0)
    }

    internal fun computeOverlapPaddingTop(
        viewTopOnScreen: Int,
        systemTopInset: Int
    ): Int = (systemTopInset - viewTopOnScreen).coerceAtLeast(0)

    interface Listener {
        fun onDemoModeChanged(enabled: Boolean)
        fun onDemoRateChanged(ratePerHour: Int) {}
        fun onThemeChanged(theme: ThemeID)
        fun onSwapSwipeChanged(swapped: Boolean)
        fun onBiometricPolicyChanged(policy: BiometricPolicy)
        fun onAppIconChanged(choice: AppIconChoice)
        fun onLanguageChanged(language: AppLanguage) {}
        fun onPairEndpoint(endpoint: String)
        fun onSelectProfile(endpoint: String)
        fun onUnpairProfile(endpoint: String)
        fun onRemoveLocalProfileOnly(endpoint: String) {}
        fun onResetDemo()
        fun onRefreshAutopilot() {}
        fun onToggleAutopilot(targetMode: AutopilotMode) {}
    }

    /**
     * Live handle allowing async operations (such as unpair) to refresh the open
     * Settings dialog immediately without requiring close/reopen.
     */
    class Handle internal constructor(
        private val renderProfileState: (SettingsProfileUiState) -> Unit,
        private val renderAutopilotState: (AutopilotUiState) -> Unit,
        private val isShowingProvider: () -> Boolean,
        private val dismissAction: () -> Unit,
        initialState: SettingsProfileUiState,
        initialAutopilotState: AutopilotUiState
    ) {
        var state: SettingsProfileUiState = initialState
            private set

        var autopilotState: AutopilotUiState = initialAutopilotState
            private set

        fun updateProfileState(next: SettingsProfileUiState) {
            state = next
            if (isShowingProvider()) {
                renderProfileState(next)
            }
        }

        fun updateAutopilotState(next: AutopilotUiState) {
            autopilotState = next
            if (isShowingProvider()) {
                renderAutopilotState(next)
            }
        }

        fun dismiss() {
            if (isShowingProvider()) {
                dismissAction()
            }
        }
    }

    fun show(
        context: Context,
        store: ProfileStore,
        keyInfo: DeviceKeyInfo?,
        listener: Listener,
        initialUnpairingEndpoints: Set<String> = emptySet(),
        initialUnpairErrors: Map<String, String> = emptyMap(),
        initialUnreachableEndpoints: Set<String> = emptySet(),
        initialAutopilotState: AutopilotUiState = AutopilotUiState(),
        onDismiss: (Handle) -> Unit = {}
    ): Handle {
        val lctx = AppLocalizer.contextFor(context, store.appLanguage)
        val density = context.resources.displayMetrics.density
        val pad = (16 * density).toInt()
        val gap = (12 * density).toInt()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.parseColor("#171A21"))
            setPadding(pad, pad, pad, pad)
        }

        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_language)))
        val languageGroup = RadioGroup(context)
        AppLanguage.entries.forEach { lang ->
            val rb = RadioButton(context).apply {
                text = lang.displayName
                setTextColor(Color.parseColor("#E5E7EB"))
                isChecked = store.appLanguage == lang
                setOnClickListener {
                    if (store.appLanguage != lang) {
                        store.appLanguage = lang
                        listener.onLanguageChanged(lang)
                    }
                }
            }
            languageGroup.addView(rb)
        }
        root.addView(languageGroup)
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_language_hint)
            textSize = 11f
            setTextColor(Color.parseColor("#9CA3AF"))
            setPadding(0, 2, 0, 4)
        })

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_demo)))
        val rateLabel = TextView(context).apply {
            val r = store.demoRatePerHour
            text = lctx.getString(
                R.string.settings_demo_rate,
                r,
                DemoEventGenerator.avgMinutesPerRequest(r)
            )
            textSize = 12f
            setTextColor(Color.parseColor("#E5E7EB"))
            setPadding(0, 6, 0, 2)
        }
        val demoControlsContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            visibility = if (store.demoModeEnabled) View.VISIBLE else View.GONE
        }
        val demoController = DemoControlsController(
            initialEnabled = store.demoModeEnabled,
            initialRatePerHour = store.demoRatePerHour,
            onModeChanged = { checked ->
                store.demoModeEnabled = checked
                demoControlsContainer.visibility = if (checked) View.VISIBLE else View.GONE
                listener.onDemoModeChanged(checked)
            },
            onRatePreview = { rate ->
                rateLabel.text = lctx.getString(
                    R.string.settings_demo_rate,
                    rate,
                    DemoEventGenerator.avgMinutesPerRequest(rate)
                )
            },
            onRateCommitted = { rate ->
                store.demoRatePerHour = rate
                listener.onDemoRateChanged(rate)
            }
        )
        val demoSwitch = Switch(context).apply {
            text = lctx.getString(R.string.settings_demo_switch)
            setTextColor(Color.parseColor("#F3F4F6"))
            isChecked = store.demoModeEnabled
            setOnCheckedChangeListener { _, checked ->
                demoController.onToggleChanged(checked)
            }
        }
        root.addView(demoSwitch)

        demoControlsContainer.addView(rateLabel)
        demoControlsContainer.addView(SeekBar(context).apply {
            max = ProfileStore.DEMO_RATE_MAX_PER_HOUR - ProfileStore.DEMO_RATE_MIN_PER_HOUR
            progress = (store.demoRatePerHour - ProfileStore.DEMO_RATE_MIN_PER_HOUR)
                .coerceIn(0, max)
            setOnSeekBarChangeListener(object : SeekBar.OnSeekBarChangeListener {
                override fun onProgressChanged(seekBar: SeekBar?, value: Int, fromUser: Boolean) {
                    demoController.onProgressChanged(value, fromUser)
                }
                override fun onStartTrackingTouch(seekBar: SeekBar?) {
                    demoController.onStartTrackingTouch()
                }
                override fun onStopTrackingTouch(seekBar: SeekBar?) {
                    val value = seekBar?.progress ?: return
                    demoController.onStopTrackingTouch(value)
                }
            })
        })
        demoControlsContainer.addView(Button(context).apply {
            text = lctx.getString(R.string.action_reset_demo)
            setOnClickListener { listener.onResetDemo() }
        })
        root.addView(demoControlsContainer)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_biometric)))
        val bioGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = BiometricPolicy.entries,
            initialSelection = store.biometricPolicy,
            labelOf = { "${AppLocalizer.biometricName(lctx, it)}\n${AppLocalizer.biometricDescription(lctx, it)}" },
            textSizeSp = 12f
        ) { policy ->
            store.biometricPolicy = policy
            listener.onBiometricPolicyChanged(policy)
        }
        root.addView(bioGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_theme)))
        val themeGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = ThemeID.entries,
            initialSelection = store.themeId,
            labelOf = { AppLocalizer.themeLabel(lctx, it) }
        ) { theme ->
            store.themeId = theme
            listener.onThemeChanged(theme)
        }
        root.addView(themeGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_swipe)))
        val swipeSwitch = Switch(context).apply {
            text = lctx.getString(R.string.settings_swipe_swap)
            setTextColor(Color.parseColor("#F3F4F6"))
            isChecked = store.swapSwipeDirection
            setOnCheckedChangeListener { _, checked ->
                store.swapSwipeDirection = checked
                listener.onSwapSwipeChanged(checked)
            }
        }
        root.addView(swipeSwitch)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_app_icon)))
        val iconGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = AppIconChoice.entries,
            initialSelection = store.appIconChoice,
            labelOf = { AppLocalizer.appIconName(lctx, it) }
        ) { choice ->
            store.appIconChoice = choice
            listener.onAppIconChanged(choice)
        }
        root.addView(iconGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_endpoints)))
        val profilesContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(profilesContainer)

        val endpointInput = EditText(context).apply {
            hint = lctx.getString(R.string.settings_endpoint_hint)
            setTextColor(Color.WHITE)
            setHintTextColor(Color.parseColor("#6B7280"))
        }
        root.addView(endpointInput)

        val scroll = ScrollView(context).apply { addView(root) }
        val dialog = AlertDialog.Builder(context)
            .setTitle(lctx.getString(R.string.settings_title))
            .setView(scroll)
            .setPositiveButton(lctx.getString(R.string.action_close), null)
            .create()

        val pairButton = Button(context).apply {
            text = lctx.getString(R.string.action_pair_endpoint)
            setOnClickListener {
                val url = endpointInput.text.toString().trim()
                if (url.isNotEmpty()) {
                    dialog.dismiss()
                    listener.onPairEndpoint(url)
                }
            }
        }
        root.addView(pairButton)

        val scrollLocation = IntArray(2)
        var lastInsets: WindowInsetsCompat? = null
        var lastImeBottom = 0

        fun currentWindowHeight(): Int {
            val win = dialog.window
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && win != null) {
                win.windowManager.currentWindowMetrics.bounds.height()
            } else {
                context.resources.displayMetrics.heightPixels
            }
        }

        fun applyOverlapPadding(windowInsets: WindowInsetsCompat) {
            val sysInsets = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or WindowInsetsCompat.Type.displayCutout()
            )
            val imeBottom = windowInsets.getInsets(WindowInsetsCompat.Type.ime()).bottom
            scroll.getLocationOnScreen(scrollLocation)
            val topOnScreen = scrollLocation[1]
            val bottomOnScreen = topOnScreen + scroll.height
            val winHeight = currentWindowHeight()
            val padTop = computeOverlapPaddingTop(topOnScreen, sysInsets.top)
            val padBottom = computeOverlapPaddingBottom(
                viewBottomOnScreen = bottomOnScreen,
                windowHeight = winHeight,
                systemBottomInset = sysInsets.bottom,
                imeBottomInset = imeBottom
            )
            if (scroll.paddingTop != padTop || scroll.paddingBottom != padBottom) {
                scroll.setPadding(0, padTop, 0, padBottom)
            }
            val imeJustOpened = imeBottom > 0 && lastImeBottom == 0
            lastImeBottom = imeBottom
            if (imeJustOpened && shouldRevealPairButton(imeBottom, endpointInput.hasFocus())) {
                scroll.post {
                    val rect = Rect(0, 0, pairButton.width, pairButton.height)
                    pairButton.requestRectangleOnScreen(rect, false)
                }
            }
        }

        ViewCompat.setOnApplyWindowInsetsListener(scroll) { _, windowInsets ->
            lastInsets = windowInsets
            applyOverlapPadding(windowInsets)
            windowInsets
        }
        scroll.addOnLayoutChangeListener { _, _, _, _, _, _, _, _, _ ->
            lastInsets?.let { applyOverlapPadding(it) }
        }

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_autopilot)))
        val autopilotModeText = TextView(context).apply {
            textSize = 13f
            setTextColor(Color.parseColor("#E5E7EB"))
        }
        root.addView(autopilotModeText)
        val autopilotScopeText = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
            setPadding(0, 4, 0, 6)
        }
        root.addView(autopilotScopeText)
        val autopilotErrorText = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#FCA5A5"))
            visibility = View.GONE
        }
        root.addView(autopilotErrorText)
        val autopilotActions = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
        }
        val autopilotToggleBtn = Button(context).apply {
            text = "Switch to Green"
            setOnClickListener {
                val target = if (autopilotModeText.tag == AutopilotMode.GREEN) {
                    AutopilotMode.OFF
                } else {
                    AutopilotMode.GREEN
                }
                listener.onToggleAutopilot(target)
            }
        }
        val autopilotRefreshBtn = Button(context).apply {
            text = "Refresh"
            setOnClickListener { listener.onRefreshAutopilot() }
        }
        autopilotActions.addView(autopilotToggleBtn)
        autopilotActions.addView(autopilotRefreshBtn)
        root.addView(autopilotActions)
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_autopilot_note)
            textSize = 11f
            setTextColor(Color.parseColor("#9CA3AF"))
            setPadding(0, 2, 0, 4)
        })

        val renderAutopilotState: (AutopilotUiState) -> Unit = { ap ->
            autopilotModeText.text = ap.formatModeLine(lctx::getString)
            autopilotModeText.tag = ap.status?.mode
            autopilotScopeText.text = ap.formatScopeSummary()
            autopilotToggleBtn.text = when {
                ap.isUpdating -> "Updating…"
                ap.isGreen -> "Switch to Off"
                else -> "Switch to Green"
            }
            autopilotToggleBtn.isEnabled = !store.demoModeEnabled &&
                ap.status != null &&
                !ap.isLoading &&
                !ap.isUpdating
            autopilotRefreshBtn.isEnabled = !store.demoModeEnabled && !ap.isLoading && !ap.isUpdating
            if (!ap.errorMessage.isNullOrBlank()) {
                autopilotErrorText.text = ap.errorMessage
                autopilotErrorText.visibility = View.VISIBLE
            } else {
                autopilotErrorText.visibility = View.GONE
            }
        }

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_keystore)))
        val diagView = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor("#9CA3AF"))
        }
        root.addView(diagView)

        val initialState = SettingsProfileUiState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = keyInfo,
            unpairingEndpoints = initialUnpairingEndpoints,
            unpairErrorsByEndpoint = initialUnpairErrors,
            unreachableEndpoints = initialUnreachableEndpoints
        )
        lateinit var handle: Handle

        val demoUnpairMessage = lctx.getString(R.string.toast_demo_unpair_blocked)
        val renderProfileState: (SettingsProfileUiState) -> Unit = { state ->
            profilesContainer.removeAllViews()
            if (state.isEmpty) {
                profilesContainer.addView(TextView(context).apply {
                    text = lctx.getString(R.string.settings_no_endpoints)
                    textSize = 12f
                    setTextColor(Color.parseColor("#9CA3AF"))
                })
            } else {
                state.profiles.forEach { p ->
                    val activeMark = if (p.endpoint == state.activeEndpoint) {
                        lctx.getString(R.string.settings_active_badge)
                    } else {
                        ""
                    }
                    val unpairing = state.isUnpairing(p.endpoint)
                    val rowError = state.errorFor(p.endpoint)?.let { raw ->
                        if (raw == UnpairCoordinator.DEMO_MODE_UNPAIR_MESSAGE) demoUnpairMessage else raw
                    }
                    val noneLabel = lctx.getString(R.string.settings_meta_none)
                    profilesContainer.addView(TextView(context).apply {
                        text = "${p.endpoint}$activeMark\n" + lctx.getString(
                            R.string.settings_profile_meta,
                            p.keyId ?: noneLabel,
                            p.deviceId ?: noneLabel
                        )
                        textSize = 12f
                        setTextColor(Color.parseColor("#E5E7EB"))
                        setPadding(0, 6, 0, 2)
                    })
                    val canSelect = state.canSelect(p.endpoint)
                    val row = LinearLayout(context).apply { orientation = LinearLayout.HORIZONTAL }
                    row.addView(Button(context).apply {
                        text = lctx.getString(R.string.action_use)
                        isEnabled = canSelect
                        alpha = if (canSelect) 1.0f else 0.45f
                        setOnClickListener { listener.onSelectProfile(p.endpoint) }
                    })
                    row.addView(Button(context).apply {
                        text = if (unpairing) {
                            lctx.getString(R.string.action_unpairing)
                        } else {
                            lctx.getString(R.string.action_unpair)
                        }
                        isEnabled = !unpairing
                        setOnClickListener { listener.onUnpairProfile(p.endpoint) }
                    })
                    row.addView(Button(context).apply {
                        text = "▽"
                        contentDescription = lctx.getString(R.string.cd_more_profile_actions)
                        isEnabled = !unpairing
                        minimumWidth = (44 * density).toInt()
                        setPadding((10 * density).toInt(), 0, (10 * density).toInt(), 0)
                        setOnClickListener { anchor ->
                            PopupMenu(context, anchor).apply {
                                menu.add(lctx.getString(R.string.action_delete))
                                setOnMenuItemClickListener {
                                    AlertDialog.Builder(context)
                                        .setTitle(lctx.getString(R.string.dialog_remove_local_title))
                                        .setMessage(
                                            lctx.getString(
                                                R.string.dialog_remove_local_message,
                                                p.endpoint
                                            )
                                        )
                                        .setNegativeButton(lctx.getString(R.string.action_cancel), null)
                                        .setPositiveButton(lctx.getString(R.string.action_delete)) { _, _ ->
                                            listener.onRemoveLocalProfileOnly(p.endpoint)
                                        }
                                        .show()
                                    true
                                }
                                show()
                            }
                        }
                    })
                    profilesContainer.addView(row)
                    if (!rowError.isNullOrBlank()) {
                        profilesContainer.addView(TextView(context).apply {
                            text = rowError
                            textSize = 12f
                            setTextColor(Color.parseColor("#FCA5A5"))
                            setPadding(0, 2, 0, 6)
                        })
                    }
                }
            }
            diagView.text = state.formatKeyDiagnostics(lctx)
        }

        handle = Handle(
            renderProfileState = renderProfileState,
            renderAutopilotState = renderAutopilotState,
            isShowingProvider = { dialog.isShowing },
            dismissAction = { dialog.dismiss() },
            initialState = initialState,
            initialAutopilotState = initialAutopilotState
        )
        renderProfileState(initialState)
        renderAutopilotState(initialAutopilotState)

        dialog.setOnDismissListener { onDismiss(handle) }
        dialog.show()
        dialog.window?.let { win ->
            @Suppress("DEPRECATION")
            win.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
            WindowInsetsControllerCompat(win, win.decorView).apply {
                isAppearanceLightStatusBars = false
                isAppearanceLightNavigationBars = false
            }
        }
        ViewCompat.requestApplyInsets(scroll)
        return handle
    }

    private fun <T> buildSingleChoiceRadioGroup(
        context: Context,
        options: List<T>,
        initialSelection: T,
        labelOf: (T) -> String,
        textSizeSp: Float? = null,
        onSelected: (T) -> Unit
    ): RadioGroup {
        val spec = SingleChoiceRadioSpec(
            options = options,
            initialSelection = initialSelection,
            labelOf = labelOf,
            idProvider = { View.generateViewId() }
        )
        val group = RadioGroup(context)
        bindSingleChoiceRadioGroup(
            host = object : SingleChoiceRadioHost {
                override fun addUncheckedButton(id: Int, label: String) {
                    val rb = RadioButton(context).apply {
                        this.id = id
                        text = label
                        textSizeSp?.let { textSize = it }
                        setTextColor(Color.parseColor("#E5E7EB"))
                        isChecked = false
                    }
                    group.addView(rb)
                }

                override fun check(id: Int) {
                    group.check(id)
                }

                override fun setOnCheckedChangeListener(listener: (Int) -> Unit) {
                    group.setOnCheckedChangeListener { _, checkedId ->
                        listener(checkedId)
                    }
                }
            },
            spec = spec,
            onSelected = onSelected
        )
        return group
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
