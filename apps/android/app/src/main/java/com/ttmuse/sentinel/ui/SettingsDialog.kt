package com.ttmuse.sentinel.ui

import android.content.Context
import android.graphics.Color
import android.graphics.Rect
import android.graphics.Typeface
import android.content.res.ColorStateList
import android.graphics.drawable.ColorDrawable
import android.graphics.drawable.GradientDrawable
import android.graphics.drawable.RippleDrawable
import android.os.Build
import android.text.TextUtils
import android.view.Gravity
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
import com.ttmuse.sentinel.BuildConfig
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.demo.DemoEventGenerator
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.AppearanceMode
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.CanonicalPalette
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.SemanticColors
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.model.TierOverrideEntry
import com.ttmuse.sentinel.model.TierOverrideLevel
import com.ttmuse.sentinel.model.TierOverridesResponse
import com.ttmuse.sentinel.store.ProfileStore
import com.ttmuse.sentinel.store.UnpairResult

/**
 * Overflow menu entries exposed by the endpoint profile row's Material split button (#360).
 */
enum class ProfileMenuAction {
    UNPAIR,
    DETAILS,
    DELETE
}

data class ProfileSplitMenuItem(
    val action: ProfileMenuAction,
    val enabled: Boolean
)

/**
 * Pure presentation-layer snapshot for the read-only endpoint info rows at the top
 * of Settings, mirroring the iOS endpoint section (#360).
 *
 * Endpoint URL, pairing status, Device ID, and RP ID are displayed unmasked;
 * masking applies strictly to key material.
 */
data class EndpointInfoSnapshot(
    val endpoint: String,
    val isPaired: Boolean,
    val deviceId: String,
    val rpId: String
)

/**
 * Pure presentation-layer formatter for the Settings Version read-only info row (#360).
 */
fun formatAppVersion(
    versionName: String?,
    versionCode: Int?,
    placeholder: String = "—"
): String {
    val name = versionName?.trim().orEmpty()
    if (name.isEmpty()) return placeholder
    return if (versionCode != null && versionCode > 0) "$name ($versionCode)" else name
}

/**
 * Pure presentation-layer masking helper for sensitive key material (#360).
 * Never mutates stored values.
 */
fun maskIdentifier(
    raw: String?,
    noneLabel: String = "none",
    head: Int = 4,
    tail: Int = 4
): String {
    val value = raw?.trim().orEmpty()
    if (value.isEmpty()) return noneLabel
    if (value.length <= 4) return value
    if (value.length <= head + tail + 2) {
        return "${value.take(2)}…${value.takeLast(2)}"
    }
    return "${value.take(head)}…${value.takeLast(tail)}"
}

/**
 * Immutable UI snapshot for the Endpoint Profiles and Keystore Diagnostics sections
 * of [SettingsDialog]. Pure Kotlin so unit tests can verify unpair transitions.
 */
data class SettingsProfileUiState(
    val profiles: List<EndpointProfile>,
    val activeEndpoint: String?,
    val keyInfo: DeviceKeyInfo?,
    val unpairingEndpoints: Set<String> = emptySet(),
    val unpairErrorsByEndpoint: Map<String, String> = emptyMap()
) {
    val isEmpty: Boolean get() = profiles.isEmpty()

    val activeProfile: EndpointProfile?
        get() = profiles.firstOrNull { it.endpoint == activeEndpoint }

    /**
     * Single endpoint displayed in Settings (active endpoint if present, otherwise first saved).
     * Leftover non-active profiles stay in storage for backwards compatibility but are not shown.
     */
    val currentEndpointProfile: EndpointProfile?
        get() = profiles.firstOrNull { it.endpoint == activeEndpoint } ?: profiles.firstOrNull()

    fun endpointInfoSnapshot(placeholder: String = "—"): EndpointInfoSnapshot {
        val current = activeProfile
        return if (current != null) {
            EndpointInfoSnapshot(
                endpoint = current.endpoint,
                isPaired = true,
                deviceId = current.deviceId?.takeIf { it.isNotBlank() } ?: placeholder,
                rpId = current.rpId?.takeIf { it.isNotBlank() } ?: placeholder
            )
        } else {
            EndpointInfoSnapshot(
                endpoint = placeholder,
                isPaired = false,
                deviceId = placeholder,
                rpId = placeholder
            )
        }
    }

    fun formatProfileMetaValues(profile: EndpointProfile, noneLabel: String = "none"): Pair<String, String> =
        maskIdentifier(profile.keyId, noneLabel = noneLabel) to
            (profile.deviceId?.takeIf { it.isNotBlank() } ?: noneLabel)

    /**
     * Actions shown on the single-endpoint card in Settings (#294 / #317 ruling):
     * Re-pair is always available; Unpair is shown when paired; the ▽ expander next
     * to Unpair exposes the single local-delete entry point (no legacy Use switcher).
     */
    data class SingleEndpointActions(
        val repairEnabled: Boolean,
        val showUnpair: Boolean,
        val unpairEnabled: Boolean,
        val showLocalDeleteExpander: Boolean,
        val localDeleteEnabled: Boolean
    )

    fun singleEndpointActions(profile: EndpointProfile): SingleEndpointActions {
        val unpairing = isUnpairing(profile.endpoint)
        return SingleEndpointActions(
            repairEnabled = !unpairing,
            showUnpair = profile.isPaired,
            unpairEnabled = profile.isPaired && !unpairing,
            showLocalDeleteExpander = true,
            localDeleteEnabled = !unpairing
        )
    }

    fun isUnpairing(endpoint: String): Boolean = endpoint in unpairingEndpoints

    fun canSelect(endpoint: String): Boolean =
        endpoint != activeEndpoint && !isUnpairing(endpoint)

    fun splitMenuItems(endpoint: String): List<ProfileSplitMenuItem> {
        val unpairing = isUnpairing(endpoint)
        return listOf(
            ProfileSplitMenuItem(ProfileMenuAction.UNPAIR, enabled = !unpairing),
            ProfileSplitMenuItem(ProfileMenuAction.DETAILS, enabled = true),
            ProfileSplitMenuItem(ProfileMenuAction.DELETE, enabled = !unpairing)
        )
    }

    fun errorFor(endpoint: String): String? = unpairErrorsByEndpoint[endpoint]

    fun withUnpairStarted(endpoint: String): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints + endpoint,
            unpairErrorsByEndpoint = unpairErrorsByEndpoint - endpoint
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
            unpairErrorsByEndpoint = unpairErrorsByEndpoint - unpairedEndpoint
        )

    fun withUnpairFailed(
        endpoint: String,
        message: String
    ): SettingsProfileUiState =
        copy(
            unpairingEndpoints = unpairingEndpoints - endpoint,
            unpairErrorsByEndpoint = unpairErrorsByEndpoint + (endpoint to message)
        )

    fun formatKeyDiagnostics(context: Context? = null): String {
        if (context == null) {
            return if (keyInfo != null) {
                "Key ID: ${maskIdentifier(keyInfo.keyId)}\nSource: ${keyInfo.keySource.displayLabel}\n" +
                    "Hardware backed: ${keyInfo.insideSecureHardware}\nSecurity level: ${keyInfo.securityLevelLabel}"
            } else {
                "No hardware device key enrolled yet."
            }
        }
        val noneLabel = context.getString(R.string.settings_meta_none)
        return if (keyInfo != null) {
            context.getString(
                R.string.settings_keystore_info,
                maskIdentifier(keyInfo.keyId, noneLabel = noneLabel),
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

    @get:Synchronized
    val inFlightEndpoints: Set<String>
        get() = _inFlightEndpoints.toSet()

    @get:Synchronized
    val errorsByEndpoint: Map<String, String>
        get() = _errorsByEndpoint.toMap()

    @Synchronized
    fun isUnpairing(endpoint: String): Boolean = endpoint in _inFlightEndpoints

    @Synchronized
    fun tryStart(endpoint: String): Boolean {
        if (!_inFlightEndpoints.add(endpoint)) return false
        _errorsByEndpoint.remove(endpoint)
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
    }

    @Synchronized
    fun recordFailure(endpoint: String, message: String) {
        _inFlightEndpoints.remove(endpoint)
        _errorsByEndpoint[endpoint] = message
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

        fun formatLocalDeleteFailureMessage(error: Throwable): String =
            "Failed to delete local device key (${error.message}). Local profile kept; please retry."
    }

    val inFlightEndpoints: Set<String>
        get() = registry.inFlightEndpoints

    val errorsByEndpoint: Map<String, String>
        get() = registry.errorsByEndpoint

    fun isUnpairing(endpoint: String): Boolean = registry.isUnpairing(endpoint)

    fun tryStart(endpoint: String): Boolean = registry.tryStart(endpoint)

    fun recordSuccess(endpoint: String) = registry.recordSuccess(endpoint)

    fun recordFailure(endpoint: String, message: String) =
        registry.recordFailure(endpoint, message)

    fun buildState(
        profiles: List<EndpointProfile>,
        activeEndpoint: String?,
        keyInfo: DeviceKeyInfo?
    ): SettingsProfileUiState = SettingsProfileUiState(
        profiles = profiles,
        activeEndpoint = activeEndpoint,
        keyInfo = keyInfo,
        unpairingEndpoints = registry.inFlightEndpoints,
        unpairErrorsByEndpoint = registry.errorsByEndpoint
    )

    private suspend fun executeGuarded(
        endpoint: String,
        isDemoMode: Boolean,
        runAction: suspend () -> UnpairResult,
        formatError: (Throwable) -> String,
        onStarted: () -> Unit,
        onFinished: (UnpairResult, String?) -> Unit,
        onDemoBlocked: (String) -> Unit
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
            val result = runAction()
            val errorMessage = when (result) {
                is UnpairResult.Success -> {
                    recordSuccess(endpoint)
                    null
                }
                is UnpairResult.Failed -> {
                    val msg = formatError(result.error)
                    recordFailure(endpoint, msg)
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
    ): Boolean = executeGuarded(
        endpoint = endpoint,
        isDemoMode = isDemoMode,
        runAction = runUnpair,
        formatError = ::formatFailureMessage,
        onStarted = onStarted,
        onFinished = onFinished,
        onDemoBlocked = onDemoBlocked
    )

    /**
     * Guards and executes a user-confirmed local-only profile removal (#317).
     */
    suspend fun removeLocalOnly(
        endpoint: String,
        isDemoMode: Boolean,
        runRemoveLocal: suspend () -> UnpairResult,
        onStarted: () -> Unit = {},
        onFinished: (UnpairResult, String?) -> Unit = { _, _ -> },
        onDemoBlocked: (String) -> Unit = {}
    ): Boolean = executeGuarded(
        endpoint = endpoint,
        isDemoMode = isDemoMode,
        runAction = runRemoveLocal,
        formatError = ::formatLocalDeleteFailureMessage,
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
    val ignoreGreenNotifications: Boolean get() = status?.ignoreGreenNotifications == true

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
 * Immutable UI snapshot for the Action Tier Overrides section of [SettingsDialog] (`#460`).
 * Pure Kotlin so JVM unit tests can verify downgrade detection and state transitions.
 */
data class TierOverridesUiState(
    val response: TierOverridesResponse? = null,
    val isLoading: Boolean = false,
    val updatingCategory: String? = null,
    val errorMessage: String? = null
) {
    val categories: List<TierOverrideEntry>
        get() = response?.categories ?: emptyList()

    fun currentTierFor(category: String): TierOverrideLevel? =
        response?.categories?.firstOrNull { it.category == category }?.effectiveTier
            ?: response?.effective?.get(category)

    fun seededDefaultFor(category: String): TierOverrideLevel? =
        response?.categories?.firstOrNull { it.category == category }?.seededDefault
            ?: response?.seededDefaults?.get(category)

    fun isDowngrade(category: String, targetTier: TierOverrideLevel): Boolean {
        val current = currentTierFor(category) ?: return false
        return current.isDowngradeTo(targetTier)
    }

    fun isResetDowngrade(category: String): Boolean {
        val current = currentTierFor(category) ?: return false
        val seeded = seededDefaultFor(category) ?: return false
        return current.isDowngradeTo(seeded)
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
        fun onAppThemeChanged(theme: AppTheme) {}
        fun onAppearanceModeChanged(mode: AppearanceMode) {}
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
        fun onSetIgnoreGreenNotifications(enabled: Boolean) {}
        fun onRefreshTierOverrides() {}
        fun onUpdateTierOverride(
            category: String,
            targetTier: TierOverrideLevel,
            resetToDefault: Boolean
        ) {}
    }

    /**
     * Live handle allowing async operations (such as unpair) to refresh the open
     * Settings dialog immediately without requiring close/reopen.
     */
    class Handle internal constructor(
        private val renderProfileState: (SettingsProfileUiState) -> Unit,
        private val renderAutopilotState: (AutopilotUiState) -> Unit,
        private val renderTierOverridesState: (TierOverridesUiState) -> Unit,
        private val applyThemeAction: () -> Unit,
        private val isShowingProvider: () -> Boolean,
        private val dismissAction: () -> Unit,
        initialState: SettingsProfileUiState,
        initialAutopilotState: AutopilotUiState,
        initialTierOverridesState: TierOverridesUiState
    ) {
        var state: SettingsProfileUiState = initialState
            private set

        var autopilotState: AutopilotUiState = initialAutopilotState
            private set

        var tierOverridesState: TierOverridesUiState = initialTierOverridesState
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

        fun updateTierOverridesState(next: TierOverridesUiState) {
            tierOverridesState = next
            if (isShowingProvider()) {
                renderTierOverridesState(next)
            }
        }

        fun refreshTheme() {
            if (isShowingProvider()) {
                applyThemeAction()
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
        initialAutopilotState: AutopilotUiState = AutopilotUiState(),
        initialTierOverridesState: TierOverridesUiState = TierOverridesUiState(),
        onDismiss: (Handle) -> Unit = {}
    ): Handle {
        val lctx = AppLocalizer.contextFor(context, store.appLanguage)
        val density = context.resources.displayMetrics.density
        val pad = (16 * density).toInt()
        val gap = (12 * density).toInt()
        val smallGap = (8 * density).toInt()

        var currentAppTheme = store.appTheme
        var currentAppearance = store.appearanceMode
        var currentIsDark = currentAppearance.isDark(AppearanceMode.isSystemDark(context))
        var currentPalette = currentAppTheme.palette(currentIsDark)

        val sectionTitleViews = mutableListOf<TextView>()
        val primaryTextViews = mutableListOf<TextView>()
        val secondaryTextViews = mutableListOf<TextView>()
        val themedButtons = mutableListOf<Button>()
        val themeChipViews = mutableMapOf<AppTheme, TextView>()
        val appearanceChipViews = mutableMapOf<AppearanceMode, TextView>()

        val root = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(currentPalette.surfaceBackground)
            setPadding(pad, pad, pad, pad)
        }

        // Read-only current endpoint info card mirroring the iOS endpoint section (#360).
        // Palette colors are dark-surface inspired-by tones (not exact SentinelShellPalette values).
        // Version row is an Android-only addition per owner direction.
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_current_endpoint), currentPalette).also { sectionTitleViews.add(it) })
        val infoCard = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            background = roundedCardBackground(density)
            setPadding(
                (12 * density).toInt(),
                (10 * density).toInt(),
                (12 * density).toInt(),
                (10 * density).toInt()
            )
        }
        val infoEndpointValue = infoValueView(context, monospace = true)
        val infoStatusValue = infoValueView(context, monospace = false)
        val infoDeviceIdValue = infoValueView(context, monospace = true)
        val infoRpIdValue = infoValueView(context, monospace = true)
        val infoPushStatusValue = infoValueView(context, monospace = false)
        val infoPlaceholderInitial = lctx.getString(R.string.settings_value_placeholder)
        val infoVersionValue = infoValueView(context, monospace = true).apply {
            text = formatAppVersion(
                versionName = BuildConfig.VERSION_NAME,
                versionCode = BuildConfig.VERSION_CODE,
                placeholder = infoPlaceholderInitial
            )
        }
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_endpoint), infoEndpointValue))
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_pairing_status), infoStatusValue))
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_device_id), infoDeviceIdValue))
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_rp_id), infoRpIdValue))
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_push_status), infoPushStatusValue))
        infoCard.addView(infoRow(context, density, lctx.getString(R.string.settings_label_version), infoVersionValue))
        root.addView(infoCard)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_language), currentPalette).also { sectionTitleViews.add(it) })
        val languageGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = AppLanguage.entries,
            initialSelection = store.appLanguage,
            labelOf = { it.displayName },
            palette = currentPalette,
            primaryTextViews = primaryTextViews
        ) { lang ->
            if (store.appLanguage != lang) {
                store.appLanguage = lang
                listener.onLanguageChanged(lang)
            }
        }
        root.addView(languageGroup)
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_language_hint)
            textSize = 11f
            setTextColor(currentPalette.textSecondary)
            setPadding(0, 2, 0, 4)
            secondaryTextViews.add(this)
        })

        root.addView(spacer(context, gap))
        // --- Appearance & 6-Theme Palette Picker (#307) ---
        root.addView(sectionTitle(context, "外觀與主題", currentPalette).also { sectionTitleViews.add(it) })
        root.addView(TextView(context).apply {
            text = "主題配色"
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            setPadding(0, 0, 0, (6 * density).toInt())
            secondaryTextViews.add(this)
        })

        // 2×3 rounded chip button grid (no color dots)
        val themeGrid = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        val allThemes = AppTheme.entries
        for (rowIdx in 0 until 2) {
            val row = LinearLayout(context).apply {
                orientation = LinearLayout.HORIZONTAL
                layoutParams = LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    if (rowIdx > 0) topMargin = smallGap
                }
            }
            for (colIdx in 0 until 3) {
                val theme = allThemes[rowIdx * 3 + colIdx]
                val chip = TextView(context).apply {
                    text = theme.displayName
                    textSize = 13f
                    gravity = Gravity.CENTER
                    setPadding((8 * density).toInt(), (10 * density).toInt(), (8 * density).toInt(), (10 * density).toInt())
                    isClickable = true
                    isFocusable = true
                    contentDescription = "主題 ${theme.displayName}"
                    layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                        if (colIdx > 0) marginStart = smallGap
                    }
                }
                themeChipViews[theme] = chip
                row.addView(chip)
            }
            themeGrid.addView(row)
        }
        root.addView(themeGrid)

        root.addView(TextView(context).apply {
            text = "明暗模式"
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            setPadding(0, (10 * density).toInt(), 0, (6 * density).toInt())
            secondaryTextViews.add(this)
        })

        // 3-way appearance toggle: 跟隨系統 (default) / 淺色 / 深色
        val appearanceRow = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        AppearanceMode.entries.forEachIndexed { idx, mode ->
            val chip = TextView(context).apply {
                text = mode.displayName
                textSize = 12.5f
                gravity = Gravity.CENTER
                setPadding((6 * density).toInt(), (9 * density).toInt(), (6 * density).toInt(), (9 * density).toInt())
                isClickable = true
                isFocusable = true
                contentDescription = "外觀 ${mode.displayName}"
                layoutParams = LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f).apply {
                    if (idx > 0) marginStart = (6 * density).toInt()
                }
            }
            appearanceChipViews[mode] = chip
            appearanceRow.addView(chip)
        }
        root.addView(appearanceRow)

        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_display_style_label)
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            setPadding(0, (10 * density).toInt(), 0, (4 * density).toInt())
            secondaryTextViews.add(this)
        })
        val themeGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = ThemeID.entries,
            initialSelection = store.themeId,
            labelOf = { AppLocalizer.themeLabel(lctx, it) },
            palette = currentPalette,
            primaryTextViews = primaryTextViews
        ) { theme ->
            store.themeId = theme
            listener.onThemeChanged(theme)
        }
        root.addView(themeGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_demo), currentPalette).also { sectionTitleViews.add(it) })
        val rateLabel = TextView(context).apply {
            val r = store.demoRatePerHour
            text = lctx.getString(
                R.string.settings_demo_rate,
                r,
                DemoEventGenerator.avgMinutesPerRequest(r)
            )
            textSize = 12f
            setTextColor(currentPalette.textPrimary)
            setPadding(0, 6, 0, 2)
            primaryTextViews.add(this)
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
            setTextColor(currentPalette.textPrimary)
            isChecked = store.demoModeEnabled
            setOnCheckedChangeListener { _, checked ->
                demoController.onToggleChanged(checked)
            }
            primaryTextViews.add(this)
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
        demoControlsContainer.addView(modernActionButton(
            context = context,
            label = lctx.getString(R.string.action_reset_demo),
            primary = false,
            density = density
        ) { listener.onResetDemo() }.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = (6 * density).toInt() }
            themedButtons.add(this)
        })
        root.addView(demoControlsContainer)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_biometric), currentPalette).also { sectionTitleViews.add(it) })
        val bioGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = BiometricPolicy.entries,
            initialSelection = store.biometricPolicy,
            labelOf = { "${AppLocalizer.biometricName(lctx, it)}\n${AppLocalizer.biometricDescription(lctx, it)}" },
            palette = currentPalette,
            primaryTextViews = primaryTextViews,
            textSizeSp = 12f
        ) { policy ->
            store.biometricPolicy = policy
            listener.onBiometricPolicyChanged(policy)

        }
        root.addView(bioGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_swipe), currentPalette).also { sectionTitleViews.add(it) })
        val swipeSwitch = Switch(context).apply {
            text = lctx.getString(R.string.settings_swipe_swap)
            setTextColor(currentPalette.textPrimary)
            isChecked = store.swapSwipeDirection
            setOnCheckedChangeListener { _, checked ->
                store.swapSwipeDirection = checked
                listener.onSwapSwipeChanged(checked)
            }
            primaryTextViews.add(this)
        }
        root.addView(swipeSwitch)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_app_icon), currentPalette).also { sectionTitleViews.add(it) })
        val iconGroup = buildSingleChoiceRadioGroup(
            context = context,
            options = AppIconChoice.entries,
            initialSelection = store.appIconChoice,
            labelOf = { AppLocalizer.appIconName(lctx, it) },
            palette = currentPalette,
            primaryTextViews = primaryTextViews
        ) { choice ->
            store.appIconChoice = choice
            listener.onAppIconChanged(choice)

        }
        root.addView(iconGroup)

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_endpoints), currentPalette).also { sectionTitleViews.add(it) })
        val profilesContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(profilesContainer)

        val endpointInput = EditText(context).apply {
            hint = lctx.getString(R.string.settings_endpoint_hint)
            setTextColor(currentPalette.textPrimary)
            setHintTextColor(currentPalette.textMuted)
        }
        val endpointFormContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
            addView(endpointInput)
        }
        val toggleEndpointFormButton = Button(context).apply {
            text = "變更 Endpoint"
            setOnClickListener {
                endpointFormContainer.visibility = View.VISIBLE
                visibility = View.GONE
            }
        }
        root.addView(toggleEndpointFormButton)
        root.addView(endpointFormContainer)

        val scroll = ScrollView(context).apply {
            setBackgroundColor(currentPalette.surfaceBackground)
            addView(root)
        }
        val dialog = AlertDialog.Builder(context)
            .setTitle(lctx.getString(R.string.settings_title))
            .setView(scroll)
            .setPositiveButton(lctx.getString(R.string.action_close), null)
            .create()

        val pairButton = modernActionButton(
            context = context,
            label = lctx.getString(R.string.action_pair_endpoint),
            primary = true,
            density = density
        ) {
            val url = endpointInput.text.toString().trim()
            if (url.isNotEmpty()) {
                dialog.dismiss()
                listener.onPairEndpoint(url)
            }
        }.apply {
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { topMargin = (8 * density).toInt() }
            themedButtons.add(this)
        }
        endpointFormContainer.addView(pairButton)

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

        val hasSavedEndpoint = store.listProfiles().isNotEmpty()
        endpointFormContainer.visibility = if (hasSavedEndpoint) View.GONE else View.VISIBLE
        toggleEndpointFormButton.visibility = if (hasSavedEndpoint) View.VISIBLE else View.GONE

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_autopilot), currentPalette).also { sectionTitleViews.add(it) })
        val autopilotModeText = TextView(context).apply {
            textSize = 13f
            setTextColor(currentPalette.textPrimary)
            primaryTextViews.add(this)
        }
        root.addView(autopilotModeText)
        val autopilotScopeText = TextView(context).apply {
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
            setPadding(0, 4, 0, 6)
        }
        root.addView(autopilotScopeText)
        val autopilotErrorText = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor(SemanticColors.errorTextHex(currentIsDark)))
            visibility = View.GONE
        }
        root.addView(autopilotErrorText)
        val autopilotActions = LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.CENTER_VERTICAL
            setPadding(0, (4 * density).toInt(), 0, (4 * density).toInt())
        }
        val autopilotToggleBtn = modernActionButton(
            context = context,
            label = lctx.getString(R.string.settings_autopilot_switch_to_green),
            primary = false,
            density = density
        ) {
            val target = if (autopilotModeText.tag == AutopilotMode.GREEN) {
                AutopilotMode.OFF
            } else {
                AutopilotMode.GREEN
            }
            listener.onToggleAutopilot(target)
        }
        themedButtons.add(autopilotToggleBtn)
        val autopilotRefreshBtn = modernActionButton(
            context = context,
            label = lctx.getString(R.string.settings_autopilot_refresh),
            primary = false,
            density = density
        ) { listener.onRefreshAutopilot() }
        themedButtons.add(autopilotRefreshBtn)
        autopilotActions.addView(
            autopilotToggleBtn,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply { marginEnd = (8 * density).toInt() }
        )
        autopilotActions.addView(
            autopilotRefreshBtn,
            LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        )
        root.addView(autopilotActions)
        var bindingIgnoreGreenSwitch = false
        val ignoreGreenSwitch = Switch(context).apply {
            text = lctx.getString(R.string.settings_autopilot_ignore_green_title)
            textSize = 13f
            setTextColor(currentPalette.textPrimary)
            primaryTextViews.add(this)
            setPadding(0, (6 * density).toInt(), 0, (2 * density).toInt())
            setOnCheckedChangeListener { _, isChecked ->
                if (!bindingIgnoreGreenSwitch) {
                    listener.onSetIgnoreGreenNotifications(isChecked)
                }
            }
        }
        root.addView(ignoreGreenSwitch)
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_autopilot_ignore_green_hint)
            textSize = 11f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
            setPadding(0, 0, 0, (4 * density).toInt())
        })
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_autopilot_note)
            textSize = 11f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
            setPadding(0, 2, 0, 4)
        })

        val renderAutopilotState: (AutopilotUiState) -> Unit = { ap ->
            autopilotModeText.text = ap.formatModeLine(lctx::getString)
            autopilotModeText.tag = ap.status?.mode
            autopilotScopeText.text = ap.formatScopeSummary()
            autopilotToggleBtn.text = when {
                ap.isUpdating -> lctx.getString(R.string.settings_autopilot_updating)
                ap.isGreen -> lctx.getString(R.string.settings_autopilot_switch_to_off)
                else -> lctx.getString(R.string.settings_autopilot_switch_to_green)
            }
            val toggleEnabled = !store.demoModeEnabled &&
                ap.status != null &&
                !ap.isLoading &&
                !ap.isUpdating
            val refreshEnabled = !store.demoModeEnabled && !ap.isLoading && !ap.isUpdating
            val ignoreGreenEnabled = toggleEnabled && ap.isGreen
            autopilotToggleBtn.isEnabled = toggleEnabled
            autopilotToggleBtn.alpha = if (toggleEnabled) 1.0f else 0.45f
            autopilotRefreshBtn.isEnabled = refreshEnabled
            autopilotRefreshBtn.alpha = if (refreshEnabled) 1.0f else 0.45f
            bindingIgnoreGreenSwitch = true
            ignoreGreenSwitch.isChecked = ap.ignoreGreenNotifications
            bindingIgnoreGreenSwitch = false
            ignoreGreenSwitch.isEnabled = ignoreGreenEnabled
            ignoreGreenSwitch.alpha = if (ignoreGreenEnabled) 1.0f else 0.45f
            if (!ap.errorMessage.isNullOrBlank()) {
                autopilotErrorText.text = ap.errorMessage
                autopilotErrorText.visibility = View.VISIBLE
            } else {
                autopilotErrorText.visibility = View.GONE
            }
        }

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_tier_overrides), currentPalette).also { sectionTitleViews.add(it) })
        root.addView(TextView(context).apply {
            text = lctx.getString(R.string.settings_tier_overrides_hint)
            textSize = 11f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
            setPadding(0, 0, 0, (6 * density).toInt())
        })
        val tierOverridesStatusText = TextView(context).apply {
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
            setPadding(0, 2, 0, 4)
        }
        root.addView(tierOverridesStatusText)
        val tierOverridesErrorText = TextView(context).apply {
            textSize = 12f
            setTextColor(Color.parseColor(SemanticColors.errorTextHex(currentIsDark)))
            visibility = View.GONE
            setPadding(0, 2, 0, 4)
        }
        root.addView(tierOverridesErrorText)
        val tierOverridesListContainer = LinearLayout(context).apply {
            orientation = LinearLayout.VERTICAL
        }
        root.addView(tierOverridesListContainer)
        val tierOverridesRefreshBtn = modernActionButton(
            context = context,
            label = lctx.getString(R.string.settings_tier_overrides_refresh),
            primary = false,
            density = density
        ) { listener.onRefreshTierOverrides() }
        themedButtons.add(tierOverridesRefreshBtn)
        root.addView(tierOverridesRefreshBtn, LinearLayout.LayoutParams(
            LinearLayout.LayoutParams.WRAP_CONTENT,
            LinearLayout.LayoutParams.WRAP_CONTENT
        ).apply { topMargin = (6 * density).toInt() })

        val renderTierOverridesState: (TierOverridesUiState) -> Unit = { toState ->
            tierOverridesListContainer.removeAllViews()
            if (!toState.errorMessage.isNullOrBlank()) {
                tierOverridesErrorText.text = toState.errorMessage
                tierOverridesErrorText.visibility = View.VISIBLE
            } else {
                tierOverridesErrorText.visibility = View.GONE
            }
            val resp = toState.response
            if (resp == null) {
                tierOverridesStatusText.visibility = View.VISIBLE
                tierOverridesStatusText.text = if (toState.isLoading) {
                    lctx.getString(R.string.settings_tier_overrides_loading)
                } else {
                    lctx.getString(R.string.settings_tier_overrides_unavailable)
                }
            } else {
                tierOverridesStatusText.visibility = View.GONE
                val busy = toState.updatingCategory != null || toState.isLoading || store.demoModeEnabled
                resp.categories.forEach { entry ->
                    val row = LinearLayout(context).apply {
                        orientation = LinearLayout.VERTICAL
                        setPadding(0, (4 * density).toInt(), 0, (6 * density).toInt())
                    }
                    val defaultNote = lctx.getString(
                        R.string.settings_tier_overrides_default_prefix,
                        entry.seededDefault.displayLabel
                    )
                    val overriddenSuffix = if (entry.overridden) {
                        " · " + lctx.getString(R.string.settings_tier_overrides_overridden_badge)
                    } else {
                        ""
                    }
                    row.addView(TextView(context).apply {
                        text = "${entry.category}  ($defaultNote$overriddenSuffix)"
                        textSize = 12.5f
                        setTextColor(currentPalette.textPrimary)
                    })
                    val pickerRow = LinearLayout(context).apply {
                        orientation = LinearLayout.HORIZONTAL
                        setPadding(0, (4 * density).toInt(), 0, 0)
                    }
                    TierOverrideLevel.values().forEach { lvl ->
                        val selected = entry.effectiveTier == lvl
                        val btn = modernActionButton(
                            context = context,
                            label = lvl.displayLabel,
                            primary = selected,
                            density = density
                        ) {
                            if (!selected) {
                                listener.onUpdateTierOverride(entry.category, lvl, false)
                            }
                        }
                        btn.isEnabled = !busy
                        btn.alpha = if (!busy) 1.0f else 0.45f
                        pickerRow.addView(btn, LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = (6 * density).toInt() })
                    }
                    if (entry.overridden) {
                        val resetBtn = modernActionButton(
                            context = context,
                            label = lctx.getString(R.string.settings_tier_overrides_reset),
                            primary = false,
                            density = density
                        ) {
                            listener.onUpdateTierOverride(entry.category, entry.seededDefault, true)
                        }
                        resetBtn.isEnabled = !busy
                        resetBtn.alpha = if (!busy) 1.0f else 0.45f
                        pickerRow.addView(resetBtn)
                    }
                    row.addView(pickerRow)
                    tierOverridesListContainer.addView(row)
                }
            }
            val refreshEnabled = !store.demoModeEnabled && !toState.isLoading && toState.updatingCategory == null
            tierOverridesRefreshBtn.isEnabled = refreshEnabled
            tierOverridesRefreshBtn.alpha = if (refreshEnabled) 1.0f else 0.45f
        }

        root.addView(spacer(context, gap))
        root.addView(sectionTitle(context, lctx.getString(R.string.settings_section_keystore), currentPalette).also { sectionTitleViews.add(it) })

        val diagView = TextView(context).apply {
            textSize = 12f
            setTextColor(currentPalette.textSecondary)
            secondaryTextViews.add(this)
        }
        root.addView(diagView)

        val initialState = SettingsProfileUiState(
            profiles = store.listProfiles(),
            activeEndpoint = store.activeEndpoint,
            keyInfo = keyInfo,
            unpairingEndpoints = initialUnpairingEndpoints,
            unpairErrorsByEndpoint = initialUnpairErrors
        )
        lateinit var handle: Handle

        val demoUnpairMessage = lctx.getString(R.string.toast_demo_unpair_blocked)
        val infoPlaceholder = lctx.getString(R.string.settings_value_placeholder)
        val renderProfileState: (SettingsProfileUiState) -> Unit = { state ->
            val info = state.endpointInfoSnapshot(placeholder = infoPlaceholder)
            infoEndpointValue.text = info.endpoint
            infoStatusValue.text = if (info.isPaired) {
                lctx.getString(R.string.settings_status_paired)
            } else {
                lctx.getString(R.string.settings_status_unpaired)
            }
            infoStatusValue.setTextColor(
                if (info.isPaired) Color.parseColor("#4ADE80") else Color.parseColor("#9CA3AF")
            )
            infoDeviceIdValue.text = info.deviceId
            infoRpIdValue.text = info.rpId
            val activeProf = state.currentEndpointProfile
            val pushStatus = com.ttmuse.sentinel.push.FcmRegistration.pushStatus(
                firebaseConfigured = com.ttmuse.sentinel.push.FcmRegistration.isFirebaseConfigured(context),
                endpoint = activeProf?.endpoint,
                deviceId = activeProf?.deviceId
            )
            when (pushStatus) {
                com.ttmuse.sentinel.push.FcmPushStatus.MISSING_FIREBASE_CONFIG -> {
                    infoPushStatusValue.text = lctx.getString(R.string.settings_push_missing_config)
                    infoPushStatusValue.setTextColor(Color.parseColor("#F59E0B"))
                }
                com.ttmuse.sentinel.push.FcmPushStatus.CONFIGURED_SYNCED -> {
                    infoPushStatusValue.text = lctx.getString(R.string.settings_push_active)
                    infoPushStatusValue.setTextColor(Color.parseColor("#4ADE80"))
                }
                com.ttmuse.sentinel.push.FcmPushStatus.CONFIGURED_PENDING -> {
                    infoPushStatusValue.text = lctx.getString(R.string.settings_push_pending)
                    infoPushStatusValue.setTextColor(Color.parseColor("#9CA3AF"))
                }
            }

            profilesContainer.removeAllViews()
            val current = state.currentEndpointProfile
            if (current == null) {
                profilesContainer.addView(TextView(context).apply {
                    text = lctx.getString(R.string.settings_no_endpoints)
                    textSize = 12f
                    setTextColor(currentPalette.textSecondary)
                })
                endpointFormContainer.visibility = View.VISIBLE
                toggleEndpointFormButton.visibility = View.GONE
            } else {
                val p = current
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
                val card = LinearLayout(context).apply {
                    orientation = LinearLayout.VERTICAL
                    background = roundedCardBackground(density)
                    setPadding(
                        (12 * density).toInt(),
                        (10 * density).toInt(),
                        (12 * density).toInt(),
                        (10 * density).toInt()
                    )
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.MATCH_PARENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { bottomMargin = (8 * density).toInt() }
                }
                card.addView(TextView(context).apply {
                    text = "${p.endpoint}$activeMark"
                    textSize = 13f
                    typeface = Typeface.DEFAULT_BOLD
                    setTextColor(Color.parseColor("#F3F4F6"))
                })
                card.addView(TextView(context).apply {
                    text = if (p.isPaired) {
                        val (maskedKey, visibleDeviceId) = state.formatProfileMetaValues(p, noneLabel = noneLabel)
                        lctx.getString(
                            R.string.settings_profile_meta,
                            maskedKey,
                            visibleDeviceId
                        )
                    } else {
                        "unpaired — re-pair required"
                    }
                    textSize = 11.5f
                    typeface = Typeface.MONOSPACE
                    setTextColor(Color.parseColor("#9CA3AF"))
                    setPadding(0, (2 * density).toInt(), 0, (8 * density).toInt())
                })
                val actions = state.singleEndpointActions(p)
                val actionRow = LinearLayout(context).apply {
                    orientation = LinearLayout.HORIZONTAL
                    gravity = Gravity.CENTER_VERTICAL
                }
                actionRow.addView(modernActionButton(
                    context = context,
                    label = "重新配對",
                    primary = true,
                    density = density
                ) {
                    dialog.dismiss()
                    listener.onPairEndpoint(p.endpoint)
                }.apply {
                    isEnabled = actions.repairEnabled
                    layoutParams = LinearLayout.LayoutParams(
                        LinearLayout.LayoutParams.WRAP_CONTENT,
                        LinearLayout.LayoutParams.WRAP_CONTENT
                    ).apply { marginEnd = (8 * density).toInt() }
                })
                if (actions.showUnpair) {
                    val unpairLabel = if (unpairing) {
                        lctx.getString(R.string.action_unpairing)
                    } else {
                        lctx.getString(R.string.action_unpair)
                    }
                    actionRow.addView(modernActionButton(
                        context = context,
                        label = unpairLabel,
                        primary = false,
                        density = density
                    ) {
                        listener.onUnpairProfile(p.endpoint)
                    }.apply {
                        isEnabled = actions.unpairEnabled
                        layoutParams = LinearLayout.LayoutParams(
                            LinearLayout.LayoutParams.WRAP_CONTENT,
                            LinearLayout.LayoutParams.WRAP_CONTENT
                        ).apply { marginEnd = (4 * density).toInt() }
                    })
                }
                if (actions.showLocalDeleteExpander) {
                    actionRow.addView(createLocalDeleteExpanderButton(
                        context = context,
                        density = density,
                        enabled = actions.localDeleteEnabled,
                        contentDescription = lctx.getString(R.string.cd_more_profile_actions)
                    ) { anchor ->
                        PopupMenu(context, anchor).apply {
                            menu.add(
                                0,
                                ProfileMenuAction.DELETE.ordinal,
                                0,
                                lctx.getString(R.string.action_delete)
                            ).isEnabled = actions.localDeleteEnabled
                            setOnMenuItemClickListener { menuItem ->
                                if (menuItem.itemId == ProfileMenuAction.DELETE.ordinal) {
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
                                } else {
                                    false
                                }
                            }
                            show()
                        }
                    })
                }
                card.addView(actionRow)
                if (!rowError.isNullOrBlank()) {
                    card.addView(TextView(context).apply {
                        text = rowError
                        textSize = 12f
                        setTextColor(Color.parseColor(SemanticColors.errorTextHex(currentIsDark)))
                        setPadding(0, (6 * density).toInt(), 0, 0)
                    })
                }
                profilesContainer.addView(card)
            }
            diagView.text = state.formatKeyDiagnostics(lctx)
        }

        val applyThemeChrome: () -> Unit = {
            currentIsDark = currentAppearance.isDark(AppearanceMode.isSystemDark(context))
            currentPalette = currentAppTheme.palette(currentIsDark)
            root.setBackgroundColor(currentPalette.surfaceBackground)
            scroll.setBackgroundColor(currentPalette.surfaceBackground)
            sectionTitleViews.forEach { it.setTextColor(currentPalette.titleText) }
            primaryTextViews.forEach { it.setTextColor(currentPalette.textPrimary) }
            secondaryTextViews.forEach { it.setTextColor(currentPalette.textSecondary) }
            endpointInput.setTextColor(currentPalette.textPrimary)
            endpointInput.setHintTextColor(currentPalette.textMuted)
            val strokePx = (1 * density).toInt().coerceAtLeast(1)
            val selectedStrokePx = (1.5f * density).toInt().coerceAtLeast(1)
            themedButtons.forEach { button ->
                button.setTextColor(currentPalette.primary)
                button.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 10f * density
                    setColor(currentPalette.selectedSurface)
                    setStroke(strokePx, currentPalette.surfaceBorder)
                }
            }
            themeChipViews.forEach { (theme, chip) ->
                val selected = theme == currentAppTheme
                chip.setTextColor(if (selected) currentPalette.onPrimary else currentPalette.textPrimary)
                chip.typeface = if (selected) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                chip.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 10f * density
                    setColor(if (selected) currentPalette.primary else currentPalette.appBackground)
                    setStroke(
                        if (selected) selectedStrokePx else strokePx,
                        if (selected) currentPalette.primary else currentPalette.surfaceBorder
                    )
                }
            }
            appearanceChipViews.forEach { (mode, chip) ->
                val selected = mode == currentAppearance
                chip.setTextColor(if (selected) currentPalette.onPrimary else currentPalette.textPrimary)
                chip.typeface = if (selected) Typeface.DEFAULT_BOLD else Typeface.DEFAULT
                chip.background = GradientDrawable().apply {
                    shape = GradientDrawable.RECTANGLE
                    cornerRadius = 10f * density
                    setColor(if (selected) currentPalette.primary else currentPalette.appBackground)
                    setStroke(
                        if (selected) selectedStrokePx else strokePx,
                        if (selected) currentPalette.primary else currentPalette.surfaceBorder
                    )
                }
            }
            dialog.window?.let { win ->
                win.setBackgroundDrawable(ColorDrawable(currentPalette.surfaceBackground))
                WindowInsetsControllerCompat(win, win.decorView).apply {
                    isAppearanceLightStatusBars = !currentIsDark
                    isAppearanceLightNavigationBars = !currentIsDark
                }
            }
            dialog.getButton(AlertDialog.BUTTON_POSITIVE)?.setTextColor(currentPalette.primary)
            val titleView = dialog.findViewById<TextView>(androidx.appcompat.R.id.alertTitle)
                ?: dialog.findViewById<TextView>(android.R.id.title)
            titleView?.setTextColor(currentPalette.textPrimary)
            renderProfileState(handle.state)
        }

        themeChipViews.forEach { (theme, chip) ->
            chip.setOnClickListener {
                currentAppTheme = theme
                store.appTheme = theme
                applyThemeChrome()
                listener.onAppThemeChanged(theme)
            }
        }
        appearanceChipViews.forEach { (mode, chip) ->
            chip.setOnClickListener {
                currentAppearance = mode
                store.appearanceMode = mode
                applyThemeChrome()
                listener.onAppearanceModeChanged(mode)
            }
        }

        handle = Handle(
            renderProfileState = renderProfileState,
            renderAutopilotState = renderAutopilotState,
            renderTierOverridesState = renderTierOverridesState,
            applyThemeAction = applyThemeChrome,
            isShowingProvider = { dialog.isShowing },
            dismissAction = { dialog.dismiss() },
            initialState = initialState,
            initialAutopilotState = initialAutopilotState,
            initialTierOverridesState = initialTierOverridesState
        )
        applyThemeChrome()
        renderAutopilotState(initialAutopilotState)
        renderTierOverridesState(initialTierOverridesState)

        dialog.setOnDismissListener { onDismiss(handle) }
        dialog.show()
        applyThemeChrome()
        dialog.window?.let { win ->
            @Suppress("DEPRECATION")
            win.setSoftInputMode(WindowManager.LayoutParams.SOFT_INPUT_ADJUST_RESIZE)
        }
        ViewCompat.requestApplyInsets(scroll)
        return handle
    }

    private fun <T> buildSingleChoiceRadioGroup(
        context: Context,
        options: List<T>,
        initialSelection: T,
        labelOf: (T) -> String,
        palette: CanonicalPalette,
        primaryTextViews: MutableList<TextView>,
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
                        setTextColor(palette.textPrimary)
                        isChecked = false
                        primaryTextViews.add(this)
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

    private fun infoValueView(context: Context, monospace: Boolean): TextView =
        TextView(context).apply {
            textSize = if (monospace) 11.5f else 12.5f
            if (monospace) {
                typeface = Typeface.MONOSPACE
            }
            setTextColor(Color.parseColor("#F3F4F6"))
            gravity = Gravity.END
            layoutParams = LinearLayout.LayoutParams(
                0,
                LinearLayout.LayoutParams.WRAP_CONTENT,
                1f
            )
        }

    private fun infoRow(
        context: Context,
        density: Float,
        label: String,
        valueView: TextView
    ): LinearLayout =
        LinearLayout(context).apply {
            orientation = LinearLayout.HORIZONTAL
            gravity = Gravity.TOP
            setPadding(0, (3 * density).toInt(), 0, (3 * density).toInt())
            addView(TextView(context).apply {
                text = label
                textSize = 12f
                setTextColor(Color.parseColor("#9CA3AF"))
                setPadding(0, 0, (12 * density).toInt(), 0)
            })
            addView(valueView)
        }

    private fun roundedCardBackground(density: Float): GradientDrawable =
        GradientDrawable().apply {
            shape = GradientDrawable.RECTANGLE
            cornerRadius = 12f * density
            setColor(Color.parseColor("#1E2430"))
            setStroke((1 * density).toInt().coerceAtLeast(1), Color.parseColor("#2E3748"))
        }

    private fun modernActionButton(
        context: Context,
        label: String,
        primary: Boolean,
        density: Float,
        onClick: () -> Unit
    ): Button {
        val radius = 10f * density
        val fillColor = if (primary) Color.parseColor("#2563EB") else Color.parseColor("#262D3B")
        val strokeColor = if (primary) Color.parseColor("#3B82F6") else Color.parseColor("#3B4559")
        val rippleColor = if (primary) Color.parseColor("#40FFFFFF") else Color.parseColor("#3093C5FD")
        val shape = GradientDrawable().apply {
            cornerRadius = radius
            setColor(fillColor)
            setStroke((1 * density).toInt().coerceAtLeast(1), strokeColor)
        }
        return Button(context).apply {
            text = label
            isAllCaps = false
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(if (primary) Color.WHITE else Color.parseColor("#E5E7EB"))
            background = RippleDrawable(ColorStateList.valueOf(rippleColor), shape, shape)
            minHeight = (40 * density).toInt()
            minimumHeight = (40 * density).toInt()
            minWidth = 0
            minimumWidth = 0
            maxLines = 1
            ellipsize = TextUtils.TruncateAt.END
            setPadding(
                (14 * density).toInt(),
                (8 * density).toInt(),
                (14 * density).toInt(),
                (8 * density).toInt()
            )
            stateListAnimator = null
            setOnClickListener { onClick() }
        }
    }

    /**
     * Compact `▽` expander button next to Unpair (#317 ruling): the single local-delete
     * entry point, without resurrecting the legacy `[ Use | ▽ ]` multi-profile split button.
     */
    private fun createLocalDeleteExpanderButton(
        context: Context,
        density: Float,
        enabled: Boolean,
        contentDescription: String,
        onOpenMenu: (View) -> Unit
    ): TextView {
        val heightPx = (38 * density).toInt()
        val radius = 19f * density
        val shape = GradientDrawable().apply {
            this.shape = GradientDrawable.RECTANGLE
            cornerRadius = radius
            setColor(Color.parseColor("#262D3B"))
            setStroke((1 * density).toInt().coerceAtLeast(1), Color.parseColor("#3B4559"))
        }
        val mask = GradientDrawable().apply {
            this.shape = GradientDrawable.RECTANGLE
            cornerRadius = radius
            setColor(Color.WHITE)
        }
        val rippleColor = ColorStateList.valueOf(Color.parseColor("#3093C5FD"))
        return TextView(context).apply {
            text = "▽"
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            gravity = Gravity.CENTER
            setTextColor(Color.parseColor("#E5E7EB"))
            this.contentDescription = contentDescription
            isEnabled = enabled
            isClickable = enabled
            isFocusable = enabled
            alpha = if (enabled) 1.0f else 0.45f
            background = RippleDrawable(rippleColor, shape, mask)
            minWidth = (40 * density).toInt()
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.WRAP_CONTENT,
                heightPx
            )
            if (enabled) {
                setOnClickListener { onOpenMenu(it) }
            }
        }
    }

    private fun sectionTitle(context: Context, title: String, palette: CanonicalPalette): TextView =
        TextView(context).apply {
            text = title
            textSize = 13f
            typeface = Typeface.DEFAULT_BOLD
            setTextColor(palette.titleText)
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
