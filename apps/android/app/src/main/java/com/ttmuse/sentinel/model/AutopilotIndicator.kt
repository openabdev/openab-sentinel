package com.ttmuse.sentinel.model

import android.content.Context
import com.ttmuse.sentinel.R

/**
 * Visual state for the persistent top-bar Autopilot status indicator (#393).
 *
 * Driven strictly by the server-reported [AutopilotStatusResponse] — never by a
 * client-side assumption or cached toggle position.
 */
enum class AutopilotIndicatorState {
    ON_GREEN,
    OFF,
    LOCKED,
    UNAVAILABLE
}

/**
 * Semantic tint bucket for [AutopilotIndicatorState] mapped via [SemanticColors].
 */
enum class AutopilotIndicatorTone {
    GREEN,
    AMBER,
    GREY
}

/**
 * Localized strings required to render [AutopilotIndicatorPresentation] without
 * coupling the formatter to Android [Context] (keeps JVM unit tests pure).
 */
data class AutopilotIndicatorStrings(
    val greenLabel: String,
    val greenWindowFormat: (Long) -> String,
    val offLabel: String,
    val orangeLockedLabel: String,
    val orangeLabel: String,
    val unavailableLabel: String,
    val a11yGreen: String,
    val a11yGreenWindowFormat: (Long) -> String,
    val a11yOff: String,
    val a11yOrangeLocked: String,
    val a11yOrange: String,
    val a11yUnavailable: String
) {
    companion object {
        val DEFAULT_ENGLISH = AutopilotIndicatorStrings(
            greenLabel = "Green",
            greenWindowFormat = { secs -> "Green · $secs s" },
            offLabel = "Autopilot Off",
            orangeLockedLabel = "Orange Locked",
            orangeLabel = "Orange",
            unavailableLabel = "Autopilot —",
            a11yGreen = "Autopilot status: Green",
            a11yGreenWindowFormat = { secs -> "Autopilot status: Green, $secs seconds pending window" },
            a11yOff = "Autopilot status: Off",
            a11yOrangeLocked = "Autopilot status: Orange, locked off",
            a11yOrange = "Autopilot status: Orange",
            a11yUnavailable = "Autopilot status: unavailable"
        )

        fun fromContext(context: Context): AutopilotIndicatorStrings = AutopilotIndicatorStrings(
            greenLabel = context.getString(R.string.autopilot_indicator_green),
            greenWindowFormat = { secs ->
                context.getString(R.string.autopilot_indicator_green_window, secs)
            },
            offLabel = context.getString(R.string.autopilot_indicator_off),
            orangeLockedLabel = context.getString(R.string.autopilot_indicator_orange_locked),
            orangeLabel = context.getString(R.string.autopilot_indicator_orange),
            unavailableLabel = context.getString(R.string.autopilot_indicator_unavailable),
            a11yGreen = context.getString(R.string.autopilot_indicator_a11y_green),
            a11yGreenWindowFormat = { secs ->
                context.getString(R.string.autopilot_indicator_a11y_green_window, secs)
            },
            a11yOff = context.getString(R.string.autopilot_indicator_a11y_off),
            a11yOrangeLocked = context.getString(R.string.autopilot_indicator_a11y_orange_locked),
            a11yOrange = context.getString(R.string.autopilot_indicator_a11y_orange),
            a11yUnavailable = context.getString(R.string.autopilot_indicator_a11y_unavailable)
        )
    }
}

data class AutopilotIndicatorPresentation(
    val state: AutopilotIndicatorState,
    val tone: AutopilotIndicatorTone,
    val isActive: Boolean,
    val mode: AutopilotMode?,
    val pendingWindowSecs: Long?,
    val orangeLocked: Boolean,
    val labelText: String,
    val contentDescription: String
)

object AutopilotIndicatorFormatter {
    fun resolveState(
        status: AutopilotStatusResponse?,
        isPaired: Boolean,
        isDemoMode: Boolean
    ): AutopilotIndicatorState {
        if (isDemoMode || !isPaired || status == null) {
            return AutopilotIndicatorState.UNAVAILABLE
        }
        return when (status.mode) {
            AutopilotMode.GREEN -> AutopilotIndicatorState.ON_GREEN
            AutopilotMode.ORANGE -> AutopilotIndicatorState.LOCKED
            AutopilotMode.OFF -> AutopilotIndicatorState.OFF
        }
    }

    fun present(
        status: AutopilotStatusResponse?,
        isPaired: Boolean,
        isDemoMode: Boolean,
        strings: AutopilotIndicatorStrings = AutopilotIndicatorStrings.DEFAULT_ENGLISH
    ): AutopilotIndicatorPresentation {
        val state = resolveState(status = status, isPaired = isPaired, isDemoMode = isDemoMode)
        return when (state) {
            AutopilotIndicatorState.ON_GREEN -> {
                val secs = status?.pendingWindowSecs?.takeIf { it > 0L }
                val label = if (secs != null) strings.greenWindowFormat(secs) else strings.greenLabel
                val a11y = if (secs != null) strings.a11yGreenWindowFormat(secs) else strings.a11yGreen
                AutopilotIndicatorPresentation(
                    state = state,
                    tone = AutopilotIndicatorTone.GREEN,
                    isActive = true,
                    mode = AutopilotMode.GREEN,
                    pendingWindowSecs = secs,
                    orangeLocked = status?.orangeLocked ?: false,
                    labelText = label,
                    contentDescription = a11y
                )
            }
            AutopilotIndicatorState.OFF -> AutopilotIndicatorPresentation(
                state = state,
                tone = AutopilotIndicatorTone.GREY,
                isActive = false,
                mode = AutopilotMode.OFF,
                pendingWindowSecs = status?.pendingWindowSecs?.takeIf { it > 0L },
                orangeLocked = status?.orangeLocked ?: false,
                labelText = strings.offLabel,
                contentDescription = strings.a11yOff
            )
            AutopilotIndicatorState.LOCKED -> {
                val locked = status?.orangeLocked ?: true
                AutopilotIndicatorPresentation(
                    state = state,
                    tone = AutopilotIndicatorTone.AMBER,
                    isActive = false,
                    mode = AutopilotMode.ORANGE,
                    pendingWindowSecs = status?.pendingWindowSecs?.takeIf { it > 0L },
                    orangeLocked = locked,
                    labelText = if (locked) strings.orangeLockedLabel else strings.orangeLabel,
                    contentDescription = if (locked) strings.a11yOrangeLocked else strings.a11yOrange
                )
            }
            AutopilotIndicatorState.UNAVAILABLE -> AutopilotIndicatorPresentation(
                state = state,
                tone = AutopilotIndicatorTone.GREY,
                isActive = false,
                mode = null,
                pendingWindowSecs = null,
                orangeLocked = false,
                labelText = strings.unavailableLabel,
                contentDescription = strings.a11yUnavailable
            )
        }
    }
}
