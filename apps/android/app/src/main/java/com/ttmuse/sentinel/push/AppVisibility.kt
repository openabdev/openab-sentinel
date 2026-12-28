package com.ttmuse.sentinel.push

/**
 * Lightweight process-level visibility tracker updated by MainActivity.onStart/onStop.
 * Uses an owner token so overlapping Activity stop/start transitions cannot falsely
 * mark the app backgrounded or clear the newer Activity's wake-up handler.
 */
object AppVisibility {
    @Volatile
    private var activeOwner: Any? = null

    @Volatile
    var onForegroundWakeup: (() -> Unit)? = null
        private set

    @Volatile
    var isEventVisibleInForeground: ((String) -> Boolean)? = null
        private set

    val isInForeground: Boolean
        get() = activeOwner != null

    @Synchronized
    fun enterForeground(
        owner: Any,
        isEventVisible: ((String) -> Boolean)? = null,
        onWakeup: (() -> Unit)? = null
    ) {
        activeOwner = owner
        onForegroundWakeup = onWakeup
        isEventVisibleInForeground = isEventVisible
    }

    @Synchronized
    fun exitForeground(owner: Any) {
        if (activeOwner === owner) {
            activeOwner = null
            onForegroundWakeup = null
            isEventVisibleInForeground = null
        }
    }

    @Synchronized
    fun reset() {
        activeOwner = null
        onForegroundWakeup = null
        isEventVisibleInForeground = null
    }
}
