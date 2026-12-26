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

    val isInForeground: Boolean
        get() = activeOwner != null

    @Synchronized
    fun enterForeground(owner: Any, onWakeup: (() -> Unit)? = null) {
        activeOwner = owner
        onForegroundWakeup = onWakeup
    }

    @Synchronized
    fun exitForeground(owner: Any) {
        if (activeOwner === owner) {
            activeOwner = null
            onForegroundWakeup = null
        }
    }

    @Synchronized
    fun reset() {
        activeOwner = null
        onForegroundWakeup = null
    }
}
