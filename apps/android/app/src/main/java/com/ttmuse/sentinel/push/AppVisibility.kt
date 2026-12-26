package com.ttmuse.sentinel.push

/**
 * Lightweight process-level visibility tracker updated by MainActivity.onStart/onStop.
 * Used by [SentinelMessagingService] to decide between showing a wake-up heads-up
 * notification (background / screen off / another app) and requesting a gentle refresh
 * (already in foreground where the WebSocket + single haptic pulse handle new cards).
 */
object AppVisibility {
    @Volatile
    var isInForeground: Boolean = false

    @Volatile
    var onForegroundWakeup: (() -> Unit)? = null
}
