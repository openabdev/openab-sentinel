package com.ttmuse.sentinel.push

import android.util.Log
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.ttmuse.sentinel.crypto.AndroidKeyStoreProvider
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.store.ProfileStore
import java.util.concurrent.Executors

/**
 * Handles data-only FCM wake-up messages and token rotation (#224).
 *
 * Push payloads MUST NOT contain sensitive request details; we always show a
 * generic wake-up notification when the app is not in the foreground.
 */
class SentinelMessagingService : FirebaseMessagingService() {

    override fun onNewToken(token: String) {
        super.onNewToken(token)
        if (token.isBlank()) return
        val store = ProfileStore.fromContext(applicationContext)
        store.fcmToken = token
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile() ?: return
        val deviceId = profile.deviceId?.takeIf { it.isNotBlank() } ?: return

        uploadExecutor.execute {
            runCatching {
                val client = PairingClient(
                    transport = OkHttpTransport(),
                    keyStoreProvider = AndroidKeyStoreProvider()
                )
                client.updateFcmToken(profile.endpoint, deviceId, token)
            }.onFailure { err ->
                Log.w(TAG, "Failed to upload rotated FCM token", err)
            }
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)
        val type = message.data["type"]
        if (type != null && type != WAKEUP_TYPE) {
            Log.d(TAG, "Ignoring non-wakeup FCM message type=$type")
            return
        }

        if (AppVisibility.isInForeground) {
            // WS handles adding the card and emitting the single foreground pulse.
            AppVisibility.onForegroundWakeup?.invoke()
        } else {
            ApprovalNotifier.showWakeupNotification(applicationContext)
        }
    }

    companion object {
        private const val TAG = "SentinelFCM"
        const val WAKEUP_TYPE = "approval_wakeup"
        private val uploadExecutor = Executors.newSingleThreadExecutor()
    }
}
