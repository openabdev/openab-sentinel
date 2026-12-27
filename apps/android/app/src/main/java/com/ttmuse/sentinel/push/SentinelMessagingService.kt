package com.ttmuse.sentinel.push

import android.util.Log
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.ttmuse.sentinel.crypto.AndroidKeyStoreProvider
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.store.ProfileStore
import java.util.concurrent.Executors

/**
 * Handles data-only FCM wake-up messages and token rotation (#224).
 *
 * Security / privacy invariants:
 * - Push payloads MUST NOT contain sensitive request details; we always show a
 *   generic wake-up notification when the app is not in the foreground.
 * - Missing or unknown `type` fails closed (ignored).
 * - Logs use fixed static strings and HTTP status codes only (no tokens, payloads,
 *   or exception messages).
 */
class SentinelMessagingService : FirebaseMessagingService() {

    override fun onNewToken(token: String) {
        super.onNewToken(token)
        if (token.isBlank()) return
        if (!FcmRegistration.isFirebaseConfigured(applicationContext)) {
            Log.d(TAG, "Firebase not configured; skipping rotated FCM token upload")
            return
        }
        val store = ProfileStore.fromContext(applicationContext)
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
                val detail = if (err is GateHttpException) " (HTTP ${err.statusCode})" else ""
                Log.w(TAG, "Failed to upload rotated FCM token$detail")
            }
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)
        if (!FcmRegistration.isFirebaseConfigured(applicationContext)) {
            Log.d(TAG, "Firebase not configured; ignoring FCM message")
            return
        }
        if (!isWakeupMessage(message.data["type"])) {
            Log.d(TAG, "Ignoring non-wakeup FCM message")
            return
        }

        if (AppVisibility.isInForeground) {
            // Wake-up resync reconciles any new pending card and pulses once if genuinely new.
            AppVisibility.onForegroundWakeup?.invoke()
        } else {
            when (val expiryDecision = ApprovalNotifier.resolveWakeupExpiry(message.data["expires_at"])) {
                is WakeupExpiryDecision.Drop -> {
                    Log.d(TAG, "Ignoring expired or invalid wake-up message")
                }
                is WakeupExpiryDecision.Post -> {
                    ApprovalNotifier.showWakeupNotification(
                        applicationContext,
                        message.data["event_id"],
                        timeoutAfterMs = expiryDecision.timeoutAfterMs
                    )
                }
            }
        }
    }

    companion object {
        private const val TAG = "SentinelFCM"
        const val WAKEUP_TYPE = "approval_wakeup"
        private val uploadExecutor = Executors.newSingleThreadExecutor()

        /**
         * Fail-closed wake-up classifier: only exact match `approval_wakeup` is accepted.
         */
        fun isWakeupMessage(type: String?): Boolean = type == WAKEUP_TYPE
    }
}
