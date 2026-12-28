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
                FcmRegistration.coordinator.markSynced(profile.endpoint, deviceId, token)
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
        handleWakeupData(
            data = message.data,
            isForeground = AppVisibility.isInForeground,
            isEventAlreadyVisible = { eventId ->
                AppVisibility.isEventVisibleInForeground?.invoke(eventId) == true
            },
            dedupTracker = ApprovalNotifier.dedupTracker,
            onNotify = { eventId, timeoutAfterMs ->
                ApprovalNotifier.showWakeupNotification(
                    applicationContext,
                    eventId,
                    timeoutAfterMs = timeoutAfterMs,
                    alreadyClaimed = true
                )
            },
            onForegroundRefresh = {
                // Wake-up resync reconciles any new pending card and pulses once if genuinely new.
                AppVisibility.onForegroundWakeup?.invoke()
            },
            onNonWakeup = {
                Log.d(TAG, "Ignoring non-wakeup FCM message")
            },
            onExpiredOrInvalid = {
                Log.d(TAG, "Ignoring expired or invalid wake-up message")
            }
        )
    }

    companion object {
        private const val TAG = "SentinelFCM"
        const val WAKEUP_TYPE = "approval_wakeup"
        private val uploadExecutor = Executors.newSingleThreadExecutor()

        /**
         * Fail-closed wake-up classifier: only exact match `approval_wakeup` is accepted.
         */
        fun isWakeupMessage(type: String?): Boolean = type == WAKEUP_TYPE

        /**
         * Routes parsed FCM data payload without requiring Android runtime dependencies (#252, #464).
         *
         * Preserves exact `onMessageReceived` semantics:
         * - Missing/unknown `type` fails closed (neither notify nor foreground refresh).
         * - Foreground state never calls [onNotify]; suppresses redundant [onForegroundRefresh]
         *   when `event_id` is already visible in-app ([isEventAlreadyVisible]).
         * - Background state drops expired or malformed/blank `expires_at`, deduplicates by
         *   `event_id` via [dedupTracker] (shared with background WS local notifications),
         *   posts live wake-ups with `remainingMs`, and posts legacy wake-ups without
         *   `expires_at` using `timeoutAfterMs = null`.
         */
        internal fun handleWakeupData(
            data: Map<String, String>,
            isForeground: Boolean,
            nowEpochMs: Long = System.currentTimeMillis(),
            isEventAlreadyVisible: (String) -> Boolean = { false },
            dedupTracker: NotificationDedupTracker? = null,
            onNotify: (eventId: String?, timeoutAfterMs: Long?) -> Unit,
            onForegroundRefresh: () -> Unit,
            onNonWakeup: () -> Unit = {},
            onExpiredOrInvalid: () -> Unit = {}
        ) {
            if (!isWakeupMessage(data["type"])) {
                onNonWakeup()
                return
            }

            val eventId = data["event_id"]
            if (isForeground) {
                val trimmedId = eventId?.trim()
                if (!trimmedId.isNullOrEmpty() && isEventAlreadyVisible(trimmedId)) {
                    return
                }
                onForegroundRefresh()
                return
            }

            when (val expiryDecision = ApprovalNotifier.resolveWakeupExpiry(data["expires_at"], nowEpochMs)) {
                is WakeupExpiryDecision.Drop -> onExpiredOrInvalid()
                is WakeupExpiryDecision.Post -> {
                    if (dedupTracker == null || dedupTracker.tryClaim(eventId)) {
                        onNotify(eventId, expiryDecision.timeoutAfterMs)
                    }
                }
            }
        }
    }
}
