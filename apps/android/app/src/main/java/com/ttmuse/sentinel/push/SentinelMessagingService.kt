package com.ttmuse.sentinel.push

import android.util.Log
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage
import com.ttmuse.sentinel.crypto.AndroidKeyStoreProvider
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.net.PairingClient
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.store.ProfileStore
import kotlinx.coroutines.runBlocking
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
            Log.w(TAG, "Firebase not configured; skipping rotated FCM token upload")
            return
        }
        val store = ProfileStore.fromContext(applicationContext)
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile() ?: return
        val deviceId = profile.deviceId?.takeIf { it.isNotBlank() } ?: return

        uploadExecutor.execute {
            runBlocking {
                val client = PairingClient(
                    transport = OkHttpTransport(),
                    keyStoreProvider = AndroidKeyStoreProvider()
                )
                handleNewToken(
                    endpoint = profile.endpoint,
                    deviceId = deviceId,
                    token = token,
                    pairingClient = client,
                    coordinator = FcmRegistration.coordinator,
                    onFailureLog = { err ->
                        val detail = if (err is GateHttpException) " (HTTP ${err.statusCode})" else ""
                        Log.w(TAG, "Failed to upload rotated FCM token$detail")
                    }
                )
            }
        }
    }

    override fun onMessageReceived(message: RemoteMessage) {
        super.onMessageReceived(message)
        if (!FcmRegistration.isFirebaseConfigured(applicationContext)) {
            Log.d(TAG, "Firebase not configured; ignoring FCM message")
            return
        }
        ApprovalNotifier.ensurePersistentDedup(applicationContext)
        handleWakeupDataWithResult(
            data = message.data,
            isForeground = AppVisibility.isInForeground,
            isEventAlreadyVisible = { eventId ->
                AppVisibility.isEventVisibleInForeground?.invoke(eventId) == true
            },
            dedupTracker = ApprovalNotifier.dedupTracker,
            onNotify = { eventId, timeoutAfterMs, fallbackKey ->
                val posted = ApprovalNotifier.showWakeupNotification(
                    context = applicationContext,
                    eventId = eventId,
                    timeoutAfterMs = timeoutAfterMs,
                    fallbackKey = fallbackKey,
                    finalTier = message.data["final_tier"]
                )
                if (!posted) {
                    Log.w(TAG, "FCM wake-up notification was not posted")
                }
                posted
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
         * Routes rotated FCM tokens through [FcmTokenSyncCoordinator] with bounded retries and
         * monotonic generation guards (#465).
         */
        internal suspend fun handleNewToken(
            endpoint: String,
            deviceId: String,
            token: String,
            pairingClient: PairingClientProtocol,
            coordinator: FcmTokenSyncCoordinator = FcmRegistration.coordinator,
            maxAttempts: Int = 3,
            initialDelayMs: Long = 1_000L,
            delayFn: suspend (Long) -> Unit = { kotlinx.coroutines.delay(it) },
            onFailureLog: (Throwable) -> Unit = {}
        ): Boolean {
            return coordinator.uploadWithRetry(
                endpoint = endpoint,
                deviceId = deviceId,
                token = token,
                force = true,
                maxAttempts = maxAttempts,
                initialDelayMs = initialDelayMs,
                delayFn = delayFn,
                onFailureLog = onFailureLog,
                uploader = { ep, devId, tok ->
                    pairingClient.updateFcmToken(ep, devId, tok)
                }
            )
        }

        /**
         * Derives a deterministic fallback dedup key for legacy FCM payloads missing `event_id`
         * when `expires_at` is present; returns `null` (fail-closed in [NotificationDedupTracker])
         * when both `event_id` and `expires_at` are absent/blank (#465).
         */
        internal fun fallbackDedupKey(data: Map<String, String>): String? {
            val expiresAt = data["expires_at"]?.trim().orEmpty()
            return if (expiresAt.isNotEmpty()) "legacy_fcm_exp:$expiresAt" else null
        }

        /**
         * Routes parsed FCM data payload with explicit notification-post success checking and
         * rollback-on-failure semantics (#465 B1).
         */
        internal fun handleWakeupDataWithResult(
            data: Map<String, String>,
            isForeground: Boolean,
            nowEpochMs: Long = System.currentTimeMillis(),
            isEventAlreadyVisible: (String) -> Boolean = { false },
            dedupTracker: NotificationDedupTracker? = null,
            hasPermission: () -> Boolean = { true },
            onNotify: (eventId: String?, timeoutAfterMs: Long?, fallbackKey: String?) -> Boolean,
            onForegroundRefresh: () -> Unit,
            onNonWakeup: () -> Unit = {},
            onExpiredOrInvalid: () -> Unit = {}
        ): Boolean {
            if (!isWakeupMessage(data["type"])) {
                onNonWakeup()
                return false
            }

            val eventId = data["event_id"]
            if (isForeground) {
                val trimmedId = eventId?.trim()
                if (!trimmedId.isNullOrEmpty() && isEventAlreadyVisible(trimmedId)) {
                    return false
                }
                onForegroundRefresh()
                return false
            }

            val expiryDecision = ApprovalNotifier.resolveWakeupExpiry(data["expires_at"], nowEpochMs)
            return when (expiryDecision) {
                is WakeupExpiryDecision.Drop -> {
                    onExpiredOrInvalid()
                    false
                }
                is WakeupExpiryDecision.Post -> {
                    val fallbackKey = fallbackDedupKey(data)
                    if (dedupTracker == null) {
                        if (!hasPermission()) return false
                        runCatching { onNotify(eventId, expiryDecision.timeoutAfterMs, fallbackKey) }
                            .getOrDefault(false)
                    } else if (dedupTracker === ApprovalNotifier.dedupTracker) {
                        // Production path: showWakeupNotification itself performs postWithDedup atomically.
                        runCatching { onNotify(eventId, expiryDecision.timeoutAfterMs, fallbackKey) }
                            .getOrDefault(false)
                    } else {
                        ApprovalNotifier.postWithDedup(
                            eventId = eventId,
                            dedupTracker = dedupTracker,
                            nowEpochMs = nowEpochMs,
                            fallbackKey = fallbackKey,
                            hasPermission = hasPermission,
                            postAction = { onNotify(eventId, expiryDecision.timeoutAfterMs, fallbackKey) }
                        )
                    }
                }
            }
        }

        /**
         * Compatibility overload for unit tests that supply a `Unit`-returning [onNotify] callback.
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
            handleWakeupDataWithResult(
                data = data,
                isForeground = isForeground,
                nowEpochMs = nowEpochMs,
                isEventAlreadyVisible = isEventAlreadyVisible,
                dedupTracker = dedupTracker,
                onNotify = { eventId, timeoutAfterMs, _ ->
                    onNotify(eventId, timeoutAfterMs)
                    true
                },
                onForegroundRefresh = onForegroundRefresh,
                onNonWakeup = onNonWakeup,
                onExpiredOrInvalid = onExpiredOrInvalid
            )
        }
    }
}
