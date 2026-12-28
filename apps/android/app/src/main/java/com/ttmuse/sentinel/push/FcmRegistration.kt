package com.ttmuse.sentinel.push

import android.content.Context
import android.util.Log
import com.google.firebase.FirebaseApp
import com.google.firebase.messaging.FirebaseMessaging
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.PairingClientProtocol
import com.ttmuse.sentinel.store.ProfileStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/**
 * Tracks the last successfully uploaded `(endpoint, deviceId, token)` tuple and retries
 * transient upload failures with bounded exponential backoff so enrolled devices reliably
 * register their FCM token on startup, resume, pairing, token rotation, or network recovery (#464).
 */
class FcmTokenSyncCoordinator {
    private data class SyncedKey(
        val endpoint: String,
        val deviceId: String,
        val token: String
    )

    @Volatile
    private var lastSynced: SyncedKey? = null

    fun isSynced(endpoint: String, deviceId: String, token: String): Boolean =
        lastSynced == SyncedKey(endpoint.trim(), deviceId.trim(), token.trim())

    fun clearSynced() {
        lastSynced = null
    }

    fun markSynced(endpoint: String, deviceId: String, token: String) {
        lastSynced = SyncedKey(endpoint.trim(), deviceId.trim(), token.trim())
    }

    suspend fun uploadWithRetry(
        endpoint: String,
        deviceId: String,
        token: String,
        maxAttempts: Int = 3,
        initialDelayMs: Long = 1_000L,
        delayFn: suspend (Long) -> Unit = { delay(it) },
        onFailureLog: (Throwable) -> Unit = {},
        uploader: suspend (endpoint: String, deviceId: String, token: String) -> Unit
    ): Boolean {
        val normEndpoint = endpoint.trim()
        val normDeviceId = deviceId.trim()
        val normToken = token.trim()
        if (normEndpoint.isEmpty() || normDeviceId.isEmpty() || normToken.isEmpty()) return false
        if (isSynced(normEndpoint, normDeviceId, normToken)) return true

        val attempts = maxAttempts.coerceAtLeast(1)
        for (attempt in 0 until attempts) {
            val result = runCatching { uploader(normEndpoint, normDeviceId, normToken) }
            if (result.isSuccess) {
                markSynced(normEndpoint, normDeviceId, normToken)
                return true
            }
            val err = result.exceptionOrNull()!!
            onFailureLog(err)
            val isPermanentClientError = err is GateHttpException && err.statusCode in 400..499 && err.statusCode != 429
            if (isPermanentClientError || attempt + 1 >= attempts) {
                return false
            }
            val backoffMs = initialDelayMs * (1L shl attempt.coerceAtMost(4))
            if (backoffMs > 0L) {
                delayFn(backoffMs)
            }
        }
        return false
    }
}

/**
 * Safely fetches and syncs the device FCM token when Firebase is configured.
 * Catches missing FirebaseApp cleanly when `google-services.json` is absent
 * (e.g., CI, unit tests, and unconfigured local builds).
 */
object FcmRegistration {
    private const val TAG = "SentinelFCM"
    val coordinator = FcmTokenSyncCoordinator()

    fun clearSyncedState() {
        coordinator.clearSynced()
    }

    fun isFirebaseConfigured(context: Context): Boolean =
        runCatching { FirebaseApp.getApps(context).isNotEmpty() }.getOrDefault(false)

    fun syncTokenIfAvailable(
        context: Context,
        store: ProfileStore,
        pairingClient: PairingClientProtocol,
        scope: CoroutineScope
    ) {
        if (store.demoModeEnabled) return
        val profile = store.getActiveProfile()
        if (profile == null || !profile.isPaired || profile.deviceId.isNullOrBlank()) return

        if (!isFirebaseConfigured(context)) {
            Log.w(TAG, "Firebase not configured (google-services.json missing in build); skipping FCM token sync")
            return
        }

        runCatching {
            FirebaseMessaging.getInstance().token.addOnCompleteListener { task ->
                if (!task.isSuccessful) {
                    Log.w(TAG, "Failed to fetch FCM token")
                    return@addOnCompleteListener
                }
                val token = task.result?.takeIf { it.isNotBlank() } ?: return@addOnCompleteListener
                uploadToken(store, pairingClient, token, scope)
            }
        }.onFailure {
            Log.w(TAG, "FirebaseMessaging unavailable")
        }
    }

    fun uploadToken(
        store: ProfileStore,
        pairingClient: PairingClientProtocol,
        token: String,
        scope: CoroutineScope
    ) {
        if (token.isBlank() || store.demoModeEnabled) return
        val profile = store.getActiveProfile() ?: return
        val deviceId = profile.deviceId?.takeIf { it.isNotBlank() } ?: return

        scope.launch(Dispatchers.IO) {
            coordinator.uploadWithRetry(
                endpoint = profile.endpoint,
                deviceId = deviceId,
                token = token,
                onFailureLog = { err ->
                    val detail = if (err is GateHttpException) " (HTTP ${err.statusCode})" else ""
                    Log.w(TAG, "Failed to upload FCM token$detail")
                },
                uploader = { ep, devId, tok ->
                    pairingClient.updateFcmToken(ep, devId, tok)
                }
            )
        }
    }
}
