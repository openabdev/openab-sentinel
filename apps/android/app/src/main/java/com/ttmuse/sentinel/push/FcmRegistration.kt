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
import java.util.concurrent.atomic.AtomicLong

/**
 * Visible FCM push configuration / sync status surfaced in Settings diagnostics (#465).
 */
enum class FcmPushStatus {
    MISSING_FIREBASE_CONFIG,
    CONFIGURED_SYNCED,
    CONFIGURED_PENDING
}

/**
 * Tracks the last successfully uploaded `(endpoint, deviceId, token)` tuple and retries
 * transient upload failures with bounded exponential backoff so enrolled devices reliably
 * register their FCM token on startup, resume, pairing, token rotation, or network recovery (#464).
 *
 * Concurrency & invalidation guarantees (#465):
 * - Single-flight deduplication prevents concurrent `onStart`/`onResume`/network-recovery
 *   triggers from uploading the exact same `(endpoint, deviceId, token)` in parallel.
 * - A monotonic generation counter ensures that if a newer token arrives (e.g. `onNewToken`)
 *   or state is invalidated (`clearSynced`), any older in-flight retry aborts without
 *   overwriting `lastSynced` or uploading a stale token.
 */
class FcmTokenSyncCoordinator {
    private data class SyncedKey(
        val endpoint: String,
        val deviceId: String,
        val token: String
    )

    private val lock = Any()
    private val generation = AtomicLong(0L)

    @Volatile
    private var lastSynced: SyncedKey? = null
    private var inFlightKey: SyncedKey? = null
    private var inFlightGeneration: Long = 0L

    fun isSynced(endpoint: String, deviceId: String, token: String): Boolean =
        lastSynced == SyncedKey(endpoint.trim(), deviceId.trim(), token.trim())

    fun hasSyncedFor(endpoint: String, deviceId: String): Boolean {
        val synced = lastSynced ?: return false
        return synced.endpoint == endpoint.trim() && synced.deviceId == deviceId.trim()
    }

    fun clearSynced() {
        synchronized(lock) {
            generation.incrementAndGet()
            lastSynced = null
            inFlightKey = null
            inFlightGeneration = 0L
        }
    }

    fun markSynced(endpoint: String, deviceId: String, token: String) {
        synchronized(lock) {
            lastSynced = SyncedKey(endpoint.trim(), deviceId.trim(), token.trim())
        }
    }

    suspend fun uploadWithRetry(
        endpoint: String,
        deviceId: String,
        token: String,
        force: Boolean = false,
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
        val key = SyncedKey(normEndpoint, normDeviceId, normToken)

        val myGen: Long = synchronized(lock) {
            if (!force && lastSynced == key) return true
            if (!force && inFlightKey == key) return false
            val nextGen = generation.incrementAndGet()
            inFlightKey = key
            inFlightGeneration = nextGen
            nextGen
        }

        try {
            val attempts = maxAttempts.coerceAtLeast(1)
            for (attempt in 0 until attempts) {
                if (generation.get() != myGen) return false
                val result = runCatching { uploader(normEndpoint, normDeviceId, normToken) }
                if (result.isSuccess) {
                    synchronized(lock) {
                        if (generation.get() != myGen) return false
                        lastSynced = key
                        return true
                    }
                }
                val err = result.exceptionOrNull()!!
                onFailureLog(err)
                val isPermanentClientError =
                    err is GateHttpException && err.statusCode in 400..499 && err.statusCode != 429
                if (isPermanentClientError || attempt + 1 >= attempts) {
                    return false
                }
                val backoffMs = initialDelayMs * (1L shl attempt.coerceAtMost(4))
                if (backoffMs > 0L) {
                    delayFn(backoffMs)
                }
            }
            return false
        } finally {
            synchronized(lock) {
                if (inFlightGeneration == myGen) {
                    inFlightKey = null
                    inFlightGeneration = 0L
                }
            }
        }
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

    fun pushStatus(
        firebaseConfigured: Boolean,
        endpoint: String?,
        deviceId: String?,
        coordinator: FcmTokenSyncCoordinator = this.coordinator
    ): FcmPushStatus {
        if (!firebaseConfigured) return FcmPushStatus.MISSING_FIREBASE_CONFIG
        val ep = endpoint?.trim().orEmpty()
        val dev = deviceId?.trim().orEmpty()
        if (ep.isNotEmpty() && dev.isNotEmpty() && coordinator.hasSyncedFor(ep, dev)) {
            return FcmPushStatus.CONFIGURED_SYNCED
        }
        return FcmPushStatus.CONFIGURED_PENDING
    }

    fun syncTokenIfAvailable(
        context: Context,
        store: ProfileStore,
        pairingClient: PairingClientProtocol,
        scope: CoroutineScope,
        force: Boolean = false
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
                uploadToken(store, pairingClient, token, scope, force = force)
            }
        }.onFailure {
            Log.w(TAG, "FirebaseMessaging unavailable")
        }
    }

    fun uploadToken(
        store: ProfileStore,
        pairingClient: PairingClientProtocol,
        token: String,
        scope: CoroutineScope,
        force: Boolean = false
    ) {
        if (token.isBlank() || store.demoModeEnabled) return
        val profile = store.getActiveProfile() ?: return
        val deviceId = profile.deviceId?.takeIf { it.isNotBlank() } ?: return

        scope.launch(Dispatchers.IO) {
            coordinator.uploadWithRetry(
                endpoint = profile.endpoint,
                deviceId = deviceId,
                token = token,
                force = force,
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
