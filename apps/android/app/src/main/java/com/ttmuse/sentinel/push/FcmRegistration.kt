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
import kotlinx.coroutines.launch

/**
 * Safely fetches and syncs the device FCM token when Firebase is configured.
 * Catches missing FirebaseApp cleanly when `google-services.json` is absent
 * (e.g., CI, unit tests, and unconfigured local builds).
 */
object FcmRegistration {
    private const val TAG = "SentinelFCM"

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
            Log.d(TAG, "Firebase not configured; skipping FCM token sync")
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
            runCatching {
                pairingClient.updateFcmToken(profile.endpoint, deviceId, token)
            }.onFailure { err ->
                val detail = if (err is GateHttpException) " (HTTP ${err.statusCode})" else ""
                Log.w(TAG, "Failed to upload FCM token$detail")
            }
        }
    }
}
