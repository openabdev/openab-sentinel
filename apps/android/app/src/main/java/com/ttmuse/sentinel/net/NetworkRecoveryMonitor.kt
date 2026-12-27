package com.ttmuse.sentinel.net

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities

/**
 * Wraps [ConnectivityManager.NetworkCallback] to notify the WebSocket layer when
 * default network connectivity recovers after a loss.
 *
 * Uses a generation counter so callbacks delivered after [stop] cannot fire into
 * a torn-down or superseded session.
 */
class NetworkRecoveryMonitor(
    context: Context,
    private val onNetworkRecovered: () -> Unit
) {
    companion object {
        /**
         * Returns true only on a transition from unavailable (`false`) to available (`true`).
         * Ignores initial delivery (`previous == null`), duplicate available events, and losses.
         */
        fun shouldNotifyNetworkAvailable(
            previousAvailable: Boolean?,
            currentAvailable: Boolean
        ): Boolean = previousAvailable == false && currentAvailable
    }

    private val connectivityManager =
        context.applicationContext.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager

    private val lock = Any()
    private var activeCallback: ConnectivityManager.NetworkCallback? = null
    private var activeGeneration: Long = 0L
    private var lastAvailable: Boolean? = null

    fun start() {
        val cm = connectivityManager ?: return
        val callbackToRegister: ConnectivityManager.NetworkCallback
        val gen: Long
        synchronized(lock) {
            unregisterLocked(cm)
            gen = ++activeGeneration
            lastAvailable = runCatching {
                val active = cm.activeNetwork
                val caps = active?.let { cm.getNetworkCapabilities(it) }
                caps?.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) == true
            }.getOrNull()

            callbackToRegister = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    handleStateChange(gen, available = true)
                }

                override fun onLost(network: Network) {
                    handleStateChange(gen, available = false)
                }

                override fun onCapabilitiesChanged(
                    network: Network,
                    networkCapabilities: NetworkCapabilities
                ) {
                    val hasInternet = networkCapabilities.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    if (hasInternet) {
                        handleStateChange(gen, available = true)
                    }
                }
            }
            activeCallback = callbackToRegister
        }

        val registered = runCatching {
            cm.registerDefaultNetworkCallback(callbackToRegister)
            true
        }.getOrDefault(false)

        if (!registered) {
            synchronized(lock) {
                if (activeGeneration == gen) {
                    activeCallback = null
                    activeGeneration += 1L
                }
            }
        }
    }

    fun stop() {
        val cm = connectivityManager
        synchronized(lock) {
            activeGeneration += 1L
            if (cm != null) {
                unregisterLocked(cm)
            } else {
                activeCallback = null
            }
            lastAvailable = null
        }
    }

    private fun handleStateChange(expectedGen: Long, available: Boolean) {
        val shouldNotify = synchronized(lock) {
            if (expectedGen != activeGeneration) return
            val notify = shouldNotifyNetworkAvailable(lastAvailable, available)
            lastAvailable = available
            notify
        }
        if (shouldNotify) {
            onNetworkRecovered()
        }
    }

    private fun unregisterLocked(cm: ConnectivityManager) {
        val existing = activeCallback ?: return
        activeCallback = null
        runCatching {
            cm.unregisterNetworkCallback(existing)
        }
    }
}

/**
 * Pure lifecycle/auth/generation guard for WebSocket network recovery so
 * stale callbacks, auth-blocked sessions, and duplicate connects can be tested directly.
 */
class NetworkRecoveryGate {
    private var generation: Long = 0L
    private var active: Boolean = false

    fun beginSession(): Long {
        active = true
        generation += 1L
        return generation
    }

    fun endSession() {
        active = false
        generation += 1L
    }

    fun canRecover(
        callbackGeneration: Long,
        isForeground: Boolean,
        isDemoMode: Boolean,
        isAuthBlocked: Boolean,
        isPaired: Boolean
    ): Boolean {
        if (!active || callbackGeneration != generation) return false
        if (!isForeground || isDemoMode || isAuthBlocked || !isPaired) return false
        return true
    }
}
