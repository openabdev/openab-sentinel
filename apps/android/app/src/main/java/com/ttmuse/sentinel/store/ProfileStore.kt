package com.ttmuse.sentinel.store

import android.content.Context
import android.content.SharedPreferences
import com.ttmuse.sentinel.model.AppIconChoice
import com.ttmuse.sentinel.model.AppLanguage
import com.ttmuse.sentinel.model.AppTheme
import com.ttmuse.sentinel.model.AppearanceMode
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.EndpointProfile
import com.ttmuse.sentinel.model.ThemeID
import com.ttmuse.sentinel.net.UrlNormalizer
import org.json.JSONObject

interface PreferencesStore {
    fun getString(key: String): String?
    fun getBoolean(key: String, default: Boolean): Boolean
    fun getInt(key: String, default: Int): Int = default
    fun putString(key: String, value: String?)
    fun putBoolean(key: String, value: Boolean)
    fun putInt(key: String, value: Int) {}
}

class SharedPreferencesStore(private val prefs: SharedPreferences) : PreferencesStore {
    override fun getString(key: String): String? = prefs.getString(key, null)
    override fun getBoolean(key: String, default: Boolean): Boolean = prefs.getBoolean(key, default)
    override fun getInt(key: String, default: Int): Int = prefs.getInt(key, default)
    override fun putString(key: String, value: String?) {
        prefs.edit().apply {
            if (value == null) remove(key) else putString(key, value)
        }.apply()
    }
    override fun putBoolean(key: String, value: Boolean) {
        prefs.edit().putBoolean(key, value).apply()
    }
    override fun putInt(key: String, value: Int) {
        prefs.edit().putInt(key, value).apply()
    }
}

class InMemoryPreferencesStore : PreferencesStore {
    private val strings = mutableMapOf<String, String>()
    private val booleans = mutableMapOf<String, Boolean>()
    private val ints = mutableMapOf<String, Int>()

    override fun getString(key: String): String? = strings[key]
    override fun getBoolean(key: String, default: Boolean): Boolean = booleans[key] ?: default
    override fun getInt(key: String, default: Int): Int = ints[key] ?: default
    override fun putString(key: String, value: String?) {
        if (value == null) strings.remove(key) else strings[key] = value
    }
    override fun putBoolean(key: String, value: Boolean) {
        booleans[key] = value
    }
    override fun putInt(key: String, value: Int) {
        ints[key] = value
    }
}

/**
 * Manages user settings and endpoint-keyed profiles.
 * Real profiles are stored in [PREFS_REAL], strictly separated from Demo Mode
 * state stored in [PREFS_DEMO].
 */
class ProfileStore(
    private val prefs: PreferencesStore,
    private val allowDebugLoopbackHttp: Boolean = false,
    private val demoPrefs: PreferencesStore = prefs
) {
    companion object {
        const val PREFS_REAL = "com.ttmuse.sentinel.prefs"
        const val PREFS_DEMO = "com.ttmuse.sentinel.demo"

        private const val KEY_PROFILES = "profiles_json"
        private const val KEY_PENDING_CLEANUP_ALIASES = "pending_cleanup_aliases_json"
        private const val KEY_ACTIVE_ENDPOINT = "active_endpoint"
        private const val KEY_THEME = "theme_id"
        private const val KEY_SWAP_SWIPE = "swap_swipe_direction"
        private const val KEY_BIOMETRIC_POLICY = "biometric_policy"
        private const val KEY_APP_ICON = "app_icon_choice"
        private const val KEY_APP_LANGUAGE = "app_language"
        private const val KEY_DEMO_MODE = "demo_mode_enabled"
        private const val KEY_DEMO_RATE_PER_HOUR = "demo_rate_per_hour"
        const val DEMO_RATE_MIN_PER_HOUR = 1
        const val DEMO_RATE_MAX_PER_HOUR = 20
        const val DEMO_RATE_DEFAULT_PER_HOUR = 6

        fun fromContext(context: Context): ProfileStore = ProfileStore(
            prefs = SharedPreferencesStore(context.getSharedPreferences(PREFS_REAL, Context.MODE_PRIVATE)),
            demoPrefs = SharedPreferencesStore(context.getSharedPreferences(PREFS_DEMO, Context.MODE_PRIVATE))
        )
    }

    var demoModeEnabled: Boolean
        get() = demoPrefs.getBoolean(KEY_DEMO_MODE, false)
        set(value) = demoPrefs.putBoolean(KEY_DEMO_MODE, value)

    var demoRatePerHour: Int
        get() = demoPrefs.getInt(KEY_DEMO_RATE_PER_HOUR, DEMO_RATE_DEFAULT_PER_HOUR)
            .coerceIn(DEMO_RATE_MIN_PER_HOUR, DEMO_RATE_MAX_PER_HOUR)
        set(value) = demoPrefs.putInt(
            KEY_DEMO_RATE_PER_HOUR,
            value.coerceIn(DEMO_RATE_MIN_PER_HOUR, DEMO_RATE_MAX_PER_HOUR)
        )

    var themeId: ThemeID
        get() = ThemeID.fromWire(prefs.getString(KEY_THEME))
        set(value) = prefs.putString(KEY_THEME, value.wireValue)

    var appTheme: AppTheme
        get() = AppTheme.fromStorageKey(prefs.getString(AppTheme.PREF_KEY))
        set(value) = prefs.putString(AppTheme.PREF_KEY, value.storageKey)

    var appearanceMode: AppearanceMode
        get() = AppearanceMode.fromStorageKey(prefs.getString(AppearanceMode.PREF_KEY))
        set(value) = prefs.putString(AppearanceMode.PREF_KEY, value.storageKey)

    var swapSwipeDirection: Boolean
        get() = prefs.getBoolean(KEY_SWAP_SWIPE, false)
        set(value) = prefs.putBoolean(KEY_SWAP_SWIPE, value)

    var biometricPolicy: BiometricPolicy
        get() = BiometricPolicy.fromWire(prefs.getString(KEY_BIOMETRIC_POLICY))
        set(value) = prefs.putString(KEY_BIOMETRIC_POLICY, value.wireValue)

    var appIconChoice: AppIconChoice
        get() = AppIconChoice.fromWire(prefs.getString(KEY_APP_ICON))
        set(value) = prefs.putString(KEY_APP_ICON, value.wireValue)

    var appLanguage: AppLanguage
        get() = AppLanguage.fromWire(prefs.getString(KEY_APP_LANGUAGE))
        set(value) = prefs.putString(KEY_APP_LANGUAGE, value.wireValue)

    var activeEndpoint: String?
        get() = prefs.getString(KEY_ACTIVE_ENDPOINT)
        set(value) = prefs.putString(KEY_ACTIVE_ENDPOINT, value)


    fun listProfiles(): List<EndpointProfile> {
        val raw = prefs.getString(KEY_PROFILES) ?: return emptyList()
        return try {
            val map = JSONObject(raw)
            val result = mutableListOf<EndpointProfile>()
            val keys = map.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                result.add(EndpointProfile.fromJson(map.getJSONObject(k)))
            }
            result.sortedBy { it.endpoint }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun getProfile(endpointRaw: String): EndpointProfile? {
        val key = normalizeKey(endpointRaw)
        return listProfiles().firstOrNull { it.endpoint == key }
    }

    fun getActiveProfile(): EndpointProfile? = activeEndpoint?.let { getProfile(it) }

    fun saveProfile(profile: EndpointProfile) {
        val key = normalizeKey(profile.endpoint)
        val normalized = profile.copy(endpoint = key)
        val map = loadProfilesObject()
        map.put(key, normalized.toJson())
        prefs.putString(KEY_PROFILES, map.toString())
        if (activeEndpoint == null) {
            activeEndpoint = key
        }
    }

    fun removeProfile(endpointRaw: String) {
        val key = normalizeKey(endpointRaw)
        val map = loadProfilesObject()
        map.remove(key)
        prefs.putString(KEY_PROFILES, map.toString())
        if (activeEndpoint == key) {
            activeEndpoint = listProfiles().firstOrNull()?.endpoint
        }
    }

    /**
     * Clears stale pairing credentials for [endpointRaw] (e.g. after HTTP 403 WS rejection)
     * while preserving the saved endpoint URL and metadata so one-tap re-pairing works without
     * re-entering the endpoint. Any existing `keyAlias` is recorded in [pendingCleanupAliases]
     * so it is deleted once the replacement profile is saved (never orphaned).
     */
    fun clearPairingKeepEndpoint(endpointRaw: String): EndpointProfile? {
        val existing = getProfile(endpointRaw) ?: return null
        val key = normalizeKey(endpointRaw)
        existing.keyAlias?.trim()?.takeIf { it.isNotEmpty() }?.let { alias ->
            addPendingCleanupAlias(key, alias)
        }
        val cleared = existing.copy(
            deviceId = null,
            keyId = null,
            keyAlias = null,
            tailnetIdentity = null,
            lastCursor = 0L,
            lastInstanceId = null
        )
        saveProfile(cleared)
        activeEndpoint = cleared.endpoint
        return cleared
    }

    fun getPendingCleanupAliases(endpointRaw: String): List<String> {
        val key = normalizeKey(endpointRaw)
        val map = loadPendingCleanupObject()
        val arr = map.optJSONArray(key) ?: return emptyList()
        return buildList {
            for (i in 0 until arr.length()) {
                val alias = arr.optString(i).trim()
                if (alias.isNotEmpty()) add(alias)
            }
        }
    }

    fun clearPendingCleanupAliases(endpointRaw: String, removedAliases: Collection<String>) {
        if (removedAliases.isEmpty()) return
        val key = normalizeKey(endpointRaw)
        val remaining = getPendingCleanupAliases(key).filterNot { it in removedAliases }
        val map = loadPendingCleanupObject()
        if (remaining.isEmpty()) {
            map.remove(key)
        } else {
            map.put(key, org.json.JSONArray(remaining))
        }
        prefs.putString(KEY_PENDING_CLEANUP_ALIASES, map.toString())
    }

    private fun addPendingCleanupAlias(normalizedEndpoint: String, alias: String) {
        val map = loadPendingCleanupObject()
        val current = getPendingCleanupAliases(normalizedEndpoint).toMutableSet()
        if (current.add(alias)) {
            map.put(normalizedEndpoint, org.json.JSONArray(current.toList()))
            prefs.putString(KEY_PENDING_CLEANUP_ALIASES, map.toString())
        }
    }

    private fun loadPendingCleanupObject(): JSONObject {
        val raw = prefs.getString(KEY_PENDING_CLEANUP_ALIASES) ?: return JSONObject()
        return try {
            JSONObject(raw)
        } catch (_: Exception) {
            JSONObject()
        }
    }

    fun updateCursor(endpointRaw: String, cursor: Long) {
        val existing = getProfile(endpointRaw) ?: return
        if (cursor > existing.lastCursor) {
            saveProfile(existing.copy(lastCursor = cursor))
        }
    }

    fun setCursor(endpointRaw: String, cursor: Long) {
        val existing = getProfile(endpointRaw) ?: return
        val normalized = cursor.coerceAtLeast(0L)
        if (normalized != existing.lastCursor) {
            saveProfile(existing.copy(lastCursor = normalized))
        }
    }

    /**
     * Atomically persists [cursor] and optional [instanceId] for [endpointRaw] in a single write.
     * When [instanceId] is non-blank it replaces the stored `lastInstanceId`; when null/blank
     * the existing `lastInstanceId` is preserved.
     */
    fun setCursorAndInstanceId(endpointRaw: String, cursor: Long, instanceId: String?) {
        val existing = getProfile(endpointRaw) ?: return
        val normalizedCursor = cursor.coerceAtLeast(0L)
        val normalizedInstanceId = instanceId?.trim()?.takeIf { it.isNotEmpty() } ?: existing.lastInstanceId
        if (normalizedCursor != existing.lastCursor || normalizedInstanceId != existing.lastInstanceId) {
            saveProfile(existing.copy(lastCursor = normalizedCursor, lastInstanceId = normalizedInstanceId))
        }
    }

    /**
     * Atomically persists the `#422` sync protocol cursor pair `(syncEpoch, lastSeenSeq)`
     * for [endpointRaw].
     */
    fun setSyncState(endpointRaw: String, epoch: String?, lastSeenSeq: Long) {
        val existing = getProfile(endpointRaw) ?: return
        val normalizedEpoch = epoch?.trim()?.takeIf { it.isNotEmpty() }
        val normalizedSeq = lastSeenSeq.coerceAtLeast(0L)
        if (normalizedEpoch != existing.syncEpoch || normalizedSeq != existing.lastSeenSeq) {
            saveProfile(existing.copy(syncEpoch = normalizedEpoch, lastSeenSeq = normalizedSeq))
        }
    }

    private fun normalizeKey(raw: String): String =
        UrlNormalizer.normalizeBaseUrl(raw, allowDebugLoopbackHttp)

    private fun loadProfilesObject(): JSONObject {
        val raw = prefs.getString(KEY_PROFILES) ?: return JSONObject()
        return try {
            JSONObject(raw)
        } catch (_: Exception) {
            JSONObject()
        }
    }
}
