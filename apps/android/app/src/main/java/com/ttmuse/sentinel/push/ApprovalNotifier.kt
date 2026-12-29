package com.ttmuse.sentinel.push

import android.Manifest
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import android.content.SharedPreferences
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.AutopilotMode
import com.ttmuse.sentinel.model.AutopilotStatusResponse
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import kotlinx.coroutines.withTimeoutOrNull
import com.ttmuse.sentinel.model.parseRfc3339EpochMs
import com.ttmuse.sentinel.ui.MainActivity
import org.json.JSONObject

data class NotificationContent(
    val title: String,
    val text: String
)

/**
 * Canonical risk tier carried in push notification payloads (`final_tier`: `"green"` | `"orange"` | `"red"`)
 * for banner title, accent color, and small icon selection (#482).
 */
enum class NotificationRiskTier(val wireValue: String) {
    GREEN("green"),
    ORANGE("orange"),
    RED("red");

    companion object {
        fun fromWire(raw: String?): NotificationRiskTier? =
            when (raw?.trim()?.lowercase()) {
                "green" -> GREEN
                "orange" -> ORANGE
                "red" -> RED
                else -> null
            }

        fun fromRiskLevel(risk: RiskLevel): NotificationRiskTier =
            when (risk) {
                RiskLevel.NONE -> GREEN
                RiskLevel.ORANGE -> ORANGE
                RiskLevel.RED -> RED
            }
    }
}

data class NotificationStyle(
    val title: String,
    val text: String,
    val smallIconRes: Int,
    val accentColor: Int?
)

/**
 * Persistence backing for [NotificationDedupTracker] so notification claims survive
 * process death / Doze kills (#465).
 */
interface NotificationDedupStore {
    fun load(): Map<String, Long>
    fun save(entries: Map<String, Long>)
    fun clear()
}

class InMemoryNotificationDedupStore : NotificationDedupStore {
    private var snapshot: Map<String, Long> = emptyMap()

    @Synchronized
    override fun load(): Map<String, Long> = LinkedHashMap(snapshot)

    @Synchronized
    override fun save(entries: Map<String, Long>) {
        snapshot = LinkedHashMap(entries)
    }

    @Synchronized
    override fun clear() {
        snapshot = emptyMap()
    }
}

class SharedPreferencesNotificationDedupStore(
    private val prefs: SharedPreferences
) : NotificationDedupStore {
    constructor(context: Context) : this(
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
    )

    override fun load(): Map<String, Long> {
        val raw = prefs.getString(KEY_CLAIMS, null) ?: return emptyMap()
        return runCatching {
            val obj = JSONObject(raw)
            val result = LinkedHashMap<String, Long>()
            val keys = obj.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                val v = obj.optLong(k, Long.MIN_VALUE)
                if (k.isNotBlank() && v != Long.MIN_VALUE) {
                    result[k] = v
                }
            }
            result
        }.getOrDefault(emptyMap())
    }

    override fun save(entries: Map<String, Long>) {
        val obj = JSONObject()
        for ((k, v) in entries) {
            obj.put(k, v)
        }
        prefs.edit().putString(KEY_CLAIMS, obj.toString()).apply()
    }

    override fun clear() {
        prefs.edit().remove(KEY_CLAIMS).apply()
    }

    companion object {
        private const val PREFS_NAME = "sentinel_notification_dedup"
        private const val KEY_CLAIMS = "claimed_event_ids_v1"
    }
}

/**
 * Bounded, TTL-expiring, thread-safe, optionally persisted per-`event_id` notification
 * deduplication tracker shared between background WebSocket local notifications, foreground
 * card display, and FCM wake-up notifications (#464, #465).
 */
class NotificationDedupTracker(
    private val maxEntries: Int = DEFAULT_MAX_ENTRIES,
    private val ttlMs: Long = DEFAULT_TTL_MS,
    store: NotificationDedupStore? = null,
    nowEpochMs: Long = System.currentTimeMillis()
) {
    private val claimedEventIds = LinkedHashMap<String, Long>()
    private var backingStore: NotificationDedupStore? = store

    init {
        if (store != null) {
            loadFromStoreLocked(store, nowEpochMs)
        }
    }

    @Synchronized
    fun attachStore(store: NotificationDedupStore, nowEpochMs: Long = System.currentTimeMillis()) {
        if (backingStore != null) return
        backingStore = store
        loadFromStoreLocked(store, nowEpochMs)
    }

    private fun loadFromStoreLocked(store: NotificationDedupStore, nowEpochMs: Long) {
        val persisted = store.load()
        if (persisted.isNotEmpty()) {
            val merged = LinkedHashMap<String, Long>()
            merged.putAll(persisted)
            merged.putAll(claimedEventIds)
            claimedEventIds.clear()
            claimedEventIds.putAll(merged)
        }
        pruneLocked(nowEpochMs)
        persistLocked()
    }

    private fun pruneLocked(nowEpochMs: Long) {
        if (ttlMs > 0L) {
            val iter = claimedEventIds.entries.iterator()
            while (iter.hasNext()) {
                val entry = iter.next()
                if (nowEpochMs - entry.value >= ttlMs) {
                    iter.remove()
                }
            }
        }
        while (claimedEventIds.size > maxEntries) {
            val oldest = claimedEventIds.keys.iterator().next()
            claimedEventIds.remove(oldest)
        }
    }

    private fun persistLocked() {
        backingStore?.save(LinkedHashMap(claimedEventIds))
    }

    /**
     * Atomically claims notification rights for [eventId] (or deterministic [fallbackKey] when
     * [eventId] is blank/missing).
     *
     * Policy (#465):
     * - Blank/missing [eventId] with no [fallbackKey] fails closed (`false`) so blank IDs
     *   cannot silently bypass deduplication.
     * - Non-blank keys return `true` on the first active claim and `false` on duplicates
     *   until the entry expires ([ttlMs]) or is released via [releaseClaim].
     */
    @Synchronized
    fun tryClaim(
        eventId: String?,
        nowEpochMs: Long = System.currentTimeMillis(),
        fallbackKey: String? = null
    ): Boolean {
        val key = resolveDedupKey(eventId, fallbackKey) ?: return false
        pruneLocked(nowEpochMs)
        if (claimedEventIds.containsKey(key)) return false
        claimedEventIds[key] = nowEpochMs
        pruneLocked(nowEpochMs)
        persistLocked()
        return true
    }

    /**
     * Releases a previously reserved claim (e.g. when permission is missing or `notify()` throws)
     * so a retry or alternate delivery channel can still notify the user (#465 B1).
     */
    @Synchronized
    fun releaseClaim(eventId: String?, fallbackKey: String? = null) {
        val key = resolveDedupKey(eventId, fallbackKey) ?: return
        if (claimedEventIds.remove(key) != null) {
            persistLocked()
        }
    }

    /**
     * Records cards already rendered/displayed in the foreground UI so a subsequent background
     * FCM wake-up for the same event does not fire a duplicate notification (#465 B3).
     */
    @Synchronized
    fun claimDisplayed(
        eventIds: Collection<String>,
        nowEpochMs: Long = System.currentTimeMillis()
    ) {
        if (eventIds.isEmpty()) return
        pruneLocked(nowEpochMs)
        var changed = false
        for (raw in eventIds) {
            val key = resolveDedupKey(raw, null) ?: continue
            if (!claimedEventIds.containsKey(key)) {
                claimedEventIds[key] = nowEpochMs
                changed = true
            }
        }
        if (changed) {
            pruneLocked(nowEpochMs)
            persistLocked()
        }
    }

    @Synchronized
    fun hasClaimed(
        eventId: String?,
        nowEpochMs: Long = System.currentTimeMillis(),
        fallbackKey: String? = null
    ): Boolean {
        val key = resolveDedupKey(eventId, fallbackKey) ?: return false
        pruneLocked(nowEpochMs)
        return claimedEventIds.containsKey(key)
    }

    @Synchronized
    fun size(nowEpochMs: Long = System.currentTimeMillis()): Int {
        pruneLocked(nowEpochMs)
        return claimedEventIds.size
    }

    @Synchronized
    fun clear() {
        claimedEventIds.clear()
        backingStore?.clear()
    }

    companion object {
        const val DEFAULT_MAX_ENTRIES = 512
        const val DEFAULT_TTL_MS = 24L * 60L * 60L * 1000L

        fun resolveDedupKey(eventId: String?, fallbackKey: String? = null): String? {
            val trimmedId = eventId?.trim().orEmpty()
            if (trimmedId.isNotEmpty()) return trimmedId
            val trimmedFallback = fallbackKey?.trim().orEmpty()
            if (trimmedFallback.isNotEmpty()) return "fallback:$trimmedFallback"
            return null
        }
    }
}

data class PendingLocalNotification(
    val eventId: String,
    val timeoutAfterMs: Long?,
    val finalTier: String? = null
)

/**
 * Pure policy deciding which newly arrived WebSocket pending events should raise a local
 * notification while Sentinel is backgrounded (#464, #465).
 *
 * Does NOT consume dedup claims — claims are committed only when notification posting succeeds
 * via [ApprovalNotifier.postWithDedup] / [ApprovalNotifier.showWakeupNotification] (#465 B1).
 */
data class CachedAutopilotSnapshot(
    val endpoint: String?,
    val status: AutopilotStatusResponse?,
    val fetchedAtEpochMs: Long
)

object BackgroundWsNotificationPolicy {
    /** Maximum age before cached Autopilot status is re-fetched on background Green WS arrival (#541 R2). */
    const val AUTOPILOT_STATUS_CACHE_TTL_MS: Long = 20_000L

    /** Bounded timeout for on-demand Autopilot status fetch on background Green WS arrival (#541 R2). */
    const val BACKGROUND_AUTOPILOT_FETCH_TIMEOUT_MS: Long = 3_000L

    /**
     * Mirrors server-side Green push suppression (#541): suppress Green background local
     * notifications strictly when Autopilot is enabled AND `ignore_green_notifications` is ON.
     */
    fun shouldSuppressGreenNotifications(
        autopilotEnabled: Boolean,
        ignoreGreenNotifications: Boolean
    ): Boolean = autopilotEnabled && ignoreGreenNotifications

    fun shouldSuppressGreenNotifications(status: AutopilotStatusResponse?): Boolean {
        if (status == null) return false
        return shouldSuppressGreenNotifications(
            autopilotEnabled = status.mode != AutopilotMode.OFF,
            ignoreGreenNotifications = status.ignoreGreenNotifications
        )
    }

    fun isCachedAutopilotFresh(
        cache: CachedAutopilotSnapshot?,
        activeEndpoint: String?,
        nowEpochMs: Long,
        ttlMs: Long = AUTOPILOT_STATUS_CACHE_TTL_MS
    ): Boolean {
        val trimmedEndpoint = activeEndpoint?.trim()?.takeIf { it.isNotEmpty() } ?: return false
        if (cache == null || cache.status == null) return false
        if (cache.endpoint?.trim() != trimmedEndpoint) return false
        val ageMs = nowEpochMs - cache.fetchedAtEpochMs
        return ageMs in 0L..ttlMs
    }

    /**
     * Resolves whether Green (`RiskLevel.NONE`) notifications should be suppressed for a
     * background WS event batch (#541 R2).
     *
     * When the cached status is null, belongs to a different endpoint, or is older than
     * [cacheTtlMs], awaits a bounded [fetchAutopilotStatus] call before deciding.
     */
    suspend fun resolveSuppressGreenForBackgroundBatch(
        activeEndpoint: String?,
        cachedStatus: CachedAutopilotSnapshot?,
        nowEpochMs: Long = System.currentTimeMillis(),
        cacheTtlMs: Long = AUTOPILOT_STATUS_CACHE_TTL_MS,
        fetchTimeoutMs: Long = BACKGROUND_AUTOPILOT_FETCH_TIMEOUT_MS,
        fetchAutopilotStatus: suspend () -> AutopilotStatusResponse?
    ): Boolean {
        val trimmedEndpoint = activeEndpoint?.trim()?.takeIf { it.isNotEmpty() }
        val matchingCached = if (trimmedEndpoint != null && cachedStatus?.endpoint?.trim() == trimmedEndpoint) {
            cachedStatus
        } else {
            null
        }
        if (isCachedAutopilotFresh(matchingCached, trimmedEndpoint, nowEpochMs, cacheTtlMs)) {
            return shouldSuppressGreenNotifications(matchingCached?.status)
        }
        val fetched = withTimeoutOrNull(fetchTimeoutMs) {
            runCatching { fetchAutopilotStatus() }.getOrNull()
        }
        val resolvedStatus = fetched ?: matchingCached?.status
        return shouldSuppressGreenNotifications(resolvedStatus)
    }

    /**
     * Dispatches background WS local notifications (#541 R2):
     * - Non-Green (`ORANGE`, `RED`) events are emitted immediately via [onNotify] without
     *   blocking on any Autopilot status network fetch.
     * - Pending Green (`NONE`) events await [resolveSuppressGreenForBackgroundBatch] when
     *   the cached Autopilot status is missing, endpoint-mismatched, or stale.
     */
    suspend fun dispatchBackgroundNotifications(
        newPending: List<GateEvent>,
        isForeground: Boolean,
        activeEndpoint: String?,
        cachedStatus: CachedAutopilotSnapshot?,
        nowEpochMs: Long = System.currentTimeMillis(),
        cacheTtlMs: Long = AUTOPILOT_STATUS_CACHE_TTL_MS,
        fetchTimeoutMs: Long = BACKGROUND_AUTOPILOT_FETCH_TIMEOUT_MS,
        dedupTracker: NotificationDedupTracker = ApprovalNotifier.dedupTracker,
        isStillBackground: () -> Boolean = { true },
        fetchAutopilotStatus: suspend () -> AutopilotStatusResponse?,
        onNotify: (PendingLocalNotification) -> Unit
    ) {
        if (isForeground || newPending.isEmpty()) return
        val nonGreenEvents = newPending.filter { it.status == EventStatus.PENDING && it.risk != RiskLevel.NONE }
        if (nonGreenEvents.isNotEmpty()) {
            selectEventsToNotify(
                newPending = nonGreenEvents,
                isForeground = false,
                nowEpochMs = nowEpochMs,
                dedupTracker = dedupTracker,
                suppressGreenNotifications = false
            ).forEach(onNotify)
        }
        val greenEvents = newPending.filter { it.status == EventStatus.PENDING && it.risk == RiskLevel.NONE }
        if (greenEvents.isEmpty()) return
        val suppressGreen = resolveSuppressGreenForBackgroundBatch(
            activeEndpoint = activeEndpoint,
            cachedStatus = cachedStatus,
            nowEpochMs = nowEpochMs,
            cacheTtlMs = cacheTtlMs,
            fetchTimeoutMs = fetchTimeoutMs,
            fetchAutopilotStatus = fetchAutopilotStatus
        )
        if (!suppressGreen && isStillBackground()) {
            selectEventsToNotify(
                newPending = greenEvents,
                isForeground = false,
                nowEpochMs = nowEpochMs,
                dedupTracker = dedupTracker,
                suppressGreenNotifications = false
            ).forEach(onNotify)
        }
    }

    fun selectEventsToNotify(
        newPending: List<GateEvent>,
        isForeground: Boolean,
        nowEpochMs: Long = System.currentTimeMillis(),
        dedupTracker: NotificationDedupTracker = ApprovalNotifier.dedupTracker,
        suppressGreenNotifications: Boolean = false
    ): List<PendingLocalNotification> {
        if (isForeground || newPending.isEmpty()) return emptyList()
        val selected = mutableListOf<PendingLocalNotification>()
        val batchSeen = HashSet<String>()
        for (evt in newPending) {
            if (evt.status != EventStatus.PENDING) continue
            if (suppressGreenNotifications && evt.risk == RiskLevel.NONE) continue
            val trimmedId = evt.id.trim()
            if (trimmedId.isEmpty() || !batchSeen.add(trimmedId)) continue
            when (val expiryDecision = ApprovalNotifier.resolveWakeupExpiry(evt.expiry, nowEpochMs)) {
                is WakeupExpiryDecision.Drop -> continue
                is WakeupExpiryDecision.Post -> {
                    if (!dedupTracker.hasClaimed(trimmedId, nowEpochMs)) {
                        selected.add(
                            PendingLocalNotification(
                                eventId = trimmedId,
                                timeoutAfterMs = expiryDecision.timeoutAfterMs,
                                finalTier = NotificationRiskTier.fromRiskLevel(evt.risk).wireValue
                            )
                        )
                    }
                }
            }
        }
        return selected
    }
}

/**
 * Outcome of evaluating optional `expires_at` metadata on an incoming FCM wake-up (#248).
 */
sealed class WakeupExpiryDecision {
    /** Post the generic notification, optionally auto-cancelling after [timeoutAfterMs]. */
    data class Post(val timeoutAfterMs: Long?) : WakeupExpiryDecision()

    /** Drop the wake-up without posting (already expired or malformed `expires_at`). */
    object Drop : WakeupExpiryDecision()
}

/**
 * Wake-up notification channel and builder for Sentinel approval requests (#224, #237).
 *
 * Security / privacy invariant:
 * - Notifications MUST display generic text ONLY ("Sentinel" / "New approval request").
 * - Never include action, target, repo, reason, eventId, or event payload details.
 * - `setPublicVersion` also explicitly carries the generic text so stricter ROMs
 *   never leak content on the lock screen.
 *
 * Delivery invariant (#237):
 * - Each `event_id` is posted under a distinct deterministic notification tag and
 *   `PendingIntent` request code so concurrent pending events never overwrite one another.
 * - `setOnlyAlertOnce(false)` ensures every newly held event alerts per channel settings.
 * - All `NotificationManager` / `NotificationManagerCompat` side-effect calls are wrapped
 *   in `runCatching` so permission TOCTOU or `SecurityException` cannot crash background
 *   services.
 */
object ApprovalNotifier {
    private const val TAG = "SentinelNotify"
    const val CHANNEL_ID = "sentinel_approval_requests"
    const val CHANNEL_NAME = "Approval Requests"
    const val CHANNEL_DESCRIPTION = "Alerts when a new approval request arrives"
    const val NOTIFICATION_ID = 22401
    const val EXTRA_EVENT_ID = "sentinel_event_id"
    const val FALLBACK_NOTIFICATION_TAG = "sentinel_event_generic"
    private const val EVENT_TAG_PREFIX = "sentinel_event_"
    private const val MAX_SANITIZED_TAG_LENGTH = 48

    val dedupTracker = NotificationDedupTracker()

    const val GENERIC_TITLE = "Sentinel"
    const val GENERIC_TITLE_GREEN = "🟢 Sentinel · Green"
    const val GENERIC_TITLE_ORANGE = "🟠 Sentinel · Orange"
    const val GENERIC_TITLE_RED = "🔴 Sentinel · Red"
    const val GENERIC_TEXT = "New approval request"

    const val ACCENT_COLOR_GREEN: Int = 0xFF22C55E.toInt()
    const val ACCENT_COLOR_ORANGE: Int = 0xFFF59E0B.toInt()
    const val ACCENT_COLOR_RED: Int = 0xFFEF4444.toInt()

    fun titleResIdForTier(tier: NotificationRiskTier?): Int =
        when (tier) {
            NotificationRiskTier.GREEN -> R.string.notif_wakeup_title_green
            NotificationRiskTier.ORANGE -> R.string.notif_wakeup_title_orange
            NotificationRiskTier.RED -> R.string.notif_wakeup_title_red
            null -> R.string.notif_wakeup_title
        }

    fun resolveNotificationStyle(
        context: Context,
        finalTier: String? = null
    ): NotificationStyle =
        resolveNotificationStyle(finalTier) { resId -> context.getString(resId) }

    fun resolveNotificationStyle(
        finalTier: String?,
        stringResolver: (Int) -> String
    ): NotificationStyle {
        val tier = NotificationRiskTier.fromWire(finalTier)
        val base = resolveNotificationStyle(tier)
        return base.copy(
            title = stringResolver(titleResIdForTier(tier)),
            text = stringResolver(R.string.notif_wakeup_body)
        )
    }

    fun resolveNotificationStyle(finalTier: String? = null): NotificationStyle =
        resolveNotificationStyle(NotificationRiskTier.fromWire(finalTier))

    fun resolveNotificationStyle(tier: NotificationRiskTier?): NotificationStyle =
        when (tier) {
            NotificationRiskTier.GREEN -> NotificationStyle(
                title = GENERIC_TITLE_GREEN,
                text = GENERIC_TEXT,
                smallIconRes = R.drawable.ic_stat_sentinel_green,
                accentColor = ACCENT_COLOR_GREEN
            )
            NotificationRiskTier.ORANGE -> NotificationStyle(
                title = GENERIC_TITLE_ORANGE,
                text = GENERIC_TEXT,
                smallIconRes = R.drawable.ic_stat_sentinel_orange,
                accentColor = ACCENT_COLOR_ORANGE
            )
            NotificationRiskTier.RED -> NotificationStyle(
                title = GENERIC_TITLE_RED,
                text = GENERIC_TEXT,
                smallIconRes = R.drawable.ic_stat_sentinel_red,
                accentColor = ACCENT_COLOR_RED
            )
            null -> NotificationStyle(
                title = GENERIC_TITLE,
                text = GENERIC_TEXT,
                smallIconRes = R.drawable.ic_stat_sentinel,
                accentColor = null
            )
        }

    fun buildGenericContent(finalTier: String? = null): NotificationContent {
        val style = resolveNotificationStyle(finalTier)
        return NotificationContent(
            title = style.title,
            text = style.text
        )
    }

    /**
     * Parses an RFC 3339 / ISO-8601 timestamp string into epoch milliseconds, or null if
     * blank/invalid. Supports lowercase `t`/`z` and colonless offsets (e.g. `+0000`, `-0500`).
     */
    fun parseExpiryEpochMs(raw: String): Long? = parseRfc3339EpochMs(raw)

    /**
     * Evaluates optional FCM `expires_at` metadata against [nowEpochMs] (#248):
     * - Absent (`null`, legacy server): [WakeupExpiryDecision.Post] with `timeoutAfterMs = null`.
     * - Present and live (`remainingMs > 0`): [WakeupExpiryDecision.Post] with `timeoutAfterMs = remainingMs`.
     * - Present and already expired (`remainingMs <= 0`): [WakeupExpiryDecision.Drop].
     * - Present and blank/unparseable: [WakeupExpiryDecision.Drop] (fail safe).
     */
    fun resolveWakeupExpiry(
        expiresAt: String?,
        nowEpochMs: Long = System.currentTimeMillis()
    ): WakeupExpiryDecision {
        if (expiresAt == null) return WakeupExpiryDecision.Post(timeoutAfterMs = null)
        val expiryMs = parseExpiryEpochMs(expiresAt) ?: return WakeupExpiryDecision.Drop
        if (expiryMs <= nowEpochMs) return WakeupExpiryDecision.Drop
        val remainingMs = if (expiryMs >= 0L && nowEpochMs < 0L && expiryMs > Long.MAX_VALUE + nowEpochMs) {
            Long.MAX_VALUE
        } else {
            expiryMs - nowEpochMs
        }
        return WakeupExpiryDecision.Post(timeoutAfterMs = remainingMs)
    }

    /**
     * Returns a deterministic notification tag for [eventId].
     *
     * Blank/null values map to [FALLBACK_NOTIFICATION_TAG]. Non-blank values include a
     * sanitized prefix plus an 8-hex-character FNV-1a digest of the exact trimmed ID so
     * distinct IDs remain collision-resistant even when they share a long prefix or differ
     * only in punctuation.
     *
     * Note: this tag is strictly an internal `NotificationManager` slot identifier and
     * MUST never be placed in visible notification title/text.
     */
    fun notificationTagForEvent(eventId: String?): String {
        val trimmed = eventId?.trim().orEmpty()
        if (trimmed.isEmpty()) return FALLBACK_NOTIFICATION_TAG
        val sanitized = trimmed
            .replace(Regex("[^A-Za-z0-9._-]"), "_")
            .take(MAX_SANITIZED_TAG_LENGTH)
        val digest = fnv1a32(trimmed).toUInt().toString(16).padStart(8, '0')
        return "${EVENT_TAG_PREFIX}${sanitized}_${digest}"
    }

    /**
     * Returns a deterministic non-negative `PendingIntent` request code for [eventId].
     * Blank/null values use [NOTIFICATION_ID]; non-blank values avoid colliding with
     * [NOTIFICATION_ID].
     */
    fun pendingIntentRequestCodeForEvent(eventId: String?): Int {
        val trimmed = eventId?.trim().orEmpty()
        if (trimmed.isEmpty()) return NOTIFICATION_ID
        val code = fnv1a32(trimmed) and 0x7fffffff
        return if (code == NOTIFICATION_ID) NOTIFICATION_ID + 1 else code
    }

    /**
     * Returns event IDs that were present in [previousIds] and are absent from [nextIds]
     * (decided, expired, or superseded).
     */
    fun removedEventIds(
        previousIds: Collection<String>,
        nextIds: Collection<String>
    ): Set<String> {
        if (previousIds.isEmpty()) return emptySet()
        val remaining = nextIds.toSet()
        return previousIds.filterTo(LinkedHashSet()) { it !in remaining }
    }

    /**
     * Returns active notification tags belonging to Sentinel (`sentinel_event_*`, including
     * [FALLBACK_NOTIFICATION_TAG]) that are NOT associated with any currently pending event
     * in [activePendingIds].
     *
     * Used after an authoritative `status=pending` snapshot so zombie notifications that
     * survived process death (when in-memory previous IDs are empty) are dismissed.
     */
    fun staleNotificationTags(
        activeTags: Collection<String?>,
        activePendingIds: Collection<String>
    ): Set<String> {
        val keepTags = activePendingIds.mapTo(mutableSetOf()) { notificationTagForEvent(it) }
        return activeTags
            .filterNotNull()
            .filterTo(LinkedHashSet()) { tag ->
                tag.startsWith(EVENT_TAG_PREFIX) && tag !in keepTags
            }
    }

    private fun fnv1a32(value: String): Int {
        var hash = 0x811c9dc5.toInt()
        for (byte in value.toByteArray(Charsets.UTF_8)) {
            hash = hash xor (byte.toInt() and 0xff)
            hash *= 0x01000193
        }
        return hash
    }

    fun ensureChannel(context: Context) {
        runCatching {
            val manager = context.getSystemService(NotificationManager::class.java) ?: return
            val channel = NotificationChannel(
                CHANNEL_ID,
                CHANNEL_NAME,
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = CHANNEL_DESCRIPTION
                enableVibration(true)
                lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            }
            manager.createNotificationChannel(channel)
        }.onFailure {
            Log.w(TAG, "Failed to ensure notification channel")
        }
    }

    fun hasNotificationPermission(context: Context): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS
            ) == PackageManager.PERMISSION_GRANTED
        } else {
            true
        }
    }

    fun ensurePersistentDedup(context: Context) {
        runCatching {
            dedupTracker.attachStore(SharedPreferencesNotificationDedupStore(context.applicationContext))
        }.onFailure {
            Log.w(TAG, "Failed to attach persistent notification dedup store")
        }
    }

    /**
     * Pure dedup-and-post coordinator (#465 B1):
     * - Checks [hasPermission] BEFORE claiming so missing permission never consumes a dedup slot.
     * - Atomically reserves the dedup slot and rolls it back if [postAction] returns `false` or throws.
     */
    fun postWithDedup(
        eventId: String?,
        dedupTracker: NotificationDedupTracker = this.dedupTracker,
        nowEpochMs: Long = System.currentTimeMillis(),
        fallbackKey: String? = null,
        hasPermission: () -> Boolean,
        onPostFailure: (Throwable) -> Unit = {},
        postAction: () -> Boolean
    ): Boolean {
        if (!hasPermission()) return false
        if (!dedupTracker.tryClaim(eventId, nowEpochMs, fallbackKey)) return false
        val result = runCatching { postAction() }
        val posted = result.getOrElse { err ->
            onPostFailure(err)
            false
        }
        if (!posted) {
            dedupTracker.releaseClaim(eventId, fallbackKey)
        }
        return posted
    }

    fun showWakeupNotification(
        context: Context,
        eventId: String? = null,
        timeoutAfterMs: Long? = null,
        fallbackKey: String? = null,
        finalTier: String? = null
    ): Boolean {
        ensurePersistentDedup(context)
        ensureChannel(context)
        return postWithDedup(
            eventId = eventId,
            dedupTracker = dedupTracker,
            fallbackKey = fallbackKey,
            hasPermission = { hasNotificationPermission(context) },
            onPostFailure = { Log.w(TAG, "Failed to post wake-up notification") }
        ) {
            val style = resolveNotificationStyle(context, finalTier)
            val tag = notificationTagForEvent(eventId)
            val requestCode = pendingIntentRequestCodeForEvent(eventId)
            val intent = Intent(context, MainActivity::class.java).apply {
                flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
                val trimmedId = eventId?.trim()
                if (!trimmedId.isNullOrEmpty()) {
                    putExtra(EXTRA_EVENT_ID, trimmedId)
                }
            }
            val pendingIntent = PendingIntent.getActivity(
                context,
                requestCode,
                intent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
            )

            val publicBuilder = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(style.smallIconRes)
                .setContentTitle(style.title)
                .setContentText(style.text)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setAutoCancel(true)
            style.accentColor?.let { publicBuilder.setColor(it) }
            val publicVersion = publicBuilder.build()

            val allowVibration = NewCardHaptics.shouldVibrate(context)
            val builder = NotificationCompat.Builder(context, CHANNEL_ID)
                .setSmallIcon(style.smallIconRes)
                .setContentTitle(style.title)
                .setContentText(style.text)
                .setPriority(NotificationCompat.PRIORITY_HIGH)
                .setCategory(NotificationCompat.CATEGORY_MESSAGE)
                .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
                .setPublicVersion(publicVersion)
                .setOnlyAlertOnce(false)
                .setAutoCancel(true)
                .setContentIntent(pendingIntent)
                .setDefaults(if (allowVibration) NotificationCompat.DEFAULT_ALL else NotificationCompat.DEFAULT_LIGHTS)
            style.accentColor?.let { builder.setColor(it) }

            if (timeoutAfterMs != null && timeoutAfterMs > 0L) {
                builder.setTimeoutAfter(timeoutAfterMs)
            }

            val notification = builder.build()
            NotificationManagerCompat.from(context).notify(tag, NOTIFICATION_ID, notification)
            true
        }
    }

    /**
     * Dismisses the notification slot associated with [eventId].
     */
    fun cancelNotification(context: Context, eventId: String?) {
        runCatching {
            NotificationManagerCompat.from(context)
                .cancel(notificationTagForEvent(eventId), NOTIFICATION_ID)
        }.onFailure {
            Log.w(TAG, "Failed to cancel notification")
        }
    }

    /**
     * Dismisses any active `sentinel_event_*` system notifications that are not in
     * [activePendingIds].
     *
     * Call ONLY after an authoritative `status=pending` snapshot succeeds — never when
     * the snapshot fetch fails.
     */
    fun reconcileActiveNotifications(context: Context, activePendingIds: Collection<String>) {
        runCatching {
            val manager = context.getSystemService(NotificationManager::class.java) ?: return
            val activeTags = manager.activeNotifications
                .filter { it.id == NOTIFICATION_ID }
                .map { it.tag }
            val staleTags = staleNotificationTags(activeTags, activePendingIds)
            val compat = NotificationManagerCompat.from(context)
            staleTags.forEach { tag ->
                runCatching { compat.cancel(tag, NOTIFICATION_ID) }
                    .onFailure { Log.w(TAG, "Failed to cancel stale notification") }
            }
        }.onFailure {
            Log.w(TAG, "Failed to reconcile active notifications")
        }
    }

    /**
     * Dismisses all active Sentinel notifications (e.g. on unpair/sign-out).
     */
    fun cancelAllNotifications(context: Context) {
        dedupTracker.clear()
        runCatching {
            NotificationManagerCompat.from(context).cancelAll()
        }.onFailure {
            Log.w(TAG, "Failed to cancel all notifications")
        }
    }
}
