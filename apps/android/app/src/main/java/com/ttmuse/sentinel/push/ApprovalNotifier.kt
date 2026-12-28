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
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.parseRfc3339EpochMs
import com.ttmuse.sentinel.ui.MainActivity

data class NotificationContent(
    val title: String,
    val text: String
)

/**
 * Bounded, thread-safe per-`event_id` notification deduplication tracker shared between
 * background WebSocket local notifications and FCM wake-up notifications (#464).
 */
class NotificationDedupTracker(
    private val maxEntries: Int = 512
) {
    private val claimedEventIds = LinkedHashSet<String>()

    /**
     * Atomically claims notification rights for [eventId].
     * - Null/blank IDs cannot be deduplicated and always return `true`.
     * - Non-blank trimmed IDs return `true` on the first claim and `false` on duplicates.
     */
    @Synchronized
    fun tryClaim(eventId: String?): Boolean {
        val trimmed = eventId?.trim().orEmpty()
        if (trimmed.isEmpty()) return true
        if (!claimedEventIds.add(trimmed)) return false
        while (claimedEventIds.size > maxEntries) {
            val oldest = claimedEventIds.iterator().next()
            claimedEventIds.remove(oldest)
        }
        return true
    }

    @Synchronized
    fun hasClaimed(eventId: String?): Boolean {
        val trimmed = eventId?.trim().orEmpty()
        if (trimmed.isEmpty()) return false
        return trimmed in claimedEventIds
    }

    @Synchronized
    fun clear() {
        claimedEventIds.clear()
    }
}

data class PendingLocalNotification(
    val eventId: String,
    val timeoutAfterMs: Long?
)

/**
 * Pure policy deciding which newly arrived WebSocket pending events should raise a local
 * notification while Sentinel is backgrounded (#464).
 */
object BackgroundWsNotificationPolicy {
    fun selectEventsToNotify(
        newPending: List<GateEvent>,
        isForeground: Boolean,
        nowEpochMs: Long = System.currentTimeMillis(),
        dedupTracker: NotificationDedupTracker = ApprovalNotifier.dedupTracker
    ): List<PendingLocalNotification> {
        if (isForeground || newPending.isEmpty()) return emptyList()
        val selected = mutableListOf<PendingLocalNotification>()
        for (evt in newPending) {
            if (evt.status != EventStatus.PENDING) continue
            when (val expiryDecision = ApprovalNotifier.resolveWakeupExpiry(evt.expiry, nowEpochMs)) {
                is WakeupExpiryDecision.Drop -> continue
                is WakeupExpiryDecision.Post -> {
                    if (dedupTracker.tryClaim(evt.id)) {
                        selected.add(
                            PendingLocalNotification(
                                eventId = evt.id,
                                timeoutAfterMs = expiryDecision.timeoutAfterMs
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
    const val GENERIC_TEXT = "New approval request"

    fun buildGenericContent(): NotificationContent = NotificationContent(
        title = GENERIC_TITLE,
        text = GENERIC_TEXT
    )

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

    fun showWakeupNotification(
        context: Context,
        eventId: String? = null,
        timeoutAfterMs: Long? = null,
        alreadyClaimed: Boolean = false
    ): Boolean {
        ensureChannel(context)
        if (!hasNotificationPermission(context)) return false
        if (!alreadyClaimed && !dedupTracker.tryClaim(eventId)) return false

        val content = buildGenericContent()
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

        val publicVersion = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_sentinel)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .build()

        val allowVibration = NewCardHaptics.shouldVibrate(context)
        val builder = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_sentinel)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setPublicVersion(publicVersion)
            .setOnlyAlertOnce(false)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .setDefaults(if (allowVibration) NotificationCompat.DEFAULT_ALL else NotificationCompat.DEFAULT_LIGHTS)

        if (timeoutAfterMs != null && timeoutAfterMs > 0L) {
            builder.setTimeoutAfter(timeoutAfterMs)
        }

        val notification = builder.build()
        return runCatching {
            NotificationManagerCompat.from(context).notify(tag, NOTIFICATION_ID, notification)
            true
        }.onFailure {
            Log.w(TAG, "Failed to post wake-up notification")
        }.getOrDefault(false)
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
