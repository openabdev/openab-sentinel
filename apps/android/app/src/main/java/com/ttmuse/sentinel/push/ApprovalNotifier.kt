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
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import com.ttmuse.sentinel.R
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.ui.MainActivity

data class NotificationContent(
    val title: String,
    val text: String
)

/**
 * Wake-up notification channel and builder for Sentinel approval requests (#224, #245).
 *
 * Security / privacy invariant:
 * - Notifications MUST display generic text ONLY ("Sentinel" / "New approval request").
 * - Never include action, target, repo, reason, or event payload details.
 * - `setPublicVersion` also explicitly carries the generic text so stricter ROMs
 *   never leak content on the lock screen.
 */
object ApprovalNotifier {
    const val CHANNEL_ID = "sentinel_approval_requests"
    const val CHANNEL_NAME = "Approval Requests"
    const val CHANNEL_DESCRIPTION = "Alerts when a new approval request arrives"
    const val NOTIFICATION_ID = 22401

    const val CHANNEL_ID_RED = "sentinel_critical_red"
    const val CHANNEL_NAME_RED = "Critical Approval Requests"
    const val CHANNEL_DESCRIPTION_RED = "High-priority alerts for critical (Red) approval requests"
    const val GROUP_KEY_RED = "sentinel_critical_red_group"
    const val NOTIFICATION_ID_RED_ESCALATION = 22402

    const val GENERIC_TITLE = "Sentinel"
    const val GENERIC_TEXT = "New approval request"

    fun buildGenericContent(): NotificationContent = NotificationContent(
        title = GENERIC_TITLE,
        text = GENERIC_TEXT
    )

    fun channelIdForRisk(risk: String?): String =
        if (risk.equals(RiskLevel.RED.wireValue, ignoreCase = true)) {
            CHANNEL_ID_RED
        } else {
            CHANNEL_ID
        }

    fun ensureChannel(context: Context) {
        val manager = context.getSystemService(NotificationManager::class.java) ?: return
        val standardChannel = NotificationChannel(
            CHANNEL_ID,
            CHANNEL_NAME,
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = CHANNEL_DESCRIPTION
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        val redChannel = NotificationChannel(
            CHANNEL_ID_RED,
            CHANNEL_NAME_RED,
            NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = CHANNEL_DESCRIPTION_RED
            enableVibration(true)
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
        }
        manager.createNotificationChannel(standardChannel)
        manager.createNotificationChannel(redChannel)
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

    fun showWakeupNotification(context: Context) {
        showNotification(
            context = context,
            channelId = CHANNEL_ID,
            notificationId = NOTIFICATION_ID,
            groupKey = null
        )
    }

    fun showRedEscalationNotification(context: Context) {
        showNotification(
            context = context,
            channelId = CHANNEL_ID_RED,
            notificationId = NOTIFICATION_ID_RED_ESCALATION,
            groupKey = GROUP_KEY_RED
        )
    }

    private fun showNotification(
        context: Context,
        channelId: String,
        notificationId: Int,
        groupKey: String?
    ) {
        ensureChannel(context)
        if (!hasNotificationPermission(context)) return

        val content = buildGenericContent()
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            notificationId,
            intent,
            PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val publicVersion = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_stat_sentinel)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .build()

        val allowVibration = NewCardHaptics.shouldVibrate(context)
        val builder = NotificationCompat.Builder(context, channelId)
            .setSmallIcon(R.drawable.ic_stat_sentinel)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setPublicVersion(publicVersion)
            .setAutoCancel(true)
            .setOnlyAlertOnce(false)
            .setGroupAlertBehavior(NotificationCompat.GROUP_ALERT_ALL)
            .setContentIntent(pendingIntent)
            .setDefaults(if (allowVibration) NotificationCompat.DEFAULT_ALL else NotificationCompat.DEFAULT_LIGHTS)

        if (!groupKey.isNullOrBlank()) {
            builder.setGroup(groupKey)
        }

        runCatching {
            NotificationManagerCompat.from(context).notify(notificationId, builder.build())
        }
    }
}
