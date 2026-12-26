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
import com.ttmuse.sentinel.ui.MainActivity

data class NotificationContent(
    val title: String,
    val text: String
)

/**
 * Wake-up notification channel and builder for Sentinel approval requests (#224).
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

    const val GENERIC_TITLE = "Sentinel"
    const val GENERIC_TEXT = "New approval request"

    fun buildGenericContent(): NotificationContent = NotificationContent(
        title = GENERIC_TITLE,
        text = GENERIC_TEXT
    )

    fun ensureChannel(context: Context) {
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
        ensureChannel(context)
        if (!hasNotificationPermission(context)) return

        val content = buildGenericContent()
        val intent = Intent(context, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            context,
            NOTIFICATION_ID,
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
        val notification = NotificationCompat.Builder(context, CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_sentinel)
            .setContentTitle(content.title)
            .setContentText(content.text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_MESSAGE)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setPublicVersion(publicVersion)
            .setAutoCancel(true)
            .setContentIntent(pendingIntent)
            .setDefaults(if (allowVibration) NotificationCompat.DEFAULT_ALL else NotificationCompat.DEFAULT_LIGHTS)
            .build()

        runCatching {
            NotificationManagerCompat.from(context).notify(NOTIFICATION_ID, notification)
        }
    }
}
