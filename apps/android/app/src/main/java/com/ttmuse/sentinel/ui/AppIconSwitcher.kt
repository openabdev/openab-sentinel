package com.ttmuse.sentinel.ui

import android.content.ComponentName
import android.content.Context
import android.content.pm.PackageManager
import com.ttmuse.sentinel.model.AppIconChoice

/**
 * Switches launcher icon between default 鋪首獸面 K and alternate 原版燒餅
 * via Android `activity-alias` components (matching iOS #141).
 */
object AppIconSwitcher {
    fun apply(context: Context, choice: AppIconChoice) {
        val pm = context.packageManager
        val pkg = context.packageName
        AppIconChoice.entries.forEach { entry ->
            val component = ComponentName(pkg, entry.aliasClassName)
            val desired = if (entry == choice) {
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED
            } else {
                PackageManager.COMPONENT_ENABLED_STATE_DISABLED
            }
            val current = pm.getComponentEnabledSetting(component)
            if (current != desired) {
                pm.setComponentEnabledSetting(
                    component,
                    desired,
                    PackageManager.DONT_KILL_APP
                )
            }
        }
    }
}
