package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.AppIconChoice
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/**
 * Verifies launcher activity-alias component names derive from BuildConfig.APPLICATION_ID
 * so self-hosted builds using -Psentinel.applicationId resolve the right aliases.
 */
class AppIconChoiceTest {

    @Test
    fun aliasClassNamesDeriveFromBuildConfigApplicationId() {
        val appId = BuildConfig.APPLICATION_ID
        assertEquals("$appId.LauncherPushou", AppIconChoice.PUSHOU.aliasClassName)
        assertEquals("$appId.LauncherShaobing", AppIconChoice.SHAOBING.aliasClassName)
    }

    @Test
    fun allEntriesUseBuildConfigApplicationIdPrefix() {
        val prefix = "${BuildConfig.APPLICATION_ID}."
        for (choice in AppIconChoice.entries) {
            assertTrue(
                "Expected ${choice.name} aliasClassName (${choice.aliasClassName}) to start with $prefix",
                choice.aliasClassName.startsWith(prefix)
            )
        }
    }
}
