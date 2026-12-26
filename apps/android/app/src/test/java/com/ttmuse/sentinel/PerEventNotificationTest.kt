package com.ttmuse.sentinel

import com.ttmuse.sentinel.push.ApprovalNotifier
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PerEventNotificationTest {

    @Test
    fun distinctEventIdsProduceDistinctTagsAndRequestCodes() {
        val ids = listOf("evt-alpha-001", "evt-beta-002", "evt-gamma-003", "evt-delta-004")
        val tags = ids.map { ApprovalNotifier.notificationTagForEvent(it) }
        val requestCodes = ids.map { ApprovalNotifier.pendingIntentRequestCodeForEvent(it) }

        assertEquals(ids.size, tags.toSet().size)
        assertEquals(ids.size, requestCodes.toSet().size)
        assertTrue(requestCodes.all { it >= 0 && it != ApprovalNotifier.NOTIFICATION_ID })
        assertTrue(tags.none { it == ApprovalNotifier.FALLBACK_NOTIFICATION_TAG })
    }

    @Test
    fun sameEventIdProducesDeterministicTagAndRequestCode() {
        val id = "evt-stable-42"
        assertEquals(
            ApprovalNotifier.notificationTagForEvent(id),
            ApprovalNotifier.notificationTagForEvent(id)
        )
        assertEquals(
            ApprovalNotifier.notificationTagForEvent(id),
            ApprovalNotifier.notificationTagForEvent("  $id  ")
        )
        assertEquals(
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id),
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id)
        )
        assertEquals(
            ApprovalNotifier.pendingIntentRequestCodeForEvent(id),
            ApprovalNotifier.pendingIntentRequestCodeForEvent("  $id  ")
        )
    }

    @Test
    fun punctuationVariantsAndLongSharedPrefixesDoNotCollide() {
        val colonTag = ApprovalNotifier.notificationTagForEvent("evt:a")
        val slashTag = ApprovalNotifier.notificationTagForEvent("evt/a")
        assertNotEquals(colonTag, slashTag)

        val prefix = "a".repeat(80)
        val longTag1 = ApprovalNotifier.notificationTagForEvent("${prefix}-1")
        val longTag2 = ApprovalNotifier.notificationTagForEvent("${prefix}-2")
        assertNotEquals(longTag1, longTag2)
    }

    @Test
    fun nullAndBlankEventIdsUseFallbackTagAndDefaultRequestCode() {
        for (value in listOf(null, "", "   ")) {
            assertEquals(
                ApprovalNotifier.FALLBACK_NOTIFICATION_TAG,
                ApprovalNotifier.notificationTagForEvent(value)
            )
            assertEquals(
                ApprovalNotifier.NOTIFICATION_ID,
                ApprovalNotifier.pendingIntentRequestCodeForEvent(value)
            )
        }
    }

    @Test
    fun genericNotificationContentNeverLeaksEventIdOrPayload() {
        val sensitive = "evt-secret-repo-delete-label-999"
        // Computing tag for sensitive event ID must not affect visible notification content.
        val tag = ApprovalNotifier.notificationTagForEvent(sensitive)
        assertTrue(tag.isNotBlank())

        val content = ApprovalNotifier.buildGenericContent()
        assertEquals(ApprovalNotifier.GENERIC_TITLE, content.title)
        assertEquals(ApprovalNotifier.GENERIC_TEXT, content.text)
        assertFalse(content.title.contains(sensitive))
        assertFalse(content.text.contains(sensitive))
        assertFalse(content.title.contains("delete", ignoreCase = true))
        assertFalse(content.text.contains("delete", ignoreCase = true))
    }

    @Test
    fun removedEventIdsIdentifiesDecidedExpiredAndSupersededEvents() {
        val previous = listOf("evt-keep", "evt-decided", "evt-expired", "evt-superseded")
        val reconciled = listOf("evt-keep", "evt-new")

        val removed = ApprovalNotifier.removedEventIds(previous, reconciled)
        assertEquals(setOf("evt-decided", "evt-expired", "evt-superseded"), removed)

        assertTrue(ApprovalNotifier.removedEventIds(emptyList(), reconciled).isEmpty())
        assertTrue(ApprovalNotifier.removedEventIds(previous, previous).isEmpty())
    }

    @Test
    fun staleNotificationTagsReconcilesZombiesAfterProcessDeath() {
        val activePendingTag = ApprovalNotifier.notificationTagForEvent("evt-still-pending")
        val zombieTag = ApprovalNotifier.notificationTagForEvent("evt-decided-while-dead")
        val activeTagsFromOs = listOf(
            activePendingTag,
            zombieTag,
            ApprovalNotifier.FALLBACK_NOTIFICATION_TAG,
            "other_channel_notification",
            null
        )
        // Simulate process recreation: no in-memory previousPendingIds, only OS active tags
        // vs authoritative snapshot containing evt-still-pending.
        val stale = ApprovalNotifier.staleNotificationTags(
            activeTags = activeTagsFromOs,
            activePendingIds = listOf("evt-still-pending")
        )
        assertEquals(
            setOf(zombieTag, ApprovalNotifier.FALLBACK_NOTIFICATION_TAG),
            stale
        )
        assertFalse(stale.contains(activePendingTag))
        assertFalse(stale.contains("other_channel_notification"))
    }

    @Test
    fun staleNotificationTagsCancelsAllSentinelTagsWhenSnapshotEmpty() {
        val tagA = ApprovalNotifier.notificationTagForEvent("evt-a")
        val tagB = ApprovalNotifier.notificationTagForEvent("evt-b")
        val stale = ApprovalNotifier.staleNotificationTags(
            activeTags = listOf(tagA, tagB, "unrelated_tag"),
            activePendingIds = emptyList()
        )
        assertEquals(setOf(tagA, tagB), stale)
    }
}
