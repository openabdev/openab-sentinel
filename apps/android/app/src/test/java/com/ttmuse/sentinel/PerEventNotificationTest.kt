package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.WakeupExpiryDecision
import java.time.Instant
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

    @Test
    fun resolveWakeupExpiryDropsAlreadyExpired() {
        val nowMs = 1_750_000_000_000L
        val past = Instant.ofEpochMilli(nowMs - 5_000L).toString()
        val exact = Instant.ofEpochMilli(nowMs).toString()

        assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(past, nowMs))
        assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(exact, nowMs))
    }

    @Test
    fun resolveWakeupExpiryPostsLiveWithRemainingTimeout() {
        val nowMs = 1_750_000_000_000L
        val future = Instant.ofEpochMilli(nowMs + 123_456L).toString()

        val decision = ApprovalNotifier.resolveWakeupExpiry(future, nowMs)
        assertEquals(WakeupExpiryDecision.Post(timeoutAfterMs = 123_456L), decision)
    }

    @Test
    fun resolveWakeupExpiryFallsBackForLegacyAbsentField() {
        val nowMs = 1_750_000_000_000L
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = null),
            ApprovalNotifier.resolveWakeupExpiry(null, nowMs)
        )
    }

    @Test
    fun resolveWakeupExpiryFailsSafeOnMalformedOrBlankValues() {
        val nowMs = 1_750_000_000_000L
        for (bad in listOf("", "   ", "not-a-timestamp", "2026-99-99T00:00:00Z")) {
            assertEquals(WakeupExpiryDecision.Drop, ApprovalNotifier.resolveWakeupExpiry(bad, nowMs))
        }
    }

    @Test
    fun resolveWakeupExpirySupportsLowercaseAndColonlessOffsets() {
        val nowMs = Instant.parse("2026-12-27T00:00:00Z").toEpochMilli()
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 60_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-27t00:01:00z", nowMs)
        )
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 90_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-27T00:01:30+0000", nowMs)
        )
        assertEquals(
            WakeupExpiryDecision.Post(timeoutAfterMs = 120_000L),
            ApprovalNotifier.resolveWakeupExpiry("2026-12-26T19:02:00-0500", nowMs)
        )
    }

    @Test
    fun resolveWakeupExpiryDropsExtremePastWithoutUnderflowAndMatchesGateEvent() {
        val extremePast = Instant.ofEpochMilli(Long.MIN_VALUE).toString()
        val sampleNowValues = listOf(1_000L, 1_750_000_000_000L, Long.MAX_VALUE)

        for (nowMs in sampleNowValues) {
            val event = GateEvent(
                id = "evt-extreme-past",
                caller = "caller",
                target = "target",
                action = "action",
                title = "title",
                reason = "reason",
                expiry = extremePast
            )
            assertEquals(
                "Expected Drop for expiry=$extremePast at nowMs=$nowMs",
                WakeupExpiryDecision.Drop,
                ApprovalNotifier.resolveWakeupExpiry(extremePast, nowMs)
            )
            assertTrue(
                "Expected GateEvent.isExpired == true for expiry=$extremePast at nowMs=$nowMs",
                event.isExpired(nowMs)
            )
        }
    }

    @Test
    fun resolveWakeupExpirySaturatesPositiveOverflowAndMatchesGateEvent() {
        val epochZero = Instant.ofEpochMilli(0L).toString()
        val extremeFuture = Instant.ofEpochMilli(Long.MAX_VALUE).toString()

        val overflowCases = listOf(
            epochZero to Long.MIN_VALUE,
            extremeFuture to Long.MIN_VALUE,
            extremeFuture to -1_000L
        )

        for ((expiry, nowMs) in overflowCases) {
            val event = GateEvent(
                id = "evt-extreme-future",
                caller = "caller",
                target = "target",
                action = "action",
                title = "title",
                reason = "reason",
                expiry = expiry
            )
            assertEquals(
                "Expected saturated Post(Long.MAX_VALUE) for expiry=$expiry at nowMs=$nowMs",
                WakeupExpiryDecision.Post(timeoutAfterMs = Long.MAX_VALUE),
                ApprovalNotifier.resolveWakeupExpiry(expiry, nowMs)
            )
            assertFalse(
                "Expected GateEvent.isExpired == false for expiry=$expiry at nowMs=$nowMs",
                event.isExpired(nowMs)
            )
        }
    }
}
