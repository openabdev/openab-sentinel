package com.ttmuse.sentinel

import com.ttmuse.sentinel.push.SentinelMessagingService
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class SentinelMessagingServiceWiringTest {

    private val nowMs = Instant.parse("2026-12-27T01:00:00Z").toEpochMilli()

    @Test
    fun missingTypeFailsClosed() {
        for (isForeground in listOf(false, true)) {
            var notifyCalled = false
            var foregroundCalled = false
            var nonWakeupCalled = false

            SentinelMessagingService.handleWakeupData(
                data = mapOf("event_id" to "evt-1"),
                isForeground = isForeground,
                nowEpochMs = nowMs,
                onNotify = { _, _ -> notifyCalled = true },
                onForegroundRefresh = { foregroundCalled = true },
                onNonWakeup = { nonWakeupCalled = true }
            )

            assertFalse("Expected no notify for isForeground=$isForeground", notifyCalled)
            assertFalse("Expected no foreground refresh for isForeground=$isForeground", foregroundCalled)
            assertTrue("Expected onNonWakeup for isForeground=$isForeground", nonWakeupCalled)
        }
    }

    @Test
    fun unknownAndBlankTypeFailClosed() {
        for (isForeground in listOf(false, true)) {
            for (badType in listOf("", "   ", "approval_wakeup ", "other_event", "APPROVAL_WAKEUP")) {
                var notifyCalled = false
                var foregroundCalled = false
                var nonWakeupCalled = false

                SentinelMessagingService.handleWakeupData(
                    data = mapOf("type" to badType, "event_id" to "evt-1"),
                    isForeground = isForeground,
                    nowEpochMs = nowMs,
                    onNotify = { _, _ -> notifyCalled = true },
                    onForegroundRefresh = { foregroundCalled = true },
                    onNonWakeup = { nonWakeupCalled = true }
                )

                assertFalse("Expected no notify for isForeground=$isForeground type=<$badType>", notifyCalled)
                assertFalse("Expected no foreground refresh for isForeground=$isForeground type=<$badType>", foregroundCalled)
                assertTrue("Expected onNonWakeup for isForeground=$isForeground type=<$badType>", nonWakeupCalled)
            }
        }
    }

    @Test
    fun foregroundTriggersRefreshAndNeverNotifies() {
        var notifyCalled = false
        var foregroundRefreshCount = 0

        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-fg",
                "expires_at" to "2026-12-27T01:05:00Z"
            ),
            isForeground = true,
            nowEpochMs = nowMs,
            onNotify = { _, _ -> notifyCalled = true },
            onForegroundRefresh = { foregroundRefreshCount += 1 }
        )

        assertFalse(notifyCalled)
        assertEquals(1, foregroundRefreshCount)
    }

    @Test
    fun foregroundTriggersRefreshEvenWhenExpiresAtIsPastOrMalformed() {
        for (expiresAt in listOf("2026-12-27T00:59:59Z", "not-a-timestamp", "")) {
            var notifyCalled = false
            var foregroundRefreshCount = 0
            var expiredOrInvalidCalled = false

            SentinelMessagingService.handleWakeupData(
                data = mapOf(
                    "type" to SentinelMessagingService.WAKEUP_TYPE,
                    "event_id" to "evt-fg-exp",
                    "expires_at" to expiresAt
                ),
                isForeground = true,
                nowEpochMs = nowMs,
                onNotify = { _, _ -> notifyCalled = true },
                onForegroundRefresh = { foregroundRefreshCount += 1 },
                onExpiredOrInvalid = { expiredOrInvalidCalled = true }
            )

            assertFalse("Expected no notify for expires_at=<$expiresAt>", notifyCalled)
            assertFalse("Expected no drop callback in foreground for expires_at=<$expiresAt>", expiredOrInvalidCalled)
            assertEquals("Expected refresh for expires_at=<$expiresAt>", 1, foregroundRefreshCount)
        }
    }

    @Test
    fun backgroundDropsExpiredWakeup() {
        for (expiredAt in listOf("2026-12-27T00:59:59Z", "2026-12-27T01:00:00Z")) {
            var notifyCalled = false
            var foregroundCalled = false
            var expiredOrInvalidCalled = false

            SentinelMessagingService.handleWakeupData(
                data = mapOf(
                    "type" to SentinelMessagingService.WAKEUP_TYPE,
                    "event_id" to "evt-expired",
                    "expires_at" to expiredAt
                ),
                isForeground = false,
                nowEpochMs = nowMs,
                onNotify = { _, _ -> notifyCalled = true },
                onForegroundRefresh = { foregroundCalled = true },
                onExpiredOrInvalid = { expiredOrInvalidCalled = true }
            )

            assertFalse("Expected no notify for expired=<$expiredAt>", notifyCalled)
            assertFalse(foregroundCalled)
            assertTrue("Expected onExpiredOrInvalid for expired=<$expiredAt>", expiredOrInvalidCalled)
        }
    }

    @Test
    fun backgroundDropsMalformedAndBlankExpiresAt() {
        for (badExpiresAt in listOf("", "   ", "not-a-timestamp", "2026-13-45T99:99:99Z")) {
            var notifyCalled = false
            var foregroundCalled = false
            var expiredOrInvalidCalled = false

            SentinelMessagingService.handleWakeupData(
                data = mapOf(
                    "type" to SentinelMessagingService.WAKEUP_TYPE,
                    "event_id" to "evt-bad-exp",
                    "expires_at" to badExpiresAt
                ),
                isForeground = false,
                nowEpochMs = nowMs,
                onNotify = { _, _ -> notifyCalled = true },
                onForegroundRefresh = { foregroundCalled = true },
                onExpiredOrInvalid = { expiredOrInvalidCalled = true }
            )

            assertFalse("Expected no notify for expires_at=<$badExpiresAt>", notifyCalled)
            assertFalse(foregroundCalled)
            assertTrue("Expected onExpiredOrInvalid for expires_at=<$badExpiresAt>", expiredOrInvalidCalled)
        }
    }

    @Test
    fun backgroundNotifiesWithRemainingMsForLiveExpiresAt() {
        var notifiedEventId: String? = null
        var notifiedTimeoutMs: Long? = null
        var notifyCount = 0
        var foregroundCalled = false
        var expiredOrInvalidCalled = false

        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-live-1",
                "expires_at" to "2026-12-27T01:02:30Z"
            ),
            isForeground = false,
            nowEpochMs = nowMs,
            onNotify = { eventId, timeoutAfterMs ->
                notifyCount += 1
                notifiedEventId = eventId
                notifiedTimeoutMs = timeoutAfterMs
            },
            onForegroundRefresh = { foregroundCalled = true },
            onExpiredOrInvalid = { expiredOrInvalidCalled = true }
        )

        assertEquals(1, notifyCount)
        assertEquals("evt-live-1", notifiedEventId)
        assertEquals(150_000L, notifiedTimeoutMs)
        assertFalse(foregroundCalled)
        assertFalse(expiredOrInvalidCalled)
    }

    @Test
    fun backgroundNotifiesWithNullTimeoutWhenExpiresAtAbsent() {
        var notifiedEventId: String? = null
        var notifiedTimeoutMs: Long? = -1L
        var notifyCount = 0
        var foregroundCalled = false

        SentinelMessagingService.handleWakeupData(
            data = mapOf(
                "type" to SentinelMessagingService.WAKEUP_TYPE,
                "event_id" to "evt-legacy-1"
            ),
            isForeground = false,
            nowEpochMs = nowMs,
            onNotify = { eventId, timeoutAfterMs ->
                notifyCount += 1
                notifiedEventId = eventId
                notifiedTimeoutMs = timeoutAfterMs
            },
            onForegroundRefresh = { foregroundCalled = true }
        )

        assertEquals(1, notifyCount)
        assertEquals("evt-legacy-1", notifiedEventId)
        assertNull(notifiedTimeoutMs)
        assertFalse(foregroundCalled)
    }

    @Test
    fun backgroundNotifiesWithNullEventIdAndNullTimeoutWhenOptionalFieldsAbsent() {
        var notifiedEventId: String? = "unexpected"
        var notifiedTimeoutMs: Long? = -1L
        var notifyCount = 0

        SentinelMessagingService.handleWakeupData(
            data = mapOf("type" to SentinelMessagingService.WAKEUP_TYPE),
            isForeground = false,
            nowEpochMs = nowMs,
            onNotify = { eventId, timeoutAfterMs ->
                notifyCount += 1
                notifiedEventId = eventId
                notifiedTimeoutMs = timeoutAfterMs
            },
            onForegroundRefresh = {}
        )

        assertEquals(1, notifyCount)
        assertNull(notifiedEventId)
        assertNull(notifiedTimeoutMs)
    }
}
