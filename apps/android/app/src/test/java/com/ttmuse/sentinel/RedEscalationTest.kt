package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.push.ApprovalNotifier
import com.ttmuse.sentinel.push.RedEscalationScheduler
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.advanceTimeBy
import kotlinx.coroutines.test.runCurrent
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

@OptIn(ExperimentalCoroutinesApi::class)
class RedEscalationTest {

    private val baseEpochMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()

    private fun makeEvent(
        id: String = "evt-red-1",
        risk: RiskLevel = RiskLevel.RED,
        status: EventStatus = EventStatus.PENDING,
        ttlMs: Long = RedEscalationScheduler.DEFAULT_MAX_TTL_MS,
        nowMs: Long = baseEpochMs,
        expiryOverride: String? = null
    ): GateEvent = GateEvent(
        id = id,
        cursor = 1L,
        caller = "agent",
        target = "repo/main",
        action = "merge",
        title = "Sensitive change",
        reason = "Requires review",
        risk = risk,
        expiry = expiryOverride ?: Instant.ofEpochMilli(nowMs + ttlMs).toString(),
        status = status
    )

    @Test
    fun channelIdForRiskRoutesRedToCriticalChannelAndOthersToStandard() {
        assertEquals(ApprovalNotifier.CHANNEL_ID_RED, ApprovalNotifier.channelIdForRisk("red"))
        assertEquals(ApprovalNotifier.CHANNEL_ID_RED, ApprovalNotifier.channelIdForRisk("RED"))
        assertEquals(ApprovalNotifier.CHANNEL_ID_RED, ApprovalNotifier.channelIdForRisk("Red"))
        assertEquals("sentinel_critical_red", ApprovalNotifier.CHANNEL_ID_RED)
        assertEquals("sentinel_critical_red_group", ApprovalNotifier.GROUP_KEY_RED)

        assertEquals(ApprovalNotifier.CHANNEL_ID, ApprovalNotifier.channelIdForRisk("orange"))
        assertEquals(ApprovalNotifier.CHANNEL_ID, ApprovalNotifier.channelIdForRisk("green"))
        assertEquals(ApprovalNotifier.CHANNEL_ID, ApprovalNotifier.channelIdForRisk("none"))
        assertEquals(ApprovalNotifier.CHANNEL_ID, ApprovalNotifier.channelIdForRisk(""))
        assertEquals(ApprovalNotifier.CHANNEL_ID, ApprovalNotifier.channelIdForRisk(null))
        assertEquals("sentinel_approval_requests", ApprovalNotifier.CHANNEL_ID)
    }

    @Test
    fun genericNotificationContentInvariantRemainsStrict() {
        val content = ApprovalNotifier.buildGenericContent()
        assertEquals("Sentinel", content.title)
        assertEquals("New approval request", content.text)
    }

    @Test
    fun shouldScheduleOnlyForPendingRedWithRemainingTtl() {
        assertTrue(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.PENDING, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.ORANGE, status = EventStatus.PENDING, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.NONE, status = EventStatus.PENDING, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.APPROVED, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.DENIED, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.EXPIRED, ttlMs = 300_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.PENDING, ttlMs = 0L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.PENDING, ttlMs = -1_000L),
                baseEpochMs
            )
        )
        assertFalse(
            RedEscalationScheduler.shouldScheduleEscalation(
                makeEvent(risk = RiskLevel.RED, status = EventStatus.PENDING, expiryOverride = "not-a-timestamp"),
                baseEpochMs
            )
        )
    }

    @Test
    fun computeEscalationDelayRejectsEventsExpiringAtOrBeforeDelay() {
        assertEquals(
            RedEscalationScheduler.ESCALATION_DELAY_MS,
            RedEscalationScheduler.computeEscalationDelayMs(
                makeEvent(ttlMs = 600_000L),
                baseEpochMs
            )
        )
        assertNull(
            RedEscalationScheduler.computeEscalationDelayMs(
                makeEvent(ttlMs = 90_000L),
                baseEpochMs
            )
        )
        assertNull(
            RedEscalationScheduler.computeEscalationDelayMs(
                makeEvent(ttlMs = 45_000L),
                baseEpochMs
            )
        )
    }

    @Test
    fun firesOnceAfter90sForPendingRedAndIgnoresOrangeAndNone() = runTest {
        var nowMs = baseEpochMs
        val redEvent = makeEvent(id = "red-1", risk = RiskLevel.RED, ttlMs = 600_000L)
        val orangeEvent = makeEvent(id = "orange-1", risk = RiskLevel.ORANGE, ttlMs = 600_000L)
        val noneEvent = makeEvent(id = "none-1", risk = RiskLevel.NONE, ttlMs = 600_000L)
        val activeEvents = linkedMapOf(
            redEvent.id to redEvent,
            orangeEvent.id to orangeEvent,
            noneEvent.id to noneEvent
        )
        val escalated = mutableListOf<String>()

        val scheduler = RedEscalationScheduler(
            scope = this,
            clockMs = { nowMs },
            isEventStillEligible = { id, now ->
                activeEvents[id]?.let { RedEscalationScheduler.shouldScheduleEscalation(it, now) } ?: false
            },
            onEscalate = { escalated.add(it) }
        )

        scheduler.onEventsMerged(activeEvents.values.toList())
        assertTrue(scheduler.isScheduled("red-1"))
        assertFalse(scheduler.isScheduled("orange-1"))
        assertFalse(scheduler.isScheduled("none-1"))

        nowMs += 89_000L
        advanceTimeBy(89_000L)
        runCurrent()
        assertTrue(escalated.isEmpty())

        // Re-observing the same event before firing should not schedule a duplicate.
        scheduler.onEventObserved(redEvent)
        assertEquals(1, scheduler.scheduledCount())

        nowMs += 1_000L
        advanceTimeBy(1_000L)
        runCurrent()
        assertEquals(listOf("red-1"), escalated)
        assertEquals(0, scheduler.scheduledCount())

        // Re-observing after firing must NOT fire a second time.
        scheduler.onEventObserved(redEvent)
        nowMs += 120_000L
        advanceTimeBy(120_000L)
        runCurrent()
        assertEquals(listOf("red-1"), escalated)
    }

    @Test
    fun cancelsOnApproveDenyExpireSupersededAndUnpair() = runTest {
        val scenarios = listOf("approve", "deny", "expire", "superseded", "unpair")
        for (scenario in scenarios) {
            var nowMs = baseEpochMs
            val event = makeEvent(id = "evt-$scenario", risk = RiskLevel.RED, ttlMs = 600_000L)
            val activeEvents = linkedMapOf(event.id to event)
            val escalated = mutableListOf<String>()

            val scheduler = RedEscalationScheduler(
                scope = this,
                clockMs = { nowMs },
                isEventStillEligible = { id, now ->
                    activeEvents[id]?.let { RedEscalationScheduler.shouldScheduleEscalation(it, now) } ?: false
                },
                onEscalate = { escalated.add(it) }
            )

            scheduler.onEventObserved(event)
            assertTrue("Expected scheduled for $scenario", scheduler.isScheduled(event.id))

            nowMs += 30_000L
            advanceTimeBy(30_000L)
            runCurrent()

            when (scenario) {
                "approve" -> {
                    activeEvents.remove(event.id)
                    scheduler.onEventObserved(event.copy(status = EventStatus.APPROVED))
                }
                "deny" -> {
                    activeEvents.remove(event.id)
                    scheduler.onEventObserved(event.copy(status = EventStatus.DENIED))
                }
                "expire" -> {
                    activeEvents.remove(event.id)
                    scheduler.onEventObserved(event.copy(status = EventStatus.EXPIRED))
                }
                "superseded" -> {
                    activeEvents.remove(event.id)
                    scheduler.reconcileSnapshot(emptyList())
                }
                "unpair" -> {
                    activeEvents.clear()
                    scheduler.reset()
                }
            }

            assertFalse("Expected cancelled for $scenario", scheduler.isScheduled(event.id))

            nowMs += 120_000L
            advanceTimeBy(120_000L)
            runCurrent()
            assertTrue("Expected zero escalation for $scenario", escalated.isEmpty())
        }
    }

    @Test
    fun neverFiresPastExpiryOrMax600sTtl() = runTest {
        // Case 1: Remaining TTL <= 90s -> never schedules.
        var nowMs = baseEpochMs
        val shortEvent = makeEvent(id = "short-red", risk = RiskLevel.RED, ttlMs = 60_000L)
        val escalatedShort = mutableListOf<String>()
        val shortScheduler = RedEscalationScheduler(
            scope = this,
            clockMs = { nowMs },
            isEventStillEligible = { _, _ -> true },
            onEscalate = { escalatedShort.add(it) }
        )
        shortScheduler.onEventObserved(shortEvent)
        assertFalse(shortScheduler.isScheduled("short-red"))
        nowMs += 120_000L
        advanceTimeBy(120_000L)
        runCurrent()
        assertTrue(escalatedShort.isEmpty())

        // Case 2: Wall clock jumped past 600s TTL before timer executes -> suppressed.
        var jumpClockMs = baseEpochMs
        val longEvent = makeEvent(id = "long-red", risk = RiskLevel.RED, ttlMs = 900_000L)
        val escalatedLong = mutableListOf<String>()
        val longScheduler = RedEscalationScheduler(
            scope = this,
            clockMs = { jumpClockMs },
            isEventStillEligible = { _, now ->
                RedEscalationScheduler.shouldScheduleEscalation(longEvent, now)
            },
            onEscalate = { escalatedLong.add(it) }
        )
        longScheduler.onEventObserved(longEvent)
        assertTrue(longScheduler.isScheduled("long-red"))
        jumpClockMs = baseEpochMs + RedEscalationScheduler.DEFAULT_MAX_TTL_MS + 1_000L
        advanceTimeBy(RedEscalationScheduler.ESCALATION_DELAY_MS)
        runCurrent()
        assertTrue(escalatedLong.isEmpty())
    }
}
