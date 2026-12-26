package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.store.ExpiryPolicy
import com.ttmuse.sentinel.store.LiveFeedState
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class ExpiryPolicyTest {

    private fun makeEvent(
        id: String,
        expiryIso: String,
        cursor: Long = 1L,
        status: EventStatus = EventStatus.PENDING,
        risk: RiskLevel = RiskLevel.ORANGE
    ) = GateEvent(
        id = id,
        cursor = cursor,
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "open PR",
        title = "Event $id",
        reason = "test",
        risk = risk,
        expiry = expiryIso,
        status = status
    )

    @Test
    fun isExpiredChecksStatusAndTtlTimestamp() {
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()

        val past = makeEvent("evt-past", "2026-12-26T11:59:59Z")
        val exact = makeEvent("evt-exact", "2026-12-26T12:00:00Z")
        val future = makeEvent("evt-future", "2026-12-26T12:00:01Z")
        val statusExpired = makeEvent("evt-status-exp", "2099-01-01T00:00:00Z", status = EventStatus.EXPIRED)
        val unparseable = makeEvent("evt-bad-ts", "not-a-timestamp")
        val blank = makeEvent("evt-blank", "")

        assertTrue(past.isExpired(nowMs))
        assertTrue(exact.isExpired(nowMs))
        assertFalse(future.isExpired(nowMs))
        assertTrue(statusExpired.isExpired(nowMs))
        assertTrue("Unparseable expiry must fail toward expired (void)", unparseable.isExpired(nowMs))
        assertTrue("Blank expiry must fail toward expired (void)", blank.isExpired(nowMs))
    }

    @Test
    fun isExpiredSupportsLowercaseTzAndColonlessOffsets() {
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()

        val lowerPast = makeEvent("evt-lower-past", "2026-12-26t11:59:59z")
        val lowerFuture = makeEvent("evt-lower-future", "2026-12-26t12:00:01z")
        val offsetUtcPast = makeEvent("evt-utc-past", "2026-12-26T11:59:59+0000")
        val offsetUtcFuture = makeEvent("evt-utc-future", "2026-12-26T12:00:01+0000")
        val offsetNegPast = makeEvent("evt-neg-past", "2026-12-26T06:59:59-0500")
        val offsetNegFuture = makeEvent("evt-neg-future", "2026-12-26T07:00:01-0500")

        assertTrue(lowerPast.isExpired(nowMs))
        assertFalse(lowerFuture.isExpired(nowMs))
        assertTrue(offsetUtcPast.isExpired(nowMs))
        assertFalse(offsetUtcFuture.isExpired(nowMs))
        assertTrue(offsetNegPast.isExpired(nowMs))
        assertFalse(offsetNegFuture.isExpired(nowMs))
    }

    @Test
    fun pruneExpiredRemovesOnlyExpiredAndPreventsResurrection() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val t1 = Instant.parse("2026-12-26T12:05:00Z").toEpochMilli()

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val soon = makeEvent("evt-soon", "2026-12-26T12:02:00Z", cursor = 1L)
        val later = makeEvent("evt-later", "2026-12-26T12:10:00Z", cursor = 2L)

        assertTrue(
            state.mergeIfActive(
                endpoint = endpoint,
                epoch = epoch,
                isDemoMode = false,
                incoming = listOf(soon, later),
                nowEpochMs = t0
            )
        )
        assertEquals(listOf("evt-soon", "evt-later"), state.currentEvents.map { it.id })

        val pruned = state.pruneExpired(t1)
        assertEquals(listOf("evt-soon"), pruned.map { it.id })
        assertEquals(listOf("evt-later"), state.currentEvents.map { it.id })

        // Stale snapshot/WS frame must not resurrect the pruned expired event.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(soon.copy(expiry = "2026-12-26T12:30:00Z")),
            nowEpochMs = t1
        )
        assertEquals(listOf("evt-later"), state.currentEvents.map { it.id })
    }

    @Test
    fun mergeAndReconcileDropAlreadyExpiredAndServerExpiredEventsImmediately() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val live = makeEvent("evt-live", "2026-12-26T12:30:00Z", cursor = 1L)
        val alreadyExpired = makeEvent("evt-old", "2026-12-26T11:59:00Z", cursor = 2L)

        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(live, alreadyExpired),
            nowEpochMs = nowMs
        )
        assertEquals(listOf("evt-live"), state.currentEvents.map { it.id })

        // Server sends an explicit expired status frame over WS for evt-live.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(live.copy(status = EventStatus.EXPIRED, cursor = 3L)),
            nowEpochMs = nowMs
        )
        assertTrue(state.currentEvents.isEmpty())

        // Snapshot reconcile also excludes expired entries.
        val snapFresh = makeEvent("evt-snap-fresh", "2026-12-26T12:45:00Z", cursor = 4L)
        val snapExpired = makeEvent("evt-snap-expired", "2026-12-26T11:59:59Z", cursor = 5L)
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(snapFresh, snapExpired),
            nowEpochMs = nowMs
        )
        assertEquals(listOf("evt-snap-fresh"), state.currentEvents.map { it.id })
    }

    @Test
    fun checkBeforeDecisionShortCircuitsExpiredToLocalDiscard() {
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val expired = makeEvent("evt-expired", "2026-12-26T11:59:59Z")
        val active = makeEvent("evt-active", "2026-12-26T12:05:00Z")

        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
            ExpiryPolicy.checkBeforeDecision(expired, nowMs)
        )
        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.PROCEED,
            ExpiryPolicy.checkBeforeDecision(active, nowMs)
        )
        assertEquals("此請求已過期", ExpiryPolicy.MESSAGE_EXPIRED)
    }

    @Test
    fun detectsHttp410AndEventExpiredErrorCode() {
        val gone = OkHttpTransport.parseErrorEnvelope(
            410,
            """{"error":{"code":"event_expired","message":"event 'evt-1' has expired"}}"""
        )
        val goneNoBody = GateHttpException(410, null, "HTTP 410")
        val codeOnly = GateHttpException(409, "event_expired", "expired")
        val otherError = GateHttpException(500, "internal_error", "boom")

        assertTrue(gone.isEventExpiredError)
        assertTrue(ExpiryPolicy.isExpiredHttpError(gone))
        assertTrue(ExpiryPolicy.isExpiredHttpError(goneNoBody))
        assertTrue(ExpiryPolicy.isExpiredHttpError(codeOnly))
        assertFalse(ExpiryPolicy.isExpiredHttpError(otherError))
        assertFalse(ExpiryPolicy.isExpiredHttpError(RuntimeException("network timeout")))
    }
}
