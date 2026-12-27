package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.DecisionKind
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

    @Test
    fun expiredCardTransitionsToRetainedGreyCardWithOriginalSummary() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tExpired = Instant.parse("2026-12-26T12:05:00Z").toEpochMilli()

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val evt = makeEvent("evt-grey", "2026-12-26T12:02:00Z", cursor = 1L)
            .copy(caller = "agent-alpha", action = "合併 PR", target = "org/repo", title = "Ship #304")

        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evt), nowEpochMs = t0)
        assertEquals(listOf("evt-grey"), state.currentEvents.map { it.id })
        assertTrue(state.retainedExpiredEvents.isEmpty())

        val transitioned = state.pruneExpired(tExpired)
        assertEquals(listOf("evt-grey"), transitioned.map { it.id })
        assertTrue("Expired card must leave active pending deck", state.currentEvents.isEmpty())
        assertEquals(1, state.retainedExpiredEvents.size)

        val retained = state.retainedExpiredEvents.first()
        assertEquals("evt-grey", retained.id)
        assertEquals(EventStatus.EXPIRED, retained.status)
        assertEquals("agent-alpha", retained.caller)
        assertEquals("合併 PR", retained.action)
        assertEquals("org/repo", retained.target)
        assertEquals("Ship #304", retained.title)
        assertEquals(listOf("evt-grey"), state.displayEvents.map { it.id })
        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
            ExpiryPolicy.checkBeforeDecision(retained, tExpired)
        )
        assertEquals("已過期", ExpiryPolicy.LABEL_EXPIRED)
        assertEquals("此請求已過期", ExpiryPolicy.MESSAGE_EXPIRED)
    }

    @Test
    fun retainedExpiredPrunesAfter24HoursAndClearsOnColdLaunch() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tServerExpiryA = Instant.parse("2026-12-26T12:00:30Z").toEpochMilli()
        val tExpireA = t0 + 60_000L
        val tExpireB = tExpireA + 60L * 60L * 1000L // 1 hour later
        val tAlmost24hAfterA = tServerExpiryA + ExpiryPolicy.RETENTION_MS - 1_000L
        val t24hAfterA = tServerExpiryA + ExpiryPolicy.RETENTION_MS

        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val evtA = makeEvent("evt-a", "2026-12-26T12:00:30Z", cursor = 1L)
        val evtB = makeEvent("evt-b", "2026-12-26T12:30:00Z", cursor = 2L)

        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evtA, evtB), nowEpochMs = t0)
        state.pruneExpired(tExpireA)
        assertEquals(listOf("evt-a"), state.retainedExpiredEvents.map { it.id })

        state.pruneExpired(tExpireB)
        assertEquals(listOf("evt-b", "evt-a"), state.retainedExpiredEvents.map { it.id })

        // Just before 24h after A's server expiry: both retained.
        assertEquals(0, state.pruneRetainedExpired(tAlmost24hAfterA))
        assertEquals(listOf("evt-b", "evt-a"), state.retainedExpiredEvents.map { it.id })

        // Exactly 24h after A's server expiry: A evicted, B still retained.
        assertEquals(1, state.pruneRetainedExpired(t24hAfterA))
        assertEquals(listOf("evt-b"), state.retainedExpiredEvents.map { it.id })

        // Cold launch (fresh LiveFeedState) starts with zero retained expired cards.
        val coldLaunchState = LiveFeedState()
        assertTrue(coldLaunchState.retainedExpiredEvents.isEmpty())
        assertTrue(coldLaunchState.displayEvents.isEmpty())

        // Session reset also clears retained expired cards.
        state.resetFor(endpoint)
        assertTrue(state.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun retainedExpiredCapsAt20EvictingOldestFirst() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        for (i in 1..25) {
            val expiryIso = Instant.ofEpochMilli(t0 - 60_000L + i * 1_000L).toString()
            val evt = makeEvent("evt-$i", expiryIso, cursor = i.toLong())
            state.discardExpiredEvent(evt.id, fallbackEvent = evt, nowEpochMs = t0 + i * 1_000L)
        }

        assertEquals(ExpiryPolicy.MAX_RETAINED_EXPIRED, state.retainedExpiredEvents.size)
        val retainedIds = state.retainedExpiredEvents.map { it.id }
        // Most recent 20 (evt-25 down to evt-6) retained; oldest 5 (evt-1..evt-5) evicted from display list.
        assertEquals((25 downTo 6).map { "evt-$it" }, retainedIds)
        // B5 F2: expiredEventIds tombstone remains true even after eviction from the 20-card display cap.
        assertTrue(state.isKnownExpired("evt-1"))
        assertTrue(state.isKnownExpired("evt-5"))
        assertTrue(state.isKnownExpired("evt-6"))
        assertTrue(state.isKnownExpired("evt-25"))
        assertEquals(epoch, state.currentEpoch)
    }

    @Test
    fun serverExpiredWsFrameTransitionsPendingCardToRetainedGreyCard() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val live = makeEvent("evt-ws", "2026-12-26T12:30:00Z", cursor = 1L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(live), nowEpochMs = t0)
        assertEquals(listOf("evt-ws"), state.currentEvents.map { it.id })

        state.mergeIfActive(
            endpoint,
            epoch,
            isDemoMode = false,
            incoming = listOf(live.copy(status = EventStatus.EXPIRED, cursor = 2L)),
            nowEpochMs = t0 + 5_000L
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(listOf("evt-ws"), state.retainedExpiredEvents.map { it.id })
        assertEquals(EventStatus.EXPIRED, state.retainedExpiredEvents.first().status)
    }

    @Test
    fun authoritativePendingGuardBlocksStaleDetailCopyAfterExpireOrOmit() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val detailCopy = makeEvent("evt-detail", "2026-12-26T12:30:00Z", cursor = 1L, risk = RiskLevel.RED)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(detailCopy), nowEpochMs = nowMs)
        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.PROCEED,
            ExpiryPolicy.checkAuthoritativePending(detailCopy.id, state.currentEvents, state.isKnownExpired(detailCopy.id), nowMs)
        )

        // Omitted by authoritative snapshot while detail sheet still holds stale unexpired copy.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            nowEpochMs = nowMs
        )
        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
            ExpiryPolicy.checkAuthoritativePending(detailCopy.id, state.currentEvents, state.isKnownExpired(detailCopy.id), nowMs)
        )

        // Explicit expiry also blocks even if a stale list still had the event.
        state.discardExpiredEvent(detailCopy.id, fallbackEvent = detailCopy, nowEpochMs = nowMs)
        assertEquals(
            ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
            ExpiryPolicy.checkAuthoritativePending(detailCopy.id, listOf(detailCopy), state.isKnownExpired(detailCopy.id), nowMs)
        )
    }

    @Test
    fun omittedExpiredEventBeforePruneTickTransitionsToGreyCard() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tAfterExpiry = Instant.parse("2026-12-26T12:02:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val expiringSoon = makeEvent("evt-race-omit", "2026-12-26T12:01:00Z", cursor = 1L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(expiringSoon), nowEpochMs = t0)
        assertEquals(listOf("evt-race-omit"), state.currentEvents.map { it.id })

        // Snapshot arrives before pruneExpired() tick and omits the newly expired card.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            nowEpochMs = tAfterExpiry
        )
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(listOf("evt-race-omit"), state.retainedExpiredEvents.map { it.id })
        assertEquals(EventStatus.EXPIRED, state.retainedExpiredEvents.first().status)
    }

    @Test
    fun retentionAnchorsToServerExpiryWhenObservedAlreadyExpired() {
        val endpoint = "https://gate.example.com"
        val twelveHoursMs = 12L * 60L * 60L * 1000L
        val tServerExpiry = Instant.parse("2026-12-26T00:00:00Z").toEpochMilli()
        val tObserved = tServerExpiry + twelveHoursMs // already expired 12h ago
        val state = LiveFeedState()
        state.resetFor(endpoint)

        val staleEvt = makeEvent("evt-12h-old", "2026-12-26T00:00:00Z", cursor = 1L)
        state.discardExpiredEvent(staleEvt.id, fallbackEvent = staleEvt, nowEpochMs = tObserved)
        assertEquals(listOf("evt-12h-old"), state.retainedExpiredEvents.map { it.id })

        // 11h59m after observation (~23h59m after server expiry): still retained.
        assertEquals(0, state.pruneRetainedExpired(tObserved + twelveHoursMs - 60_000L))
        assertEquals(listOf("evt-12h-old"), state.retainedExpiredEvents.map { it.id })

        // 12h after observation (24h after server expiry): evicted.
        assertEquals(1, state.pruneRetainedExpired(tObserved + twelveHoursMs))
        assertTrue(state.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun cursorRegressionDoesNotCoexistLiveAndGreyForSameId() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint, initialInstanceId = "boot-1")

        val evt = makeEvent("evt-dup", "2026-12-26T12:01:00Z", cursor = 10L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evt), nowEpochMs = t0)
        state.pruneExpired(t0 + 120_000L)
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(listOf("evt-dup"), state.retainedExpiredEvents.map { it.id })

        // Cursor regression / daemon restart clears decidedIds; grey card MUST win and never coexist.
        var regressed = false
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(evt.copy(expiry = "2026-12-26T13:00:00Z", cursor = 1L, status = EventStatus.PENDING)),
            previousCursor = 10L,
            latestCursor = 1L,
            instanceId = "boot-2",
            nowEpochMs = t0 + 120_000L,
            onCursorRegressed = { regressed = true }
        )
        assertTrue(regressed)
        assertTrue("Grey card must win; event must not resurrect into currentEvents", state.currentEvents.isEmpty())
        assertEquals(listOf("evt-dup"), state.retainedExpiredEvents.map { it.id })
    }

    @Test
    fun detailOpenThenExpiredBlocksApproveAndDenyWithZeroSigningOrNetwork() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tAfterExpiry = Instant.parse("2026-12-26T12:05:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // User opens detail view and holds a copy created before expiry.
        val detailCopy = makeEvent("evt-detail-exp", "2026-12-26T12:02:00Z", cursor = 1L, risk = RiskLevel.RED)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(detailCopy), nowEpochMs = t0)
        assertEquals(listOf("evt-detail-exp"), state.currentEvents.map { it.id })

        // Event expires while detail view remains open with the stale copy.
        val pruned = state.pruneExpired(tAfterExpiry)
        assertEquals(listOf("evt-detail-exp"), pruned.map { it.id })
        assertTrue(state.currentEvents.isEmpty())
        assertTrue(state.isKnownExpired(detailCopy.id))

        var signCalls = 0
        var networkSubmitCalls = 0
        val discardResults = mutableListOf<ExpiryPolicy.DecisionDispatchResult>()

        fun tapDetailDecision(decision: DecisionKind) {
            val result = ExpiryPolicy.checkAuthoritativePending(
                eventId = detailCopy.id,
                pendingEvents = state.currentEvents,
                isKnownExpired = state.isKnownExpired(detailCopy.id),
                nowEpochMs = tAfterExpiry
            )
            discardResults.add(result)
            if (result == ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED) {
                state.discardExpiredEvent(detailCopy.id, fallbackEvent = detailCopy, nowEpochMs = tAfterExpiry)
                return
            }
            signCalls += 1
            networkSubmitCalls += 1
            check(decision == DecisionKind.APPROVE || decision == DecisionKind.DENY)
        }

        tapDetailDecision(DecisionKind.APPROVE) // ✓
        tapDetailDecision(DecisionKind.DENY)    // ✗

        assertEquals(
            listOf(
                ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
                ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
            ),
            discardResults
        )
        assertEquals("Expired detail copy must never trigger signing", 0, signCalls)
        assertEquals("Expired detail copy must never mutate over network", 0, networkSubmitCalls)
        assertTrue(state.currentEvents.isEmpty())
        assertEquals(listOf("evt-detail-exp"), state.retainedExpiredEvents.map { it.id })
        assertEquals(EventStatus.EXPIRED, state.retainedExpiredEvents.first().status)
        assertEquals("此請求已過期", ExpiryPolicy.MESSAGE_EXPIRED)
    }

    @Test
    fun detailOpenThenSnapshotOmittedBlocksApproveAndDenyWithZeroSigningOrNetwork() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // User opens detail view and holds an unexpired stale copy.
        val detailCopy = makeEvent("evt-detail-omitted", "2026-12-26T12:30:00Z", cursor = 1L, risk = RiskLevel.RED)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(detailCopy), nowEpochMs = nowMs)
        assertEquals(listOf("evt-detail-omitted"), state.currentEvents.map { it.id })

        // Authoritative empty status=pending snapshot omits the event while detail holds stale copy.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList(),
            nowEpochMs = nowMs
        )
        assertTrue(state.currentEvents.isEmpty())

        var signCalls = 0
        var networkSubmitCalls = 0
        val discardResults = mutableListOf<ExpiryPolicy.DecisionDispatchResult>()

        fun tapDetailDecision(decision: DecisionKind) {
            val result = ExpiryPolicy.checkAuthoritativePending(
                eventId = detailCopy.id,
                pendingEvents = state.currentEvents,
                isKnownExpired = state.isKnownExpired(detailCopy.id),
                nowEpochMs = nowMs
            )
            discardResults.add(result)
            if (result == ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED) {
                state.discardExpiredEvent(detailCopy.id, fallbackEvent = detailCopy, nowEpochMs = nowMs)
                return
            }
            signCalls += 1
            networkSubmitCalls += 1
            check(decision == DecisionKind.APPROVE || decision == DecisionKind.DENY)
        }

        tapDetailDecision(DecisionKind.APPROVE) // ✓
        tapDetailDecision(DecisionKind.DENY)    // ✗

        assertEquals(
            listOf(
                ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED,
                ExpiryPolicy.DecisionDispatchResult.LOCAL_DISCARD_EXPIRED
            ),
            discardResults
        )
        assertEquals("Snapshot-omitted detail copy must never trigger signing", 0, signCalls)
        assertEquals("Snapshot-omitted detail copy must never mutate over network", 0, networkSubmitCalls)
        assertTrue(state.currentEvents.isEmpty())
        assertTrue(state.isKnownExpired(detailCopy.id))
        assertEquals("此請求已過期", ExpiryPolicy.MESSAGE_EXPIRED)
    }

    @Test
    fun dismissExpiredRemovesFromRetainedStoreAndDoesNotResurrectOnRefresh() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tAfterExpiry = Instant.parse("2026-12-26T12:10:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val exp1 = makeEvent("evt-grey-1", "2026-12-26T12:05:00Z", cursor = 1L)
        val exp2 = makeEvent("evt-grey-2", "2026-12-26T12:06:00Z", cursor = 2L)
        val pending = makeEvent("evt-pending-1", "2026-12-26T13:00:00Z", cursor = 3L)

        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(exp1, exp2, pending), nowEpochMs = t0)
        state.pruneExpired(nowEpochMs = tAfterExpiry)
        assertEquals(listOf("evt-pending-1"), state.currentEvents.map { it.id })
        assertEquals(setOf("evt-grey-1", "evt-grey-2"), state.retainedExpiredEvents.map { it.id }.toSet())

        // Dismiss evt-grey-1 via bridge-equivalent local removal.
        val removed = state.dismissExpiredEvent("evt-grey-1", nowEpochMs = tAfterExpiry)
        assertTrue(removed)
        assertEquals(listOf("evt-grey-2"), state.retainedExpiredEvents.map { it.id })
        assertTrue(state.isKnownExpired("evt-grey-1"))

        // Pending card must be unaffected.
        assertEquals(listOf("evt-pending-1"), state.currentEvents.map { it.id })
        assertFalse(state.dismissExpiredEvent("evt-pending-1", nowEpochMs = tAfterExpiry))
        assertEquals(listOf("evt-pending-1"), state.currentEvents.map { it.id })

        // Subsequent mergeIfActive / reconcileSnapshotIfActive must NOT resurrect evt-grey-1.
        state.mergeIfActive(
            endpoint,
            epoch,
            isDemoMode = false,
            incoming = listOf(exp1, exp1.copy(status = EventStatus.EXPIRED), pending),
            nowEpochMs = tAfterExpiry
        )
        assertEquals(listOf("evt-grey-2"), state.retainedExpiredEvents.map { it.id })
        assertEquals(listOf("evt-pending-1"), state.currentEvents.map { it.id })

        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(exp1, exp1.copy(status = EventStatus.EXPIRED), pending),
            nowEpochMs = tAfterExpiry
        )
        assertEquals(listOf("evt-grey-2"), state.retainedExpiredEvents.map { it.id })
        assertEquals(listOf("evt-pending-1"), state.currentEvents.map { it.id })
        assertEquals(listOf("evt-pending-1", "evt-grey-2"), state.displayEvents.map { it.id })
    }

    @Test
    fun dismissExpiredBeforePruneTickRemovesAndDoesNotRetain() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tAfterExpiry = Instant.parse("2026-12-26T12:10:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        val evt = makeEvent("evt-race-grey", "2026-12-26T12:05:00Z", cursor = 1L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evt), nowEpochMs = t0)

        // User swipes away the expired card before native 1s prune tick ran.
        assertTrue(state.dismissExpiredEvent(evt.id, nowEpochMs = tAfterExpiry))
        assertTrue(state.currentEvents.isEmpty())
        assertTrue(state.retainedExpiredEvents.isEmpty())
        assertTrue(state.isKnownExpired(evt.id))

        // Refresh must not resurrect it.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(evt),
            nowEpochMs = tAfterExpiry
        )
        assertTrue(state.currentEvents.isEmpty())
        assertTrue(state.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun retentionAutoPruneStillAppliesAfterManualDismiss() {
        val endpoint = "https://gate.example.com"
        val base = Instant.parse("2026-12-26T12:00:00Z")
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)

        // Add 22 events that expire 1 minute apart.
        val events = (1..22).map { i ->
            val expiry = base.plusSeconds(i * 60L).toString()
            makeEvent("evt-cap-$i", expiry, cursor = i.toLong())
        }
        val tAllExpired = base.plusSeconds(25 * 60L).toEpochMilli()
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = events, nowEpochMs = base.toEpochMilli())
        state.pruneExpired(nowEpochMs = tAllExpired)

        // Cap of 20 keeps the 20 most recent (evt-cap-3..evt-cap-22).
        assertEquals(ExpiryPolicy.MAX_RETAINED_EXPIRED, state.retainedExpiredEvents.size)
        assertTrue(state.dismissExpiredEvent("evt-cap-22", nowEpochMs = tAllExpired))
        assertEquals(ExpiryPolicy.MAX_RETAINED_EXPIRED - 1, state.retainedExpiredEvents.size)

        // 24h TTL still prunes remaining un-swiped cards.
        val tAfter24h = tAllExpired + ExpiryPolicy.RETENTION_MS
        val evicted = state.pruneRetainedExpired(nowEpochMs = tAfter24h)
        assertEquals(ExpiryPolicy.MAX_RETAINED_EXPIRED - 1, evicted)
        assertTrue(state.retainedExpiredEvents.isEmpty())
    }

    @Test
    fun dismissExpiredSurvivesInstanceChangeAndCursorRegression() {
        val endpoint = "https://gate.example.com"
        val t0 = Instant.parse("2026-12-26T12:00:00Z").toEpochMilli()
        val tAfterExpiry = Instant.parse("2026-12-26T12:10:00Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint, initialInstanceId = "inst-1")

        val expired = makeEvent("evt-grey-reg", "2026-12-26T12:05:00Z", cursor = 10L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(expired), nowEpochMs = t0)
        state.pruneExpired(nowEpochMs = tAfterExpiry)
        assertEquals(listOf("evt-grey-reg"), state.retainedExpiredEvents.map { it.id })

        assertTrue(state.dismissExpiredEvent("evt-grey-reg", nowEpochMs = tAfterExpiry))
        assertTrue(state.retainedExpiredEvents.isEmpty())
        assertTrue(state.isKnownExpired("evt-grey-reg"))

        // Server restarts with new instance_id and regressed cursor (clears decidedIds).
        val freshFromNewInstance = makeEvent("evt-new-inst2", "2026-12-26T13:00:00Z", cursor = 1L)
        val replayedAsPending = makeEvent("evt-grey-reg", "2026-12-26T13:00:00Z", cursor = 2L)
        var regressed = false
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(freshFromNewInstance, replayedAsPending),
            latestCursor = 2L,
            instanceId = "inst-2",
            nowEpochMs = tAfterExpiry,
            onCursorRegressed = { regressed = true }
        )
        assertTrue("Expected regression signal on instance change", regressed)
        assertEquals(listOf("evt-new-inst2"), state.currentEvents.map { it.id })
        assertTrue("Dismissed expired event must not resurrect after instance change", state.retainedExpiredEvents.isEmpty())

        // Subsequent mergeIfActive with the same dismissed ID must also ignore it.
        state.mergeIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            incoming = listOf(replayedAsPending, replayedAsPending.copy(status = EventStatus.EXPIRED)),
            nowEpochMs = tAfterExpiry
        )
        assertEquals(listOf("evt-new-inst2"), state.currentEvents.map { it.id })
        assertTrue(state.retainedExpiredEvents.isEmpty())
    }
}
