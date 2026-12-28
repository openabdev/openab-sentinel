package com.ttmuse.sentinel

import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.net.GateHttpException
import com.ttmuse.sentinel.net.OkHttpTransport
import com.ttmuse.sentinel.store.DecisionSubmitErrorAction
import com.ttmuse.sentinel.store.ExpiryPolicy
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.store.applyDecisionSubmitErrorToFeed
import com.ttmuse.sentinel.store.classifyDecisionSubmitError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.io.IOException
import java.time.Instant

/**
 * Unit tests for auto-discarding a card locally when `POST /api/v1/decisions`
 * returns the server's exact `already_resolved` (HTTP 409, #411) or
 * `event_not_found` (HTTP 404, #414) error envelope.
 */
class AlreadyResolvedErrorTest {

    private fun makeEvent(id: String, expiryIso: String, cursor: Long): GateEvent =
        GateEvent(
            id = id,
            cursor = cursor,
            caller = "agent-alpha",
            target = "org/repo",
            action = "合併 PR",
            title = "Test $id",
            reason = "test",
            risk = RiskLevel.ORANGE,
            expiry = expiryIso,
            status = EventStatus.PENDING
        )

    @Test
    fun detectsExactAlreadyResolvedServerEnvelope() {
        val conflict = OkHttpTransport.parseErrorEnvelope(
            409,
            """{"error":{"code":"already_resolved","message":"event 'evt-1' is already resolved (Approved)"}}"""
        )
        assertTrue(conflict.isAlreadyResolvedError)
        assertTrue(ExpiryPolicy.isAlreadyResolvedHttpError(conflict))
        assertFalse(conflict.isEventNotFoundError)
        assertFalse(conflict.isEventExpiredError)
        assertEquals(DecisionSubmitErrorAction.DISCARD_ALREADY_GONE, classifyDecisionSubmitError(conflict))
    }

    @Test
    fun detectsExactEventNotFoundServerEnvelope() {
        val notFound = OkHttpTransport.parseErrorEnvelope(
            404,
            """{"error":{"code":"event_not_found","message":"event 'evt-missing' not found"}}"""
        )
        assertTrue(notFound.isEventNotFoundError)
        assertTrue(ExpiryPolicy.isEventNotFoundHttpError(notFound))
        assertFalse(notFound.isAlreadyResolvedError)
        assertFalse(notFound.isEventExpiredError)
        assertEquals(DecisionSubmitErrorAction.DISCARD_ALREADY_GONE, classifyDecisionSubmitError(notFound))
    }

    @Test
    fun doesNotMatchOther409Or404CodesOrLooseSubstrings() {
        val replayConflict = OkHttpTransport.parseErrorEnvelope(
            409,
            """{"error":{"code":"replay_conflict","message":"decision_id 'd-1' was already used with different request parameters"}}"""
        )
        val deviceEnrolled = OkHttpTransport.parseErrorEnvelope(
            409,
            """{"error":{"code":"device_already_enrolled","message":"device is already enrolled"}}"""
        )
        val deviceLimit = OkHttpTransport.parseErrorEnvelope(
            409,
            """{"error":{"code":"device_limit_reached","message":"device limit reached"}}"""
        )
        val deviceNotFound = OkHttpTransport.parseErrorEnvelope(
            404,
            """{"error":{"code":"device_not_found","message":"device 'dev-1' not found"}}"""
        )
        val looseMessageNoCode409 = GateHttpException(
            statusCode = 409,
            errorCode = null,
            message = "event was already processed / already resolved"
        )
        val looseMessageDifferentCode409 = GateHttpException(
            statusCode = 409,
            errorCode = "unknown_conflict",
            message = "already processed"
        )
        val looseMessageNoCode404 = GateHttpException(
            statusCode = 404,
            errorCode = null,
            message = "not found"
        )

        for (err in listOf(
            replayConflict,
            deviceEnrolled,
            deviceLimit,
            deviceNotFound,
            looseMessageNoCode409,
            looseMessageDifferentCode409,
            looseMessageNoCode404
        )) {
            assertFalse("Must not treat ${err.errorCode} (${err.message}) as already_resolved", err.isAlreadyResolvedError)
            assertFalse("Must not treat ${err.errorCode} (${err.message}) as event_not_found", err.isEventNotFoundError)
            assertEquals(DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR, classifyDecisionSubmitError(err))
        }
    }

    @Test
    fun rejectsMismatchedStatusCodeAndErrorCodePairs() {
        val mismatchedAlreadyResolved = listOf(
            GateHttpException(statusCode = 500, errorCode = "already_resolved", message = "server error"),
            GateHttpException(statusCode = 400, errorCode = "already_resolved", message = "bad request"),
            GateHttpException(statusCode = 404, errorCode = "already_resolved", message = "wrong status"),
            GateHttpException(statusCode = 409, errorCode = "ALREADY_RESOLVED", message = "wrong case")
        )
        val mismatchedEventNotFound = listOf(
            GateHttpException(statusCode = 500, errorCode = "event_not_found", message = "server error"),
            GateHttpException(statusCode = 400, errorCode = "event_not_found", message = "bad request"),
            GateHttpException(statusCode = 409, errorCode = "event_not_found", message = "wrong status"),
            GateHttpException(statusCode = 404, errorCode = "EVENT_NOT_FOUND", message = "wrong case")
        )

        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-27T12:00:30Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val evt = makeEvent("evt-mismatch", "2026-12-27T12:10:00Z", cursor = 30L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evt), nowEpochMs = nowMs)

        for (err in mismatchedAlreadyResolved + mismatchedEventNotFound) {
            assertFalse("Must reject mismatched pair (${err.statusCode}, ${err.errorCode})", err.isAlreadyResolvedError)
            assertFalse("Must reject mismatched pair (${err.statusCode}, ${err.errorCode})", err.isEventNotFoundError)
            assertEquals(DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR, classifyDecisionSubmitError(err))
            val action = applyDecisionSubmitErrorToFeed(state, evt.id, err)
            assertEquals(DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR, action)
            assertEquals(listOf("evt-mismatch"), state.currentEvents.map { it.id })
        }
    }

    @Test
    fun alreadyResolvedRemovesCardAndPreventsResurrection() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-27T12:00:30Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val target = makeEvent("evt-race", "2026-12-27T12:10:00Z", cursor = 10L)
        val other = makeEvent("evt-other", "2026-12-27T12:10:00Z", cursor = 11L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(target, other), nowEpochMs = nowMs)

        val err = OkHttpTransport.parseErrorEnvelope(
            409,
            """{"error":{"code":"already_resolved","message":"event 'evt-race' is already resolved (Approved)"}}"""
        )
        val action = applyDecisionSubmitErrorToFeed(state, target.id, err)

        assertEquals(DecisionSubmitErrorAction.DISCARD_ALREADY_GONE, action)
        assertEquals(listOf("evt-other"), state.currentEvents.map { it.id })
        assertTrue("already_resolved must not move card into retained expired list", state.retainedExpiredEvents.isEmpty())

        // Stale WS frame must NOT resurrect the discarded card.
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(target), nowEpochMs = nowMs)
        assertEquals(listOf("evt-other"), state.currentEvents.map { it.id })

        // Stale REST snapshot (same instance/cursor high-water) must NOT resurrect the discarded card.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(target, other),
            snapshotStartSeq = 0L,
            previousCursor = 11L,
            latestCursor = 11L,
            instanceId = "inst-1",
            nowEpochMs = nowMs
        )
        assertEquals(listOf("evt-other"), state.currentEvents.map { it.id })
    }

    @Test
    fun eventNotFoundRemovesCardAndPreventsResurrection() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-27T12:00:30Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val target = makeEvent("evt-gone", "2026-12-27T12:10:00Z", cursor = 20L)
        val other = makeEvent("evt-keep", "2026-12-27T12:10:00Z", cursor = 21L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(target, other), nowEpochMs = nowMs)

        val err = OkHttpTransport.parseErrorEnvelope(
            404,
            """{"error":{"code":"event_not_found","message":"event 'evt-gone' not found"}}"""
        )
        val action = applyDecisionSubmitErrorToFeed(state, target.id, err)

        assertEquals(DecisionSubmitErrorAction.DISCARD_ALREADY_GONE, action)
        assertEquals(listOf("evt-keep"), state.currentEvents.map { it.id })
        assertTrue("event_not_found must not move card into retained expired list", state.retainedExpiredEvents.isEmpty())

        // Stale WS frame must NOT resurrect the discarded card.
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(target), nowEpochMs = nowMs)
        assertEquals(listOf("evt-keep"), state.currentEvents.map { it.id })
    }

    @Test
    fun genuineErrorsKeepCardPendingAndSurfaceError() {
        val endpoint = "https://gate.example.com"
        val nowMs = Instant.parse("2026-12-27T12:00:30Z").toEpochMilli()
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        val evt = makeEvent("evt-keep", "2026-12-27T12:10:00Z", cursor = 5L)
        state.mergeIfActive(endpoint, epoch, isDemoMode = false, incoming = listOf(evt), nowEpochMs = nowMs)

        val genuineErrors = listOf(
            OkHttpTransport.parseErrorEnvelope(500, """{"error":{"code":"internal_error","message":"boom"}}"""),
            OkHttpTransport.parseErrorEnvelope(401, """{"error":{"code":"invalid_signature","message":"bad sig"}}"""),
            OkHttpTransport.parseErrorEnvelope(403, """{"error":{"code":"unenrolled_device","message":"denied"}}"""),
            OkHttpTransport.parseErrorEnvelope(404, """{"error":{"code":"device_not_found","message":"device not found"}}"""),
            OkHttpTransport.parseErrorEnvelope(409, """{"error":{"code":"replay_conflict","message":"replay"}}"""),
            IOException("network timeout")
        )

        for (err in genuineErrors) {
            val action = applyDecisionSubmitErrorToFeed(state, evt.id, err)
            assertEquals(DecisionSubmitErrorAction.KEEP_PENDING_AND_SHOW_ERROR, action)
            assertEquals(listOf("evt-keep"), state.currentEvents.map { it.id })
        }
    }

    @Test
    fun http410EventExpiredStillClassifiesAsDiscardExpired() {
        val gone = OkHttpTransport.parseErrorEnvelope(
            410,
            """{"error":{"code":"event_expired","message":"event 'evt-exp' has expired"}}"""
        )
        assertEquals(DecisionSubmitErrorAction.DISCARD_EXPIRED, classifyDecisionSubmitError(gone))
    }

    @Test
    fun mainActivityDiscardsAlreadyGoneWithoutToastOrDecisionHistory() {
        val candidates = listOf(
            File("src/main/java/com/ttmuse/sentinel/ui/MainActivity.kt"),
            File("apps/android/app/src/main/java/com/ttmuse/sentinel/ui/MainActivity.kt")
        )
        val sourceFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate MainActivity.kt from working directory ${File(".").absolutePath}")
        val source = sourceFile.readText()

        assertTrue(
            "MainActivity must dispatch decision submit errors via applyDecisionSubmitErrorToFeed",
            source.contains("when (applyDecisionSubmitErrorToFeed(liveFeedState, event.id, e))")
        )

        val branchMarker = "DecisionSubmitErrorAction.DISCARD_ALREADY_GONE -> {"
        val start = source.indexOf(branchMarker)
        assertTrue("Expected DISCARD_ALREADY_GONE branch in MainActivity.kt", start >= 0)
        val openBrace = start + branchMarker.length - 1
        var depth = 0
        var closeBrace = -1
        for (i in openBrace until source.length) {
            when (source[i]) {
                '{' -> depth++
                '}' -> {
                    depth--
                    if (depth == 0) {
                        closeBrace = i
                        break
                    }
                }
            }
        }
        assertTrue("Expected closing brace for DISCARD_ALREADY_GONE branch", closeBrace > openBrace)
        val branchBody = source.substring(openBrace + 1, closeBrace)

        assertTrue(branchBody.contains("ApprovalNotifier.cancelNotification(this@MainActivity, event.id)"))
        assertTrue(branchBody.contains("expandedCardView.finishDecision(eventStillPending = false, expiredNow = false)"))
        assertTrue(branchBody.contains("expandedCardView.clearAndHide()"))
        assertTrue(branchBody.contains("pushStateToWebView()"))
        assertFalse("Must not record a fresh local decision", branchBody.contains("liveDecisionHistory"))
        assertFalse("Must not show a blocking error alert/toast", branchBody.contains("Toast"))
        assertFalse("Must not show a dialog", branchBody.contains("AlertDialog"))
    }
}
