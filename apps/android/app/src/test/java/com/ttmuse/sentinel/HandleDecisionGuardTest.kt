package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.EventSource
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.ui.DecisionExecutionOutcome
import com.ttmuse.sentinel.ui.executeDecisionFlow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File

/**
 * Production-path regression tests for MainActivity.handleDecision's stale-detail guard (#314).
 *
 * Drives [executeDecisionFlow] directly (the exact function MainActivity.handleDecision delegates to)
 * against a real [LiveFeedState] so removing or bypassing either the pre-biometric or post-biometric
 * guard breaks these tests, and includes a structural wiring guard verifying `MainActivity.handleDecision`
 * delegates exclusively to [executeDecisionFlow] with live mode evaluation and immediate dispatch timing.
 */
class HandleDecisionGuardTest {

    private val endpoint = "https://gate.example.com"

    private fun makeEvent(id: String = "evt-stale-1") = GateEvent(
        id = id,
        cursor = 10L,
        caller = "tester",
        target = "demo-org/demo-repo",
        action = "open PR",
        title = "Event $id",
        reason = "test",
        risk = RiskLevel.ORANGE,
        expiry = "2099-01-01T00:00:00Z",
        status = EventStatus.PENDING
    )

    private fun newActiveState(event: GateEvent): Pair<LiveFeedState, Long> {
        val state = LiveFeedState()
        val epoch = state.resetFor(endpoint)
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = listOf(event)
        )
        return state to epoch
    }

    @Test
    fun preBiometricSnapshotOmissionBlocksBiometricAndSubmit() = runTest {
        val staleDetailCopy = makeEvent()
        val (state, epoch) = newActiveState(staleDetailCopy)
        // Authoritative snapshot omits the event while detail sheet still holds staleDetailCopy.
        state.reconcileSnapshotIfActive(
            endpoint = endpoint,
            epoch = epoch,
            isDemoMode = false,
            snapshot = emptyList()
        )

        var authorizeCalls = 0
        var discardCalls = 0
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = staleDetailCopy,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { state.currentEvents },
            isKnownExpired = { state.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DISCARDED_PRE_BIOMETRIC, outcome)
        assertEquals(1, discardCalls)
        assertEquals(0, authorizeCalls)
        assertEquals(0, submitCalls)
    }

    @Test
    fun preBiometricExplicitExpiryBlocksBiometricAndSubmit() = runTest {
        val staleDetailCopy = makeEvent()
        val (state, _) = newActiveState(staleDetailCopy)
        state.discardExpiredEvent(staleDetailCopy.id, fallbackEvent = staleDetailCopy)

        var authorizeCalls = 0
        var discardCalls = 0
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = staleDetailCopy,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { state.currentEvents },
            isKnownExpired = { state.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DISCARDED_PRE_BIOMETRIC, outcome)
        assertEquals(1, discardCalls)
        assertEquals(0, authorizeCalls)
        assertEquals(0, submitCalls)
    }

    @Test
    fun postBiometricExpiryBlocksSignerAndSubmit() = runTest {
        val staleDetailCopy = makeEvent()
        val (state, _) = newActiveState(staleDetailCopy)

        var authorizeCalls = 0
        var discardCalls = 0
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = staleDetailCopy,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { state.currentEvents },
            isKnownExpired = { state.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                // Event expires while the biometric prompt is in flight.
                state.discardExpiredEvent(staleDetailCopy.id, fallbackEvent = staleDetailCopy)
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DISCARDED_POST_BIOMETRIC, outcome)
        assertEquals(1, authorizeCalls)
        assertEquals(1, discardCalls)
        assertEquals(0, submitCalls)
    }

    @Test
    fun postBiometricSnapshotOmissionBlocksSignerAndSubmit() = runTest {
        val staleDetailCopy = makeEvent()
        val (state, epoch) = newActiveState(staleDetailCopy)

        var authorizeCalls = 0
        var discardCalls = 0
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = staleDetailCopy,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { state.currentEvents },
            isKnownExpired = { state.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                // Authoritative empty snapshot omits the event while biometric prompt is in flight.
                state.reconcileSnapshotIfActive(
                    endpoint = endpoint,
                    epoch = epoch,
                    isDemoMode = false,
                    snapshot = emptyList()
                )
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DISCARDED_POST_BIOMETRIC, outcome)
        assertEquals(1, authorizeCalls)
        assertEquals(1, discardCalls)
        assertEquals(0, submitCalls)
    }

    @Test
    fun stillPendingAfterBiometricSubmitsOnceWithOwnerPresence() = runTest {
        val event = makeEvent()
        val (state, _) = newActiveState(event)

        var authorizeCalls = 0
        var discardCalls = 0
        var submittedVerified: Boolean? = null
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = event,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { state.currentEvents },
            isKnownExpired = { state.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { verified ->
                submitCalls++
                submittedVerified = verified
            }
        )

        assertEquals(DecisionExecutionOutcome.SUBMITTED, outcome)
        assertEquals(1, authorizeCalls)
        assertEquals(0, discardCalls)
        assertEquals(1, submitCalls)
        assertEquals(true, submittedVerified)
    }

    @Test
    fun modeFlipDemoToLiveDuringAuthorizeReEvaluatesPostGuardAndDiscardsExpired() = runTest {
        val event = makeEvent()
        val (liveState, _) = newActiveState(event)
        liveState.discardExpiredEvent(event.id, fallbackEvent = event)
        val demoEvents = listOf(event)

        var demoMode = true
        var isDemoReads = 0
        var authorizeCalls = 0
        var discardCalls = 0
        var demoCalls = 0
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = event,
            decision = DecisionKind.APPROVE,
            isDemoMode = {
                isDemoReads++
                demoMode
            },
            pendingEvents = { if (demoMode) demoEvents else liveState.currentEvents },
            isKnownExpired = { liveState.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                // Mode flips from demo to live while biometric prompt is in flight.
                demoMode = false
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { demoCalls++ },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DISCARDED_POST_BIOMETRIC, outcome)
        assertEquals(2, isDemoReads) // pre-guard (true) + post-guard (false)
        assertEquals(1, authorizeCalls)
        assertEquals(1, discardCalls)
        assertEquals(0, demoCalls)
        assertEquals(0, submitCalls)
    }

    @Test
    fun modeFlipLiveToDemoDuringAuthorizeReEvaluatesAllThreeReadPoints() = runTest {
        val event = makeEvent()
        val (liveState, _) = newActiveState(event)
        val demoEvents = listOf(event)

        var demoMode = false
        var isDemoReads = 0
        var authorizeCalls = 0
        var discardCalls = 0
        var demoCalls = 0
        var demoVerified: Boolean? = null
        var submitCalls = 0

        val outcome = executeDecisionFlow(
            event = event,
            decision = DecisionKind.APPROVE,
            isDemoMode = {
                isDemoReads++
                demoMode
            },
            pendingEvents = { if (demoMode) demoEvents else liveState.currentEvents },
            isKnownExpired = { liveState.isKnownExpired(it) },
            discardExpiredLocally = { _, _ -> discardCalls++ },
            authorize = {
                authorizeCalls++
                // Live event expires and mode flips to demo while biometric prompt is in flight.
                liveState.discardExpiredEvent(event.id, fallbackEvent = event)
                demoMode = true
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { verified ->
                demoCalls++
                demoVerified = verified
            },
            submitLiveDecision = { submitCalls++ }
        )

        assertEquals(DecisionExecutionOutcome.DEMO_RECORDED, outcome)
        assertEquals(3, isDemoReads) // pre-guard (false) + post-guard (true) + dispatch (true)
        assertEquals(1, authorizeCalls)
        assertEquals(0, discardCalls)
        assertEquals(1, demoCalls)
        assertEquals(true, demoVerified)
        assertEquals(0, submitCalls)
    }

    @Test
    fun localSimulatedEventWithCollidingExpiredIdBypassesExpiryGuardWhileLiveEventDoesNot() = runTest {
        val collidingId = "evt_demo_gen_42"
        val liveEvent = makeEvent(id = collidingId).copy(source = EventSource.LIVE)
        val simEvent = makeEvent(id = collidingId).copy(source = EventSource.LOCAL_SIMULATED)
        val (liveState, _) = newActiveState(liveEvent)
        // Mark the colliding ID as expired in LiveFeedState via the LIVE event.
        liveState.discardExpiredEvent(collidingId, fallbackEvent = liveEvent)
        assertTrue(liveState.isKnownExpired(collidingId))

        // LOCAL_SIMULATED event with the same ID must NOT enter the expired-event discard path.
        var simAuthorizeCalls = 0
        var simDiscardCalls = 0
        var simSubmitCalls = 0
        val simOutcome = executeDecisionFlow(
            event = simEvent,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { listOf(simEvent) },
            isKnownExpired = { id -> !simEvent.isLocalSimulated && liveState.isKnownExpired(id) },
            discardExpiredLocally = { _, _ -> simDiscardCalls++ },
            authorize = {
                simAuthorizeCalls++
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { simSubmitCalls++ }
        )
        assertEquals(DecisionExecutionOutcome.SUBMITTED, simOutcome)
        assertEquals(0, simDiscardCalls)
        assertEquals(1, simAuthorizeCalls)
        assertEquals(1, simSubmitCalls)

        // LIVE event with that same ID must STILL enter the expired-event discard path.
        var liveAuthorizeCalls = 0
        var liveDiscardCalls = 0
        var liveSubmitCalls = 0
        val liveOutcome = executeDecisionFlow(
            event = liveEvent,
            decision = DecisionKind.APPROVE,
            isDemoMode = { false },
            pendingEvents = { listOf(liveEvent) },
            isKnownExpired = { id -> !liveEvent.isLocalSimulated && liveState.isKnownExpired(id) },
            discardExpiredLocally = { _, _ -> liveDiscardCalls++ },
            authorize = {
                liveAuthorizeCalls++
                BiometricGateResult.Allowed(verified = true, methodLabel = "biometric")
            },
            onBiometricDenied = { error("Unexpected biometric denial: $it") },
            onDemoDecision = { error("Unexpected demo decision") },
            submitLiveDecision = { liveSubmitCalls++ }
        )
        assertEquals(DecisionExecutionOutcome.DISCARDED_PRE_BIOMETRIC, liveOutcome)
        assertEquals(1, liveDiscardCalls)
        assertEquals(0, liveAuthorizeCalls)
        assertEquals(0, liveSubmitCalls)
    }

    @Test
    fun handleDecisionDelegatesExclusivelyToExecuteDecisionFlow() {
        val candidates = listOf(
            File("src/main/java/com/ttmuse/sentinel/ui/MainActivity.kt"),
            File("apps/android/app/src/main/java/com/ttmuse/sentinel/ui/MainActivity.kt")
        )
        val sourceFile = candidates.firstOrNull { it.isFile }
            ?: error("Could not locate MainActivity.kt from working directory ${File(".").absolutePath}")
        val source = sourceFile.readText()

        val sig = "private fun handleDecision(event: GateEvent, decision: DecisionKind)"
        val startIdx = source.indexOf(sig)
        assertTrue("Expected $sig in MainActivity.kt", startIdx >= 0)

        val openBrace = source.indexOf('{', startIdx + sig.length)
        assertTrue("Expected opening brace for handleDecision", openBrace >= 0)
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
        assertTrue("Expected closing brace for handleDecision", closeBrace > openBrace)

        val body = source.substring(openBrace + 1, closeBrace)
            .lines()
            .filterNot { it.trim().startsWith("//") }
            .joinToString("\n")
            .trim()

        // Must launch on Dispatchers.Main.immediate so pre-biometric guard runs synchronously (B2).
        assertTrue(
            "handleDecision must use scope.launch(Dispatchers.Main.immediate) { executeDecisionFlow(...) }",
            Regex("""^scope\.launch\(Dispatchers\.Main\.immediate\)\s*\{\s*executeDecisionFlow\(""").containsMatchIn(body)
        )
        assertTrue(
            "handleDecision must end immediately after executeDecisionFlow(...) with no parallel logic",
            Regex("""\)\s*\}\s*$""").containsMatchIn(body)
        )

        // Ensure isDemoMode is passed as a live lambda, not a snapshotted Boolean (B11).
        assertTrue(
            "handleDecision must pass isDemoMode = { store.demoModeEnabled }",
            body.contains("isDemoMode = { store.demoModeEnabled }")
        )
        // Ensure all authoritative guard/dispatch hooks remain wired through executeDecisionFlow.
        for (required in listOf(
            "event = event",
            "decision = decision",
            "pendingEvents = { currentEvents() }",
            "isKnownExpired = { id -> !isLocalSimulatedEvent(event) && liveFeedState.isKnownExpired(id) }",
            "discardExpiredLocally = { id, fallback -> discardExpiredLocally(id, fallbackEvent = fallback) }"
        )) {
            assertTrue("handleDecision missing expected wiring: $required", body.contains(required))
        }
        assertTrue(
            "handleDecision missing expected submitLiveDecision wiring",
            Regex("""submitLiveDecision\s*=\s*\{\s*ownerPresenceVerified\s*->\s*submitSignedDecision\(event,\s*decision,\s*ownerPresenceVerified\)\s*\}""")
                .containsMatchIn(body)
        )
        assertEquals(
            "handleDecision must invoke executeDecisionFlow exactly once",
            1,
            Regex("""\bexecuteDecisionFlow\s*\(""").findAll(body).count()
        )
    }
}
