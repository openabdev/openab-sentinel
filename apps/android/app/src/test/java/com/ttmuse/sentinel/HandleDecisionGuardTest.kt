package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.EventStatus
import com.ttmuse.sentinel.model.GateEvent
import com.ttmuse.sentinel.model.RiskLevel
import com.ttmuse.sentinel.store.LiveFeedState
import com.ttmuse.sentinel.ui.DecisionExecutionOutcome
import com.ttmuse.sentinel.ui.executeDecisionFlow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Test

/**
 * Production-path regression tests for MainActivity.handleDecision's stale-detail guard (#314).
 *
 * Drives [executeDecisionFlow] directly (the exact function MainActivity.handleDecision delegates to)
 * against a real [LiveFeedState] so removing or bypassing either the pre-biometric or post-biometric
 * guard breaks these tests.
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
            isDemoMode = false,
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
            isDemoMode = false,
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
            isDemoMode = false,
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
            isDemoMode = false,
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
            isDemoMode = false,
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
}
