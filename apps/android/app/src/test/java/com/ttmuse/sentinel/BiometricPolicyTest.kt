package com.ttmuse.sentinel

import com.ttmuse.sentinel.auth.BiometricAuthenticator
import com.ttmuse.sentinel.auth.BiometricGateResult
import com.ttmuse.sentinel.auth.BiometricPolicyGate
import com.ttmuse.sentinel.model.BiometricPolicy
import com.ttmuse.sentinel.model.DecisionKind
import com.ttmuse.sentinel.model.RiskLevel
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

private class FakeBiometricAuth(
    private val available: Boolean,
    private val succeed: Boolean = true
) : BiometricAuthenticator {
    var promptCount = 0

    override fun isAvailable(): Pair<Boolean, String?> =
        if (available) true to null else false to "Not enrolled"

    override suspend fun prompt(title: String, subtitle: String): BiometricGateResult {
        promptCount += 1
        return if (succeed) {
            BiometricGateResult.Allowed(verified = true, methodLabel = "FakeBiometric")
        } else {
            BiometricGateResult.Denied("User canceled")
        }
    }
}

class BiometricPolicyTest {

    @Test
    fun defaultPolicyIsHighOnly() {
        assertEquals(BiometricPolicy.HIGH_ONLY, BiometricPolicy.DEFAULT)
    }

    @Test
    fun fullFourTierMatrixMatchesIssue130() {
        // ALL
        assertTrue(BiometricPolicy.ALL.requiresBiometric(DecisionKind.APPROVE, RiskLevel.NONE))
        assertTrue(BiometricPolicy.ALL.requiresBiometric(DecisionKind.APPROVE, RiskLevel.ORANGE))
        assertTrue(BiometricPolicy.ALL.requiresBiometric(DecisionKind.APPROVE, RiskLevel.RED))

        // NONE
        assertFalse(BiometricPolicy.NONE.requiresBiometric(DecisionKind.APPROVE, RiskLevel.NONE))
        assertFalse(BiometricPolicy.NONE.requiresBiometric(DecisionKind.APPROVE, RiskLevel.ORANGE))
        assertFalse(BiometricPolicy.NONE.requiresBiometric(DecisionKind.APPROVE, RiskLevel.RED))

        // MEDIUM_AND_HIGH
        assertFalse(BiometricPolicy.MEDIUM_AND_HIGH.requiresBiometric(DecisionKind.APPROVE, RiskLevel.NONE))
        assertTrue(BiometricPolicy.MEDIUM_AND_HIGH.requiresBiometric(DecisionKind.APPROVE, RiskLevel.ORANGE))
        assertTrue(BiometricPolicy.MEDIUM_AND_HIGH.requiresBiometric(DecisionKind.APPROVE, RiskLevel.RED))

        // HIGH_ONLY
        assertFalse(BiometricPolicy.HIGH_ONLY.requiresBiometric(DecisionKind.APPROVE, RiskLevel.NONE))
        assertFalse(BiometricPolicy.HIGH_ONLY.requiresBiometric(DecisionKind.APPROVE, RiskLevel.ORANGE))
        assertTrue(BiometricPolicy.HIGH_ONLY.requiresBiometric(DecisionKind.APPROVE, RiskLevel.RED))

        // Deny NEVER requires biometrics at ANY tier or risk level.
        for (policy in BiometricPolicy.entries) {
            for (risk in RiskLevel.entries) {
                assertFalse(policy.requiresBiometric(DecisionKind.DENY, risk))
            }
        }
    }

    @Test
    fun denyNeverInvokesBiometricPrompt() = runTest {
        val auth = FakeBiometricAuth(available = false)
        val gate = BiometricPolicyGate(auth)
        for (policy in BiometricPolicy.entries) {
            for (risk in RiskLevel.entries) {
                val res = gate.authorize(policy, DecisionKind.DENY, risk, "evt_1")
                assertTrue(res is BiometricGateResult.Allowed)
                assertFalse((res as BiometricGateResult.Allowed).verified)
            }
        }
        assertEquals(0, auth.promptCount)
    }

    @Test
    fun requiredApproveFailsClosedWhenBiometricUnavailable() = runTest {
        val auth = FakeBiometricAuth(available = false)
        val gate = BiometricPolicyGate(auth)
        val res = gate.authorize(BiometricPolicy.HIGH_ONLY, DecisionKind.APPROVE, RiskLevel.RED, "evt_red")
        assertTrue(res is BiometricGateResult.Denied)
        assertTrue((res as BiometricGateResult.Denied).unavailable)
        assertEquals(0, auth.promptCount)
    }

    @Test
    fun requiredApprovePromptsAndSetsVerifiedTrueOnSuccess() = runTest {
        val auth = FakeBiometricAuth(available = true, succeed = true)
        val gate = BiometricPolicyGate(auth)
        val res = gate.authorize(BiometricPolicy.MEDIUM_AND_HIGH, DecisionKind.APPROVE, RiskLevel.ORANGE, "evt_org")
        assertTrue(res is BiometricGateResult.Allowed)
        assertTrue((res as BiometricGateResult.Allowed).verified)
        assertEquals(1, auth.promptCount)
    }
}
