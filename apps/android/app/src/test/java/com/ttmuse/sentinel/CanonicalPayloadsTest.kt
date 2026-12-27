package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.CanonicalPayloads
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.model.DecisionKind
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECPublicKeySpec
import java.security.spec.ECPoint
import java.security.AlgorithmParameters
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.math.BigInteger
import java.time.Instant
import java.util.Base64

class CanonicalPayloadsTest {

    @Test
    fun decisionPreimageMatchesFrozenFormatByteForByte() {
        val bytes = CanonicalPayloads.buildDecisionPreimage(
            rpId = "gate.example.com",
            deviceId = "android-dev-1",
            keyId = "pk_0102030405060708",
            decisionId = "dec-uuid-1234",
            eventId = "evt_001",
            decision = DecisionKind.APPROVE,
            signedAt = "2026-12-25T06:00:00Z"
        )
        val expected = listOf(
            "sentinel-gate-decision-v1",
            "gate.example.com",
            "android-dev-1",
            "pk_0102030405060708",
            "dec-uuid-1234",
            "evt_001",
            "approve",
            "2026-12-25T06:00:00Z",
            ""
        ).joinToString("\n")
        assertEquals(expected, String(bytes, Charsets.UTF_8))
    }

    @Test
    fun pairingPreimageMatchesFrozenFormatByteForByte() {
        val bytes = CanonicalPayloads.buildPairingPreimage(
            rpId = "gate.example.com",
            tailnetIdentity = "owner@example.com",
            deviceId = "android-dev-1",
            keyId = "pk_0102030405060708",
            challenge = "chal-xyz"
        )
        val expected = listOf(
            "sentinel-gate-pairing-v1",
            "gate.example.com",
            "owner@example.com",
            "android-dev-1",
            "pk_0102030405060708",
            "chal-xyz",
            ""
        ).joinToString("\n")
        assertEquals(expected, String(bytes, Charsets.UTF_8))
    }

    @Test(expected = IllegalArgumentException::class)
    fun decisionPreimageRejectsNewlineInjection() {
        CanonicalPayloads.buildDecisionPreimage(
            rpId = "gate.example.com",
            deviceId = "dev",
            keyId = "pk_1",
            decisionId = "dec\ninjected",
            eventId = "evt",
            decision = DecisionKind.DENY,
            signedAt = "2026-12-25T06:00:00Z"
        )
    }

    @Test(expected = IllegalArgumentException::class)
    fun pairingPreimageRejectsEmptyField() {
        CanonicalPayloads.buildPairingPreimage(
            rpId = "gate.example.com",
            tailnetIdentity = "   ",
            deviceId = "dev",
            keyId = "pk_1",
            challenge = "chal"
        )
    }

    @Test
    fun x963PublicKeyAndDerSignatureVerifyCleanly() {
        val ks = EphemeralSoftwareKeyStore()
        val info = ks.enrollNewKey()
        val x963 = Base64.getDecoder().decode(info.publicKeyX963B64)
        assertEquals(65, x963.size)
        assertEquals(0x04.toByte(), x963[0])
        assertTrue(info.keyId.startsWith("pk_"))
        assertEquals(19, info.keyId.length)

        val preimage = CanonicalPayloads.buildDecisionPreimage(
            rpId = "gate.example.com",
            deviceId = "android-dev-1",
            keyId = info.keyId,
            decisionId = "dec-1",
            eventId = "evt-1",
            decision = DecisionKind.APPROVE,
            signedAt = CanonicalPayloads.formatRfc3339UtcSeconds(Instant.parse("2026-12-25T06:00:00Z"))
        )
        val derSig = ks.sign(preimage)

        // Reconstruct ECPublicKey strictly from the 65-byte X9.63 encoding (same as sentinel-gate-core).
        val params = AlgorithmParameters.getInstance("EC").apply {
            init(ECGenParameterSpec("secp256r1"))
        }
        val ecSpec = params.getParameterSpec(ECParameterSpec::class.java)
        val x = BigInteger(1, x963.copyOfRange(1, 33))
        val y = BigInteger(1, x963.copyOfRange(33, 65))
        val pubKey = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ECPoint(x, y), ecSpec))

        val ok = Signature.getInstance("SHA256withECDSA").run {
            initVerify(pubKey)
            update(preimage)
            verify(derSig)
        }
        assertTrue(ok)
    }
}
