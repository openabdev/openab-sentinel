package com.ttmuse.sentinel

import android.os.Build
import android.security.keystore.KeyProperties
import com.ttmuse.sentinel.crypto.AndroidSentinelKeyStore
import com.ttmuse.sentinel.crypto.DeviceKeyInfo
import com.ttmuse.sentinel.crypto.DeviceKeySource
import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.KeyStoreError
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test

class KeyLossAndStoreTest {

    @Test
    fun peekNeverGeneratesKeyWhenMissing() {
        val ks = EphemeralSoftwareKeyStore()
        assertNull(ks.peekExistingKeyInfo())
        assertNull(ks.peekExistingKeyInfo())
    }

    @Test
    fun loadAndSignFailClosedWithoutSilentlyRegenerating() {
        val ks = EphemeralSoftwareKeyStore()
        val enrolled = ks.enrollNewKey()
        assertNotNull(enrolled)

        // Simulate key loss (e.g. hardware reset or OS invalidation).
        ks.deleteKey()
        assertNull(ks.peekExistingKeyInfo())

        try {
            ks.loadExistingKeyInfo()
            fail("Expected KeyNotEnrolled")
        } catch (_: KeyStoreError.KeyNotEnrolled) {
            // expected
        }

        try {
            ks.sign("test".toByteArray())
            fail("Expected KeyNotEnrolled")
        } catch (_: KeyStoreError.KeyNotEnrolled) {
            // expected
        }

        assertNull("Key must NEVER be silently regenerated after loss", ks.peekExistingKeyInfo())
        assertTrue(enrolled.keyId.startsWith("pk_"))
    }

    @Test
    fun classifyKeyInfoReportsHonestlyAcrossApiLevelsAndErrors() {
        // API 31+ StrongBox / TEE / Software / Unknown
        val sb = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.S,
            isInsideSecureHardware = true,
            securityLevel = KeyProperties.SECURITY_LEVEL_STRONGBOX
        )
        assertEquals(DeviceKeySource.STRONGBOX, sb.keySource)
        assertTrue(sb.insideSecureHardware)

        val tee = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.S,
            isInsideSecureHardware = true,
            securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT
        )
        assertEquals(DeviceKeySource.TEE, tee.keySource)
        assertTrue(tee.insideSecureHardware)

        val sw = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.S,
            isInsideSecureHardware = false,
            securityLevel = KeyProperties.SECURITY_LEVEL_SOFTWARE
        )
        assertEquals(DeviceKeySource.SOFTWARE_TEST, sw.keySource)
        assertFalse(sw.insideSecureHardware)

        val unk = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.S,
            isInsideSecureHardware = true,
            securityLevel = 999
        )
        assertEquals(DeviceKeySource.UNKNOWN, unk.keySource)
        assertFalse(unk.insideSecureHardware)

        // API < 31: must NOT claim StrongBox or TEE speculatively
        val preS = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.R,
            isInsideSecureHardware = true,
            securityLevel = null
        )
        assertEquals(DeviceKeySource.HARDWARE_UNSPECIFIED, preS.keySource)
        assertEquals("Hardware (API<31)", preS.securityLevelLabel)
        assertTrue(preS.insideSecureHardware)

        val preSSoft = AndroidSentinelKeyStore.classifyKeyInfo(
            sdkInt = Build.VERSION_CODES.R,
            isInsideSecureHardware = false,
            securityLevel = null
        )
        assertEquals(DeviceKeySource.SOFTWARE_TEST, preSSoft.keySource)
        assertFalse(preSSoft.insideSecureHardware)

        // Exception path: UNKNOWN, never TEE
        val err = AndroidSentinelKeyStore.unknownKeySecurity()
        assertEquals(DeviceKeySource.UNKNOWN, err.keySource)
        assertFalse(err.insideSecureHardware)
        assertEquals("Unavailable", err.securityLevelLabel)

        val unknownInfo = DeviceKeyInfo("pk_1", "B64", err.keySource, err.insideSecureHardware, err.securityLevelLabel)
        assertFalse(unknownInfo.isProductionHardware)
    }
}
