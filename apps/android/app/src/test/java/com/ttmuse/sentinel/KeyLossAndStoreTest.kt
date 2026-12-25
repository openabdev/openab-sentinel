package com.ttmuse.sentinel

import com.ttmuse.sentinel.crypto.EphemeralSoftwareKeyStore
import com.ttmuse.sentinel.crypto.KeyStoreError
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
}
