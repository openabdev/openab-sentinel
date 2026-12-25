package com.ttmuse.sentinel.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

enum class DeviceKeySource(val wireValue: String, val displayLabel: String) {
    STRONGBOX("strongbox", "Android Keystore (StrongBox)"),
    TEE("tee", "Android Keystore (TEE)"),
    SOFTWARE_TEST("software_test", "Software Key (Test Only)"),
    DEMO_LOCAL_KEY("demo_local_key", "Demo Key (Local Only)")
}

data class DeviceKeyInfo(
    val keyId: String,
    val publicKeyX963B64: String,
    val keySource: DeviceKeySource,
    val insideSecureHardware: Boolean,
    val securityLevelLabel: String
)

sealed class KeyStoreError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class KeyNotEnrolled(message: String = "Enrolled device key not found; re-pairing required.") :
        KeyStoreError(message)
    class KeyIdMismatch(expected: String, actual: String) :
        KeyStoreError("Device key mismatch (expected $expected, got $actual); re-pairing required.")
    class SigningFailed(message: String, cause: Throwable? = null) :
        KeyStoreError(message, cause)
}

/**
 * Device signing key lifecycle interface matching iOS #136/#139.
 * Loss or deletion of an enrolled key MUST fail closed ([KeyStoreError.KeyNotEnrolled])
 * and NEVER silently regenerate a replacement key.
 */
interface DeviceKeyStoring {
    /** Non-mutating check. Never generates a key if absent. */
    fun peekExistingKeyInfo(): DeviceKeyInfo?

    /** Loads existing key metadata or throws [KeyStoreError.KeyNotEnrolled]. Never regenerates. */
    fun loadExistingKeyInfo(): DeviceKeyInfo

    /** Explicitly generates a fresh key pair (called only during pairing). */
    fun enrollNewKey(): DeviceKeyInfo

    /** Produces an ECDSA-P256-SHA256 ASN.1 DER signature over [preimage]. Never regenerates. */
    fun sign(preimage: ByteArray): ByteArray

    /** Explicitly deletes key material (called on unpair or failed pairing cleanup). */
    fun deleteKey()
}

/**
 * Production Android Keystore EC P-256 key store.
 * - Non-exportable private key (`AndroidKeyStore`).
 * - StrongBox preferred on API 28+ with graceful TEE fallback on [StrongBoxUnavailableException].
 * - Reports hardware-backing diagnostics via [KeyInfo] for real-device Pixel evidence.
 */
class AndroidSentinelKeyStore(
    private val alias: String = DEFAULT_KEY_ALIAS
) : DeviceKeyStoring {

    companion object {
        const val DEFAULT_KEY_ALIAS = "com.ttmuse.sentinel.device-signing-key.v1"
        private const val PROVIDER = "AndroidKeyStore"
    }

    private fun openKeyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun peekExistingKeyInfo(): DeviceKeyInfo? {
        return try {
            loadExistingKeyInfo()
        } catch (_: Exception) {
            null
        }
    }

    override fun loadExistingKeyInfo(): DeviceKeyInfo {
        val ks = openKeyStore()
        if (!ks.containsAlias(alias)) {
            throw KeyStoreError.KeyNotEnrolled()
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw KeyStoreError.KeyNotEnrolled()
        val pubKey = entry.certificate.publicKey as? ECPublicKey
            ?: throw KeyStoreError.KeyNotEnrolled("Stored key is not EC P-256")
        return buildKeyInfo(entry.privateKey, pubKey)
    }

    override fun enrollNewKey(): DeviceKeyInfo {
        deleteKey()
        val keyPair = generateKeyPair(preferStrongBox = true)
        val pubKey = keyPair.public as ECPublicKey
        return buildKeyInfo(keyPair.private, pubKey)
    }

    private fun generateKeyPair(preferStrongBox: Boolean): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        val tryStrongBox = preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN
        ).apply {
            setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            setDigests(KeyProperties.DIGEST_SHA256)
            if (tryStrongBox) {
                setIsStrongBoxBacked(true)
            }
        }.build()

        return try {
            kpg.initialize(spec)
            kpg.generateKeyPair()
        } catch (e: StrongBoxUnavailableException) {
            generateKeyPair(preferStrongBox = false)
        }
    }

    override fun sign(preimage: ByteArray): ByteArray {
        val ks = openKeyStore()
        if (!ks.containsAlias(alias)) {
            throw KeyStoreError.KeyNotEnrolled()
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
            ?: throw KeyStoreError.KeyNotEnrolled()
        return try {
            Signature.getInstance("SHA256withECDSA").run {
                initSign(entry.privateKey)
                update(preimage)
                sign()
            }
        } catch (e: Exception) {
            throw KeyStoreError.SigningFailed("Keystore signing failed: ${e.message}", e)
        }
    }

    override fun deleteKey() {
        val ks = openKeyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    private fun buildKeyInfo(
        privateKey: java.security.PrivateKey,
        publicKey: ECPublicKey
    ): DeviceKeyInfo {
        val x963 = CanonicalPayloads.encodeX963P256PublicKey(publicKey)
        val keyId = CanonicalPayloads.deriveKeyId(x963)
        val pubB64 = Base64.getEncoder().encodeToString(x963)

        var insideHw = false
        var securityLabel = "Unknown"
        var source = DeviceKeySource.TEE
        try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, PROVIDER)
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            @Suppress("DEPRECATION")
            insideHw = info.isInsideSecureHardware
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                when (info.securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX -> {
                        securityLabel = "StrongBox"
                        source = DeviceKeySource.STRONGBOX
                        insideHw = true
                    }
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> {
                        securityLabel = "TEE"
                        source = DeviceKeySource.TEE
                        insideHw = true
                    }
                    KeyProperties.SECURITY_LEVEL_SOFTWARE -> {
                        securityLabel = "Software"
                        source = DeviceKeySource.SOFTWARE_TEST
                    }
                    else -> {
                        securityLabel = "Unknown (${info.securityLevel})"
                        source = if (insideHw) DeviceKeySource.TEE else DeviceKeySource.SOFTWARE_TEST
                    }
                }
            } else {
                securityLabel = if (insideHw) "Secure Hardware (TEE/StrongBox)" else "Software"
                source = if (insideHw) DeviceKeySource.TEE else DeviceKeySource.SOFTWARE_TEST
            }
        } catch (_: Exception) {
            securityLabel = "Unavailable"
        }

        return DeviceKeyInfo(
            keyId = keyId,
            publicKeyX963B64 = pubB64,
            keySource = source,
            insideSecureHardware = insideHw,
            securityLevelLabel = securityLabel
        )
    }
}

/**
 * Software EC P-256 key store strictly for JVM unit tests and Demo Mode ephemeral keys.
 * NEVER used for real paired production signing.
 */
class EphemeralSoftwareKeyStore(
    private val keySource: DeviceKeySource = DeviceKeySource.SOFTWARE_TEST,
    private val keyIdPrefix: String = "pk_"
) : DeviceKeyStoring {
    private var keyPair: KeyPair? = null

    override fun peekExistingKeyInfo(): DeviceKeyInfo? = keyPair?.let { infoFor(it) }

    override fun loadExistingKeyInfo(): DeviceKeyInfo =
        keyPair?.let { infoFor(it) } ?: throw KeyStoreError.KeyNotEnrolled()

    override fun enrollNewKey(): DeviceKeyInfo {
        val kpg = KeyPairGenerator.getInstance("EC")
        kpg.initialize(ECGenParameterSpec("secp256r1"))
        val kp = kpg.generateKeyPair()
        keyPair = kp
        return infoFor(kp)
    }

    override fun sign(preimage: ByteArray): ByteArray {
        val kp = keyPair ?: throw KeyStoreError.KeyNotEnrolled()
        return Signature.getInstance("SHA256withECDSA").run {
            initSign(kp.private)
            update(preimage)
            sign()
        }
    }

    override fun deleteKey() {
        keyPair = null
    }

    private fun infoFor(kp: KeyPair): DeviceKeyInfo {
        val pub = kp.public as ECPublicKey
        val x963 = CanonicalPayloads.encodeX963P256PublicKey(pub)
        val rawId = CanonicalPayloads.deriveKeyId(x963)
        val keyId = if (keyIdPrefix == "pk_") rawId else "$keyIdPrefix${rawId.removePrefix("pk_")}"
        return DeviceKeyInfo(
            keyId = keyId,
            publicKeyX963B64 = Base64.getEncoder().encodeToString(x963),
            keySource = keySource,
            insideSecureHardware = false,
            securityLevelLabel = keySource.displayLabel
        )
    }
}
