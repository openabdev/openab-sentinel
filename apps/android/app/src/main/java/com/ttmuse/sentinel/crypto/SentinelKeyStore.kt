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
import java.security.MessageDigest
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64

enum class DeviceKeySource(val wireValue: String, val displayLabel: String) {
    STRONGBOX("strongbox", "Android Keystore (StrongBox)"),
    TEE("tee", "Android Keystore (TEE)"),
    HARDWARE_UNSPECIFIED("hardware_unspecified", "Hardware (API<31)"),
    SOFTWARE_TEST("software_test", "Software Key (Test Only)"),
    DEMO_LOCAL_KEY("demo_local_key", "Demo Key (Local Only)"),
    UNKNOWN("unknown", "Unknown / Unavailable")
}

data class DeviceKeyInfo(
    val keyId: String,
    val publicKeyX963B64: String,
    val keySource: DeviceKeySource,
    val insideSecureHardware: Boolean,
    val securityLevelLabel: String
) {
    /**
     * Production pairing requires verified hardware backing.
     * Software, demo, and unknown/unavailable keys fail closed.
     */
    val isProductionHardware: Boolean
        get() = insideSecureHardware && keySource in ACCEPTED_PRODUCTION_SOURCES

    companion object {
        val ACCEPTED_PRODUCTION_SOURCES = setOf(
            DeviceKeySource.STRONGBOX,
            DeviceKeySource.TEE,
            DeviceKeySource.HARDWARE_UNSPECIFIED
        )
    }
}

sealed class KeyStoreError(message: String, cause: Throwable? = null) : Exception(message, cause) {
    class KeyNotEnrolled(message: String = "Enrolled device key not found; re-pairing required.") :
        KeyStoreError(message)
    class KeyIdMismatch(expected: String, actual: String) :
        KeyStoreError("Device key mismatch (expected $expected, got $actual); re-pairing required.")
    class HardwareKeyRequired(keySource: DeviceKeySource, label: String) :
        KeyStoreError("Hardware-backed signing key required for production pairing (got ${keySource.wireValue} / $label).")
    class SigningFailed(message: String, cause: Throwable? = null) :
        KeyStoreError(message, cause)
}

/**
 * Deterministic per-endpoint Android Keystore alias derivation.
 * Candidate aliases allow non-destructive re-pairing without deleting the
 * currently working key before `/api/v1/pairing/complete` accepts the new enrollment.
 */
object KeyAliasPolicy {
    private const val PREFIX = "com.ttmuse.sentinel.device-signing-key.v2."
    private const val STEP_UP_PREFIX = "com.ttmuse.sentinel.step-up-signing-key.v1."

    fun aliasForEndpoint(normalizedEndpoint: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(normalizedEndpoint.trim().lowercase().toByteArray(Charsets.UTF_8))
        val hex = digest.take(16).joinToString("") { "%02x".format(it) }
        return "$PREFIX$hex"
    }

    fun stepUpAliasForEndpoint(normalizedEndpoint: String): String {
        val digest = MessageDigest.getInstance("SHA-256")
            .digest(normalizedEndpoint.trim().lowercase().toByteArray(Charsets.UTF_8))
        val hex = digest.take(16).joinToString("") { "%02x".format(it) }
        return "$STEP_UP_PREFIX$hex"
    }

    fun candidateAliasForEndpoint(normalizedEndpoint: String, nonce: String): String {
        val safeNonce = nonce.lowercase().replace(Regex("[^a-z0-9]"), "").take(16)
        require(safeNonce.isNotEmpty()) { "Candidate alias nonce must contain alphanumeric characters" }
        return "${aliasForEndpoint(normalizedEndpoint)}.pending.$safeNonce"
    }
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
 * Resolves isolated [DeviceKeyStoring] instances keyed by profile/candidate alias.
 */
interface KeyStoreProvider {
    fun forAlias(alias: String): DeviceKeyStoring
}

class AndroidKeyStoreProvider : KeyStoreProvider {
    override fun forAlias(alias: String): DeviceKeyStoring = AndroidSentinelKeyStore(alias)
}

/**
 * In-memory alias-isolated key store provider for JVM unit tests.
 * Allows verifying multi-endpoint A/B isolation and non-destructive re-pair lifecycles.
 */
class InMemoryKeyStoreProvider(
    private val factory: (alias: String) -> EphemeralSoftwareKeyStore = { EphemeralSoftwareKeyStore() }
) : KeyStoreProvider {
    private val stores = mutableMapOf<String, EphemeralSoftwareKeyStore>()

    override fun forAlias(alias: String): DeviceKeyStoring =
        stores.getOrPut(alias) { factory(alias) }

    fun aliasesWithKeys(): Set<String> =
        stores.filterValues { it.peekExistingKeyInfo() != null }.keys.toSet()
}

internal data class ClassifiedKeySecurity(
    val keySource: DeviceKeySource,
    val insideSecureHardware: Boolean,
    val securityLevelLabel: String
)

/**
 * Production Android Keystore EC P-256 key store.
 * - Non-exportable private key (`AndroidKeyStore`).
 * - StrongBox preferred on API 28+ with graceful TEE fallback on [StrongBoxUnavailableException].
 * - Reports hardware-backing diagnostics honestly via [KeyInfo] and fails closed on unknown/error.
 */
class AndroidSentinelKeyStore(
    private val alias: String = DEFAULT_KEY_ALIAS
) : DeviceKeyStoring {

    companion object {
        const val DEFAULT_KEY_ALIAS = "com.ttmuse.sentinel.device-signing-key.v1"
        private const val PROVIDER = "AndroidKeyStore"

        /**
         * Pure classification helper for [KeyInfo] fields so API < 31, API 31+,
         * unknown security levels, and exception paths can be unit tested deterministically.
         */
        internal fun classifyKeyInfo(
            sdkInt: Int,
            isInsideSecureHardware: Boolean,
            securityLevel: Int?
        ): ClassifiedKeySecurity {
            if (sdkInt >= Build.VERSION_CODES.S && securityLevel != null) {
                return when (securityLevel) {
                    KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                        ClassifiedKeySecurity(DeviceKeySource.STRONGBOX, true, "StrongBox")
                    KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                        ClassifiedKeySecurity(DeviceKeySource.TEE, true, "TEE")
                    KeyProperties.SECURITY_LEVEL_SOFTWARE ->
                        ClassifiedKeySecurity(DeviceKeySource.SOFTWARE_TEST, false, "Software")
                    else ->
                        ClassifiedKeySecurity(
                            DeviceKeySource.UNKNOWN,
                            false,
                            "Unknown ($securityLevel)"
                        )
                }
            }
            return if (isInsideSecureHardware) {
                // On API < 31, KeyInfo cannot distinguish TEE vs StrongBox; report honestly.
                ClassifiedKeySecurity(
                    DeviceKeySource.HARDWARE_UNSPECIFIED,
                    true,
                    "Hardware (API<31)"
                )
            } else {
                ClassifiedKeySecurity(DeviceKeySource.SOFTWARE_TEST, false, "Software")
            }
        }

        internal fun unknownKeySecurity(): ClassifiedKeySecurity =
            ClassifiedKeySecurity(DeviceKeySource.UNKNOWN, false, "Unavailable")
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

        val classified = try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, PROVIDER)
            val info = factory.getKeySpec(privateKey, KeyInfo::class.java)
            @Suppress("DEPRECATION")
            val insideHw = info.isInsideSecureHardware
            val securityLevel = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                info.securityLevel
            } else {
                null
            }
            classifyKeyInfo(Build.VERSION.SDK_INT, insideHw, securityLevel)
        } catch (_: Exception) {
            unknownKeySecurity()
        }

        return DeviceKeyInfo(
            keyId = keyId,
            publicKeyX963B64 = pubB64,
            keySource = classified.keySource,
            insideSecureHardware = classified.insideSecureHardware,
            securityLevelLabel = classified.securityLevelLabel
        )
    }
}

/**
 * Software EC P-256 key store strictly for JVM unit tests, debug simulated pairing,
 * and Demo Mode ephemeral keys. NEVER used for real paired production signing.
 */
class EphemeralSoftwareKeyStore(
    private val keySource: DeviceKeySource = DeviceKeySource.SOFTWARE_TEST,
    private val keyIdPrefix: String = "pk_",
    private val simulatedInsideHardware: Boolean = false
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
        val x963 = CanonicalPayloads.encodeX963P256PublicKey(kp.public as ECPublicKey)
        val rawId = CanonicalPayloads.deriveKeyId(x963)
        val keyId = if (keyIdPrefix == "pk_") rawId else keyIdPrefix + rawId.removePrefix("pk_")
        return DeviceKeyInfo(
            keyId = keyId,
            publicKeyX963B64 = Base64.getEncoder().encodeToString(x963),
            keySource = keySource,
            insideSecureHardware = simulatedInsideHardware,
            securityLevelLabel = keySource.displayLabel
        )
    }
}
