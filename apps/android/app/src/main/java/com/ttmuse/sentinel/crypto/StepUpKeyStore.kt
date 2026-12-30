package com.ttmuse.sentinel.crypto

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

data class StepUpKeyMetadata(
    val keyId: String,
    val publicKeyX963B64: String,
    val keySource: DeviceKeySource = DeviceKeySource.UNKNOWN,
    val insideSecureHardware: Boolean = false,
    val securityLevelLabel: String = "Unavailable"
) {
    /**
     * Production step-up keys require verified hardware backing (StrongBox, TEE, or
     * pre-API-31 secure hardware). Software and unknown/unavailable keys fail closed.
     */
    val isProductionHardware: Boolean
        get() = insideSecureHardware && keySource in DeviceKeyInfo.ACCEPTED_PRODUCTION_SOURCES
}

sealed class StepUpKeyError(message: String, cause: Throwable? = null) : SecurityException(message, cause) {
    class KeyNotFound(message: String = "Dedicated step-up key not found.") :
        StepUpKeyError(message)

    class KeyInvalidated(
        message: String = "Biometric enrollment changed; dedicated step-up key was permanently invalidated.",
        cause: Throwable? = null
    ) : StepUpKeyError(message, cause)

    class HardwareKeyRequired(keySource: DeviceKeySource, label: String) :
        StepUpKeyError("Hardware-backed step-up key required (got ${keySource.wireValue} / $label).")

    class KeyIdMismatch(expected: String, actual: String?) :
        StepUpKeyError("Step-up key mismatch after registration (server expected $expected, local is ${actual ?: "none"}).")

    class BiometricUnavailable(message: String) :
        StepUpKeyError(message)

    class UserCancelled(message: String = "Biometric step-up verification was cancelled.") :
        StepUpKeyError(message)

    class SigningFailed(message: String, cause: Throwable? = null) :
        StepUpKeyError(message, cause)
}

/**
 * Persists the currently active Keystore alias for a given endpoint's step-up key so
 * rotations can generate under a staging alias and promote atomically after server acceptance.
 */
interface StepUpKeyAliasStore {
    fun activeAlias(): String
    fun setActiveAlias(alias: String)
}

class InMemoryStepUpAliasStore(initialAlias: String) : StepUpKeyAliasStore {
    @Volatile
    private var current: String = initialAlias

    override fun activeAlias(): String = current
    override fun setActiveAlias(alias: String) {
        current = alias
    }
}

class SharedPreferencesStepUpAliasStore(
    context: Context,
    private val baseAlias: String
) : StepUpKeyAliasStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun activeAlias(): String =
        prefs.getString(baseAlias, null)?.takeIf { it.isNotBlank() } ?: baseAlias

    override fun setActiveAlias(alias: String) {
        prefs.edit().putString(baseAlias, alias).apply()
    }

    companion object {
        private const val PREFS_NAME = "sentinel_step_up_aliases"
    }
}

/**
 * Handle to a newly generated step-up key stored under a staging alias.
 * Allows non-destructive rotation: the previous active key remains intact until
 * [promote] is called after server registration succeeds.
 */
interface StagingStepUpKey {
    val alias: String
    val metadata: StepUpKeyMetadata
    fun prepareSignature(): Signature
    fun promote()
    fun discard()
}

/**
 * Abstraction over a dedicated biometric-bound EC P-256 signing key in Android Keystore.
 * Every signing operation requires initializing a [Signature] and unlocking it via
 * [BiometricCryptoSigner] (`BiometricPrompt.CryptoObject`).
 */
interface StepUpKeyStoring {
    /** Returns metadata for the currently active step-up key without generating one, or null if absent. */
    fun peekKeyMetadata(): StepUpKeyMetadata?

    /**
     * Generates a fresh hardware-verified biometric-bound step-up key under a staging alias.
     * Does NOT overwrite or delete the currently active working key.
     */
    fun generateStagingKey(nonce: String): StagingStepUpKey

    /**
     * Loads the active private key and initializes a `SHA256withECDSA` [Signature] object
     * ready to be wrapped in `BiometricPrompt.CryptoObject`.
     *
     * @throws StepUpKeyError.KeyNotFound if no key exists for the active alias.
     * @throws StepUpKeyError.KeyInvalidated if biometric enrollment invalidated the key.
     */
    fun prepareSignature(): Signature

    /** Best-effort deletion of the currently active step-up key material. */
    fun deleteKey()
}

/**
 * Executes real hardware-backed biometric signing using `BiometricPrompt.CryptoObject(signature)`.
 */
interface BiometricCryptoSigner {
    fun isAvailable(): Pair<Boolean, String?>

    suspend fun signWithBiometric(
        signature: Signature,
        preimage: ByteArray,
        title: String,
        subtitle: String
    ): ByteArray
}

/**
 * Production Android Keystore dedicated step-up key store (`#547` Option 2):
 * - EC `secp256r1`, `PURPOSE_SIGN`, `DIGEST_SHA256`.
 * - StrongBox preferred on API 28+ with graceful TEE fallback on [StrongBoxUnavailableException].
 * - `setUserAuthenticationRequired(true)` with per-use `AUTH_BIOMETRIC_STRONG` (API 30+)
 *   or `setUserAuthenticationValidityDurationSeconds(-1)` (API < 30).
 * - `setInvalidatedByBiometricEnrollment(true)` so biometric changes cleanly invalidate the key.
 * - Verifies hardware backing via [KeyInfo] after generation and fails closed on software/unknown backing.
 * - Supports staging-alias rotation so failed/cancelled registration preserves the existing working key.
 */
class AndroidStepUpKeyStore(
    private val baseAlias: String,
    private val aliasStore: StepUpKeyAliasStore = InMemoryStepUpAliasStore(baseAlias)
) : StepUpKeyStoring {

    companion object {
        private const val PROVIDER = "AndroidKeyStore"

        internal fun stagingAliasFor(baseAlias: String, nonce: String): String {
            val safeNonce = nonce.lowercase().replace(Regex("[^a-z0-9]"), "").take(16)
            require(safeNonce.isNotEmpty()) { "Staging alias nonce must contain alphanumeric characters" }
            return "$baseAlias.pending.$safeNonce"
        }

        /**
         * Fails closed if a newly generated step-up key is not backed by verified secure hardware.
         */
        internal fun requireHardwareBacked(metadata: StepUpKeyMetadata) {
            if (!metadata.isProductionHardware) {
                throw StepUpKeyError.HardwareKeyRequired(
                    metadata.keySource,
                    metadata.securityLevelLabel
                )
            }
        }
    }

    private fun openKeyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun peekKeyMetadata(): StepUpKeyMetadata? = peekAliasMetadata(aliasStore.activeAlias())

    private fun peekAliasMetadata(alias: String): StepUpKeyMetadata? {
        return try {
            val ks = openKeyStore()
            if (!ks.containsAlias(alias)) return null
            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
            val pubKey = entry.certificate.publicKey as? ECPublicKey ?: return null
            buildMetadata(entry.privateKey, pubKey)
        } catch (_: Exception) {
            null
        }
    }

    override fun generateStagingKey(nonce: String): StagingStepUpKey {
        val stagingAlias = stagingAliasFor(baseAlias, nonce)
        deleteAliasBestEffort(stagingAlias)
        val kp = generateKeyPair(stagingAlias, preferStrongBox = true)
        val metadata = buildMetadata(kp.private, kp.public as ECPublicKey)
        try {
            requireHardwareBacked(metadata)
        } catch (err: Exception) {
            deleteAliasBestEffort(stagingAlias)
            throw err
        }

        return object : StagingStepUpKey {
            override val alias: String = stagingAlias
            override val metadata: StepUpKeyMetadata = metadata

            override fun prepareSignature(): Signature = prepareAliasSignature(stagingAlias)

            override fun promote() {
                val previousAlias = aliasStore.activeAlias()
                aliasStore.setActiveAlias(stagingAlias)
                if (previousAlias != stagingAlias) {
                    deleteAliasBestEffort(previousAlias)
                }
            }

            override fun discard() {
                deleteAliasBestEffort(stagingAlias)
            }
        }
    }

    private fun generateKeyPair(targetAlias: String, preferStrongBox: Boolean): KeyPair {
        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, PROVIDER)
        val tryStrongBox = preferStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        val spec = KeyGenParameterSpec.Builder(
            targetAlias,
            KeyProperties.PURPOSE_SIGN
        ).apply {
            setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            setDigests(KeyProperties.DIGEST_SHA256)
            setUserAuthenticationRequired(true)
            setInvalidatedByBiometricEnrollment(true)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                setUserAuthenticationValidityDurationSeconds(-1)
            }
            if (tryStrongBox) {
                setIsStrongBoxBacked(true)
            }
        }.build()

        return try {
            kpg.initialize(spec)
            kpg.generateKeyPair()
        } catch (_: StrongBoxUnavailableException) {
            generateKeyPair(targetAlias, preferStrongBox = false)
        }
    }

    override fun prepareSignature(): Signature = prepareAliasSignature(aliasStore.activeAlias())

    private fun prepareAliasSignature(targetAlias: String): Signature {
        val ks = openKeyStore()
        if (!ks.containsAlias(targetAlias)) {
            throw StepUpKeyError.KeyNotFound()
        }
        val entry = ks.getEntry(targetAlias, null) as? KeyStore.PrivateKeyEntry
            ?: throw StepUpKeyError.KeyNotFound()
        return try {
            Signature.getInstance("SHA256withECDSA").apply {
                initSign(entry.privateKey)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            throw StepUpKeyError.KeyInvalidated(cause = e)
        } catch (e: Exception) {
            throw StepUpKeyError.SigningFailed("Failed to initialize step-up signature: ${e.message}", e)
        }
    }

    override fun deleteKey() {
        deleteAliasBestEffort(aliasStore.activeAlias())
    }

    private fun deleteAliasBestEffort(targetAlias: String) {
        try {
            val ks = openKeyStore()
            if (ks.containsAlias(targetAlias)) {
                ks.deleteEntry(targetAlias)
            }
        } catch (_: Exception) {
            // Best-effort cleanup: never mask the primary error.
        }
    }

    private fun buildMetadata(
        privateKey: PrivateKey,
        publicKey: ECPublicKey
    ): StepUpKeyMetadata {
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
            AndroidSentinelKeyStore.classifyKeyInfo(Build.VERSION.SDK_INT, insideHw, securityLevel)
        } catch (_: Exception) {
            AndroidSentinelKeyStore.unknownKeySecurity()
        }

        return StepUpKeyMetadata(
            keyId = keyId,
            publicKeyX963B64 = pubB64,
            keySource = classified.keySource,
            insideSecureHardware = classified.insideSecureHardware,
            securityLevelLabel = classified.securityLevelLabel
        )
    }
}

/**
 * Production [BiometricCryptoSigner] backed by AndroidX [BiometricPrompt.CryptoObject].
 * Requires `BIOMETRIC_STRONG` and strictly signs using the authenticated [CryptoObject.getSignature].
 */
class AndroidBiometricCryptoSigner(
    private val activity: FragmentActivity
) : BiometricCryptoSigner {

    private val allowedAuthenticators = BiometricManager.Authenticators.BIOMETRIC_STRONG

    override fun isAvailable(): Pair<Boolean, String?> {
        val manager = BiometricManager.from(activity)
        return when (manager.canAuthenticate(allowedAuthenticators)) {
            BiometricManager.BIOMETRIC_SUCCESS -> true to null
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE ->
                false to "No biometric hardware available — tier downgrade blocked."
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
                false to "Biometric hardware temporarily unavailable — tier downgrade blocked."
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
                false to "No strong biometric enrolled — enroll in device Settings first."
            BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
                false to "Biometric security update required — tier downgrade blocked."
            else -> false to "Biometric verification unavailable — tier downgrade blocked."
        }
    }

    override suspend fun signWithBiometric(
        signature: Signature,
        preimage: ByteArray,
        title: String,
        subtitle: String
    ): ByteArray = suspendCancellableCoroutine { cont ->
        val executor = ContextCompat.getMainExecutor(activity)
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(allowedAuthenticators)
            .build()

        val cryptoObject = BiometricPrompt.CryptoObject(signature)
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!cont.isActive) return
                    val unlockedSig = result.cryptoObject?.signature
                    if (unlockedSig == null) {
                        cont.resumeWithException(
                            StepUpKeyError.SigningFailed("BiometricPrompt returned no CryptoObject signature.")
                        )
                        return
                    }
                    try {
                        unlockedSig.update(preimage)
                        cont.resume(unlockedSig.sign())
                    } catch (e: KeyPermanentlyInvalidatedException) {
                        cont.resumeWithException(StepUpKeyError.KeyInvalidated(cause = e))
                    } catch (e: Exception) {
                        cont.resumeWithException(
                            StepUpKeyError.SigningFailed("Hardware-bound step-up signing failed: ${e.message}", e)
                        )
                    }
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!cont.isActive) return
                    val err = when (errorCode) {
                        BiometricPrompt.ERROR_USER_CANCELED,
                        BiometricPrompt.ERROR_NEGATIVE_BUTTON,
                        BiometricPrompt.ERROR_CANCELED ->
                            StepUpKeyError.UserCancelled(errString.toString())
                        else ->
                            StepUpKeyError.SigningFailed(errString.toString())
                    }
                    cont.resumeWithException(err)
                }

                override fun onAuthenticationFailed() {
                    // BiometricPrompt stays open for retry.
                }
            }
        )

        activity.runOnUiThread {
            biometricPrompt.authenticate(promptInfo, cryptoObject)
        }
        cont.invokeOnCancellation {
            activity.runOnUiThread { biometricPrompt.cancelAuthentication() }
        }
    }
}
