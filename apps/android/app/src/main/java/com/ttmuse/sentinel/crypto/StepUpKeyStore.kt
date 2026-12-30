package com.ttmuse.sentinel.crypto

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import kotlinx.coroutines.suspendCancellableCoroutine
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

data class StepUpKeyMetadata(
    val keyId: String,
    val publicKeyX963B64: String
)

sealed class StepUpKeyError(message: String, cause: Throwable? = null) : SecurityException(message, cause) {
    class KeyNotFound(message: String = "Dedicated step-up key not found.") :
        StepUpKeyError(message)

    class KeyInvalidated(
        message: String = "Biometric enrollment changed; dedicated step-up key was permanently invalidated.",
        cause: Throwable? = null
    ) : StepUpKeyError(message, cause)

    class BiometricUnavailable(message: String) :
        StepUpKeyError(message)

    class UserCancelled(message: String = "Biometric step-up verification was cancelled.") :
        StepUpKeyError(message)

    class SigningFailed(message: String, cause: Throwable? = null) :
        StepUpKeyError(message, cause)
}

/**
 * Abstraction over a dedicated biometric-bound EC P-256 signing key in Android Keystore.
 * Every signing operation requires initializing a [Signature] and unlocking it via
 * [BiometricCryptoSigner] (`BiometricPrompt.CryptoObject`).
 */
interface StepUpKeyStoring {
    /** Returns metadata for the stored step-up key without generating one, or null if absent. */
    fun peekKeyMetadata(): StepUpKeyMetadata?

    /** Generates (or replaces) the dedicated biometric-bound step-up key pair. */
    fun generateKey(): StepUpKeyMetadata

    /**
     * Loads the stored private key and initializes a `SHA256withECDSA` [Signature] object
     * ready to be wrapped in `BiometricPrompt.CryptoObject`.
     *
     * @throws StepUpKeyError.KeyNotFound if no key exists for this alias.
     * @throws StepUpKeyError.KeyInvalidated if biometric enrollment invalidated the key.
     */
    fun prepareSignature(): Signature

    /** Deletes the stored step-up key material. */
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
 */
class AndroidStepUpKeyStore(
    private val alias: String
) : StepUpKeyStoring {

    companion object {
        private const val PROVIDER = "AndroidKeyStore"
    }

    private fun openKeyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    override fun peekKeyMetadata(): StepUpKeyMetadata? {
        return try {
            val ks = openKeyStore()
            if (!ks.containsAlias(alias)) return null
            val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry ?: return null
            val pubKey = entry.certificate.publicKey as? ECPublicKey ?: return null
            metadataFor(pubKey)
        } catch (_: Exception) {
            null
        }
    }

    override fun generateKey(): StepUpKeyMetadata {
        deleteKey()
        val kp = generateKeyPair(preferStrongBox = true)
        return metadataFor(kp.public as ECPublicKey)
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
            generateKeyPair(preferStrongBox = false)
        }
    }

    override fun prepareSignature(): Signature {
        val ks = openKeyStore()
        if (!ks.containsAlias(alias)) {
            throw StepUpKeyError.KeyNotFound()
        }
        val entry = ks.getEntry(alias, null) as? KeyStore.PrivateKeyEntry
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
        val ks = openKeyStore()
        if (ks.containsAlias(alias)) {
            ks.deleteEntry(alias)
        }
    }

    private fun metadataFor(publicKey: ECPublicKey): StepUpKeyMetadata {
        val x963 = CanonicalPayloads.encodeX963P256PublicKey(publicKey)
        return StepUpKeyMetadata(
            keyId = CanonicalPayloads.deriveKeyId(x963),
            publicKeyX963B64 = Base64.getEncoder().encodeToString(x963)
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
