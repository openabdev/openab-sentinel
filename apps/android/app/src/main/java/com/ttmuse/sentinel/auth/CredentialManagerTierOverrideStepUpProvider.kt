package com.ttmuse.sentinel.auth

import androidx.credentials.CredentialManager
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.NoCredentialException
import androidx.fragment.app.FragmentActivity
import com.ttmuse.sentinel.model.PasskeyAuthOptionsResponse
import com.ttmuse.sentinel.model.TierOverrideActionBinding
import com.ttmuse.sentinel.model.TierOverridePasskeyAssertion
import com.ttmuse.sentinel.net.GateClient
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.util.Base64

/**
 * Abstraction over Android Credential Manager WebAuthn assertion execution so production
 * calls [CredentialManager.getCredential] while unit tests can inject deterministic assertions.
 */
interface PasskeyAssertionExecutor {
    suspend fun getPublicKeyAssertionJson(requestJson: String): String
}

/**
 * Production [PasskeyAssertionExecutor] backed by AndroidX [CredentialManager] (`#460` AC1).
 */
class AndroidCredentialManagerPasskeyExecutor(
    private val activity: FragmentActivity
) : PasskeyAssertionExecutor {
    override suspend fun getPublicKeyAssertionJson(requestJson: String): String {
        val credentialManager = CredentialManager.create(activity)
        val option = GetPublicKeyCredentialOption(requestJson = requestJson)
        val request = GetCredentialRequest(listOf(option))
        val result = try {
            withContext(Dispatchers.Main) {
                credentialManager.getCredential(
                    context = activity,
                    request = request
                )
            }
        } catch (_: GetCredentialCancellationException) {
            throw SecurityException("Passkey verification was cancelled.")
        } catch (_: NoCredentialException) {
            throw SecurityException("No registered passkey found on this device for tier downgrade step-up.")
        } catch (err: GetCredentialException) {
            throw SecurityException("Passkey verification failed: ${err.errorMessage ?: err.message ?: "unknown error"}")
        }
        val pubKey = result.credential as? PublicKeyCredential
            ?: throw SecurityException("Unexpected credential type returned by Credential Manager.")
        return pubKey.authenticationResponseJson
    }
}

/**
 * Production [TierOverrideStepUpProvider] for Android (`#460` AC1/AC5):
 * 1. Requests a single-use, action-bound WebAuthn challenge from `POST /api/v1/passkey/auth/options`.
 * 2. Executes a user-verified WebAuthn assertion via [PasskeyAssertionExecutor] (`CredentialManager`).
 * 3. Parses and validates the assertion fields into [TierOverridePasskeyAssertion] (fail-closed).
 */
class CredentialManagerTierOverrideStepUpProvider(
    private val gateClientProvider: () -> GateClient,
    private val executor: PasskeyAssertionExecutor,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO
) : TierOverrideStepUpProvider {

    override suspend fun obtainActionBoundStepUp(
        endpointRaw: String,
        deviceId: String,
        changeId: String,
        category: String,
        target: String
    ): TierOverrideStepUpProof {
        val binding = TierOverrideActionBinding(
            changeId = changeId,
            category = category,
            target = target
        )
        val options = withContext(ioDispatcher) {
            gateClientProvider().requestPasskeyAuthOptions(
                endpointRaw = endpointRaw,
                deviceId = deviceId,
                actionBinding = binding
            )
        }
        val requestJson = buildWebAuthnRequestJson(options)
        val responseJson = executor.getPublicKeyAssertionJson(requestJson)
        val assertion = parseWebAuthnAssertionResponse(
            challenge = options.challenge,
            responseJson = responseJson
        )
        return TierOverrideStepUpProof.Passkey(assertion)
    }

    companion object {
        /**
         * Builds W3C WebAuthn `PublicKeyCredentialRequestOptions` JSON with
         * `userVerification = "required"` (enforcing UV+UP on the authenticator).
         */
        fun buildWebAuthnRequestJson(options: PasskeyAuthOptionsResponse): String {
            require(options.challenge.isNotBlank()) { "Passkey challenge must not be blank." }
            require(options.rpId.isNotBlank()) { "Passkey rpId must not be blank." }
            val allowCreds = JSONArray()
            for (credId in options.allowCredentials) {
                if (credId.isNotBlank()) {
                    allowCreds.put(
                        JSONObject()
                            .put("type", "public-key")
                            .put("id", credId)
                    )
                }
            }
            return JSONObject()
                .put("challenge", options.challenge)
                .put("rpId", options.rpId)
                .put("userVerification", "required")
                .put("allowCredentials", allowCreds)
                .toString()
        }

        /**
         * Parses Android Credential Manager's `PublicKeyCredential.authenticationResponseJson`
         * into a [TierOverridePasskeyAssertion], failing closed if any required field is missing.
         */
        fun parseWebAuthnAssertionResponse(
            challenge: String,
            responseJson: String
        ): TierOverridePasskeyAssertion {
            if (challenge.isBlank()) {
                throw SecurityException("Passkey challenge is missing.")
            }
            val root = try {
                JSONObject(responseJson)
            } catch (err: Exception) {
                throw SecurityException("Malformed passkey assertion JSON: ${err.message}")
            }
            val credentialId = root.optString("id", "").ifBlank { root.optString("rawId", "") }
            if (credentialId.isBlank()) {
                throw SecurityException("Passkey assertion missing credential_id.")
            }
            val response = root.optJSONObject("response")
                ?: throw SecurityException("Passkey assertion missing response object.")
            val clientDataRaw = response.optString("clientDataJSON", "")
            val authDataRaw = response.optString("authenticatorData", "")
            val signatureRaw = response.optString("signature", "")
            if (clientDataRaw.isBlank() || authDataRaw.isBlank() || signatureRaw.isBlank()) {
                throw SecurityException("Passkey assertion missing required cryptographic fields.")
            }
            return TierOverridePasskeyAssertion(
                challenge = challenge,
                credentialId = credentialId,
                clientDataJsonB64 = normalizeBase64UrlToStandard(clientDataRaw, "clientDataJSON"),
                authenticatorDataB64 = normalizeBase64UrlToStandard(authDataRaw, "authenticatorData"),
                signatureB64 = normalizeBase64UrlToStandard(signatureRaw, "signature")
            )
        }

        private fun normalizeBase64UrlToStandard(raw: String, fieldName: String): String {
            val trimmed = raw.trim()
            val decoded = try {
                if (trimmed.contains('-') || trimmed.contains('_')) {
                    Base64.getUrlDecoder().decode(trimmed)
                } else {
                    Base64.getDecoder().decode(trimmed)
                }
            } catch (err: IllegalArgumentException) {
                throw SecurityException("Invalid base64 encoding in passkey assertion '$fieldName'.")
            }
            if (decoded.isEmpty()) {
                throw SecurityException("Empty passkey assertion field '$fieldName'.")
            }
            return Base64.getEncoder().encodeToString(decoded)
        }
    }
}
