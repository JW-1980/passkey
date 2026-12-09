package com.jw1980.passkey.tauri

import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialInterruptedException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.exceptions.GetCredentialInterruptedException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import java.net.URI

/**
 * Why a passkey action failed: [code] is one of the error codes all clients of this library share
 * (`cancelled`, `unsupported`, `already_registered`, `no_credentials`, `security`, `unknown`),
 * [message] is English text for developers. The platform's own text is never repeated.
 */
internal class PasskeyFailure(val code: String, val message: String)

/**
 * Maps Credential Manager's failures to the shared error codes. The rules are those of
 * `PasskeyErrors` in `packages/android` of this repository; keep the two the same.
 */
internal object PasskeyErrors {
    fun fromCreate(failure: CreateCredentialException): PasskeyFailure {
        val code = when (failure) {
            is CreateCredentialCancellationException, is CreateCredentialInterruptedException -> "cancelled"
            is CreateCredentialUnsupportedException, is CreateCredentialProviderConfigurationException -> "unsupported"
            is CreatePublicKeyCredentialDomException -> fromDomError(failure.domError.type)
            else -> "unknown"
        }
        return of(code)
    }

    fun fromGet(failure: GetCredentialException): PasskeyFailure {
        val code = when (failure) {
            is GetCredentialCancellationException, is GetCredentialInterruptedException -> "cancelled"
            is NoCredentialException -> "no_credentials"
            is GetCredentialUnsupportedException, is GetCredentialProviderConfigurationException -> "unsupported"
            is GetPublicKeyCredentialDomException -> fromDomError(failure.domError.type)
            else -> "unknown"
        }
        return of(code)
    }

    /**
     * Credential Manager reports WebAuthn's DOM errors by type, for example
     * `androidx.credentials.TYPE_INVALID_STATE_ERROR`.
     */
    fun fromDomError(type: String): String = when {
        type.endsWith("TYPE_INVALID_STATE_ERROR") -> "already_registered"
        type.endsWith("TYPE_NOT_ALLOWED_ERROR") || type.endsWith("TYPE_ABORT_ERROR") ||
            type.endsWith("TYPE_TIMEOUT_ERROR") -> "cancelled"
        type.endsWith("TYPE_SECURITY_ERROR") -> "security"
        type.endsWith("TYPE_NOT_SUPPORTED_ERROR") -> "unsupported"
        else -> "unknown"
    }

    fun of(code: String): PasskeyFailure = PasskeyFailure(code, messageFor(code))

    private fun messageFor(code: String): String = when (code) {
        "cancelled" -> "The passkey prompt was closed."
        "unsupported" -> "Passkeys are not available on this device."
        "already_registered" -> "This device already has a passkey for this account."
        "no_credentials" -> "No passkey for this app is available on this device."
        "security" -> "This app may not use the passkeys of this site."
        else -> "The passkey prompt failed."
    }
}

/** Which addresses the plugin hands to the browser: the rule of the Rust side, checked again. */
internal object WebAddress {
    /** `https://…`, or `http://` on a loopback host. Nothing else (no `intent:`, `file:`, `content:`). */
    fun isAllowed(address: String): Boolean {
        val uri = try {
            URI(address)
        } catch (_: Exception) {
            return false
        }
        val host = uri.host ?: return false
        if (uri.userInfo != null) {
            return false
        }
        return when (uri.scheme?.lowercase()) {
            "https" -> host.isNotEmpty()
            "http" -> host == "localhost" || host == "127.0.0.1" || host == "[::1]"
            else -> false
        }
    }
}

/** Which app a browser sign-in's page is opened in. */
internal object BrowserChoice {
    /**
     * An address no app claims as its own link, so that whatever handles it is the browser. The
     * reserved domain of RFC 2606; nothing is requested from it.
     */
    const val PROBE_ADDRESS = "https://example.invalid/"

    /**
     * The package to aim the view intent at, or null to leave the choice to the system.
     *
     * [resolved] is what the system would open a plain web address with. It is not used when it
     * is missing, when it is the system's chooser (`android`: the person has no default browser,
     * so the chooser must be shown), or when it is this app itself ([own]).
     */
    fun pick(resolved: String?, own: String): String? = when {
        resolved.isNullOrEmpty() -> null
        resolved == "android" -> null
        resolved == own -> null
        else -> resolved
    }
}
