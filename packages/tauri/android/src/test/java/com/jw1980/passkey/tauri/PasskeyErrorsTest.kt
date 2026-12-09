package com.jw1980.passkey.tauri

import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialInterruptedException
import androidx.credentials.exceptions.CreateCredentialProviderConfigurationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialInterruptedException
import androidx.credentials.exceptions.GetCredentialProviderConfigurationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialUnsupportedException
import androidx.credentials.exceptions.NoCredentialException
import androidx.credentials.exceptions.domerrors.AbortError
import androidx.credentials.exceptions.domerrors.DataError
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.domerrors.NotAllowedError
import androidx.credentials.exceptions.domerrors.NotSupportedError
import androidx.credentials.exceptions.domerrors.SecurityError
import androidx.credentials.exceptions.domerrors.TimeoutError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.exceptions.publickeycredential.GetPublicKeyCredentialDomException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The same cases as `PasskeyErrorsTest` of `packages/android`: both parts must map alike. */
class PasskeyErrorsTest {
    @Test
    fun `creation failures map to the shared codes`() {
        val cases = listOf(
            CreateCredentialCancellationException() to "cancelled",
            CreateCredentialInterruptedException() to "cancelled",
            CreateCredentialUnsupportedException() to "unsupported",
            CreateCredentialProviderConfigurationException() to "unsupported",
            CreateCredentialUnknownException() to "unknown",
            CreatePublicKeyCredentialDomException(InvalidStateError()) to "already_registered",
            CreatePublicKeyCredentialDomException(NotAllowedError()) to "cancelled",
            CreatePublicKeyCredentialDomException(AbortError()) to "cancelled",
            CreatePublicKeyCredentialDomException(TimeoutError()) to "cancelled",
            CreatePublicKeyCredentialDomException(SecurityError()) to "security",
            CreatePublicKeyCredentialDomException(NotSupportedError()) to "unsupported",
            CreatePublicKeyCredentialDomException(DataError()) to "unknown",
        )
        for ((failure, code) in cases) {
            assertEquals(code, PasskeyErrors.fromCreate(failure).code, failure.toString())
        }
    }

    @Test
    fun `sign-in failures map to the shared codes`() {
        val cases = listOf(
            GetCredentialCancellationException() to "cancelled",
            GetCredentialInterruptedException() to "cancelled",
            NoCredentialException() to "no_credentials",
            GetCredentialUnsupportedException() to "unsupported",
            GetCredentialProviderConfigurationException() to "unsupported",
            GetCredentialUnknownException() to "unknown",
            GetPublicKeyCredentialDomException(NotAllowedError()) to "cancelled",
            GetPublicKeyCredentialDomException(AbortError()) to "cancelled",
            GetPublicKeyCredentialDomException(TimeoutError()) to "cancelled",
            GetPublicKeyCredentialDomException(SecurityError()) to "security",
            GetPublicKeyCredentialDomException(NotSupportedError()) to "unsupported",
            GetPublicKeyCredentialDomException(DataError()) to "unknown",
        )
        for ((failure, code) in cases) {
            assertEquals(code, PasskeyErrors.fromGet(failure).code, failure.toString())
        }
    }

    @Test
    fun `every code is one of the nine and has its own message`() {
        val shared = setOf(
            "cancelled", "unsupported", "already_registered", "no_credentials", "security",
            "network", "server", "invalid_response", "unknown",
        )
        val produced = listOf("cancelled", "unsupported", "already_registered", "no_credentials", "security", "unknown")
        assertTrue(shared.containsAll(produced))
        assertEquals(produced.size, produced.map { PasskeyErrors.of(it).message }.toSet().size)
    }

    @Test
    fun `the message never repeats the platform's internal text`() {
        val mapped = PasskeyErrors.fromGet(GetCredentialUnknownException("internal: provider crashed at 0x1f"))
        assertEquals("unknown", mapped.code)
        assertEquals("The passkey prompt failed.", mapped.message)
    }

    @Test
    fun `only web addresses go to the browser`() {
        for (good in listOf(
            "https://app.example/desktop-sign-in?challenge=a&port=1&state=b",
            "https://app.example/#/sign-in?challenge=a&port=1&state=b",
            "http://127.0.0.1:8000/sign-in?challenge=a",
            "http://localhost:8000/sign-in",
        )) {
            assertTrue(WebAddress.isAllowed(good), good)
        }
        for (bad in listOf(
            "",
            "http://app.example/sign-in",
            "intent://app.example/#Intent;scheme=https;package=com.evil;end",
            "file:///data/data/app/files/secret",
            "content://com.android.contacts/contacts",
            "javascript:alert(1)",
            "https://user:secret@app.example/",
            "https:///no-host",
            "app.example/sign-in",
            "http://127.0.0.1.evil.example/",
            "tel:112",
        )) {
            assertFalse(WebAddress.isAllowed(bad), bad)
        }
    }
}
