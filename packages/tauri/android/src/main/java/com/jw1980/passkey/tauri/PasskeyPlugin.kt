package com.jw1980.passkey.tauri

import android.app.Activity
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Build
import androidx.core.content.ContextCompat
import androidx.credentials.CreateCredentialResponse
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.CredentialManager
import androidx.credentials.CredentialManagerCallback
import androidx.credentials.GetCredentialRequest
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.GetCredentialException
import app.tauri.annotation.Command
import app.tauri.annotation.InvokeArg
import app.tauri.annotation.TauriPlugin
import app.tauri.plugin.Invoke
import app.tauri.plugin.JSObject
import app.tauri.plugin.Plugin

/** WebAuthn options (`publicKey`, JSON form) as JSON text. */
@InvokeArg
class CredentialArgs {
    var requestJson: String? = null
}

@InvokeArg
class OpenUrlArgs {
    var url: String? = null
}

/**
 * The Android part of `tauri-plugin-passkey`: Credential Manager and the view intent for a
 * browser sign-in.
 *
 * These commands are called by the plugin's Rust side only. They have no permission in the
 * plugin's ACL, so a webview cannot invoke them; the webview's commands (`sign_in`, `create`, …)
 * are answered in Rust, which talks to the server and calls in here for the device's part.
 *
 * The app must be associated with the relying party's domain: the server publishes
 * `/.well-known/assetlinks.json` for the app's package and signing certificate, and lists the
 * app's `android:apk-key-hash:…` origin as allowed.
 */
@TauriPlugin
class PasskeyPlugin(private val activity: Activity) : Plugin(activity) {
    private val credentialManager: CredentialManager by lazy { CredentialManager.create(activity) }

    /** Credential Manager supports passkeys from Android 9 (API 28). */
    private val supported: Boolean
        get() = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P

    @Command
    fun nativeSupport(invoke: Invoke) {
        val answer = JSObject()
        answer.put("native", supported)
        invoke.resolve(answer)
    }

    /** Creates a passkey. Answers `{ responseJson }`: the registration response as JSON text. */
    @Command
    fun nativeCreate(invoke: Invoke) {
        val requestJson = credentialRequest(invoke) ?: return
        onUiThread(invoke) {
            val request = try {
                CreatePublicKeyCredentialRequest(requestJson)
            } catch (_: Exception) {
                reject(invoke, "unknown", "The passkey options are not valid.")
                return@onUiThread
            }
            credentialManager.createCredentialAsync(
                activity,
                request,
                null,
                ContextCompat.getMainExecutor(activity),
                object : CredentialManagerCallback<CreateCredentialResponse, CreateCredentialException> {
                    override fun onResult(result: CreateCredentialResponse) {
                        if (result is CreatePublicKeyCredentialResponse) {
                            resolve(invoke, result.registrationResponseJson)
                        } else {
                            reject(invoke, "unknown", "The device did not return a passkey.")
                        }
                    }

                    override fun onError(e: CreateCredentialException) {
                        reject(invoke, PasskeyErrors.fromCreate(e))
                    }
                },
            )
        }
    }

    /** Signs in with a passkey. Answers `{ responseJson }`: the authentication response as JSON text. */
    @Command
    fun nativeGet(invoke: Invoke) {
        val requestJson = credentialRequest(invoke) ?: return
        onUiThread(invoke) {
            val request = try {
                GetCredentialRequest(listOf(GetPublicKeyCredentialOption(requestJson)))
            } catch (_: Exception) {
                reject(invoke, "unknown", "The passkey options are not valid.")
                return@onUiThread
            }
            credentialManager.getCredentialAsync(
                activity,
                request,
                null,
                ContextCompat.getMainExecutor(activity),
                object : CredentialManagerCallback<GetCredentialResponse, GetCredentialException> {
                    override fun onResult(result: GetCredentialResponse) {
                        val credential = result.credential
                        if (credential is PublicKeyCredential) {
                            resolve(invoke, credential.authenticationResponseJson)
                        } else {
                            reject(invoke, "unknown", "The device did not return a passkey.")
                        }
                    }

                    override fun onError(e: GetCredentialException) {
                        reject(invoke, PasskeyErrors.fromGet(e))
                    }
                },
            )
        }
    }

    /**
     * Opens the handoff page in the person's browser. The address comes from the plugin's Rust
     * side, which builds it from the application's configuration; it is checked again here.
     */
    @Command
    fun nativeOpenUrl(invoke: Invoke) {
        val url = try {
            invoke.parseArgs(OpenUrlArgs::class.java).url
        } catch (_: Exception) {
            null
        }
        if (url == null || !WebAddress.isAllowed(url)) {
            reject(invoke, "unknown", "Only a web address can be opened in the browser.")
            return
        }
        onUiThread(invoke) {
            val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
                .addCategory(Intent.CATEGORY_BROWSABLE)
            // Aim at the person's default browser. Without a target, an app that claims the
            // page's address (an App Link, also this app's own) would receive the handoff
            // parameters instead of the browser.
            BrowserChoice.pick(defaultBrowserPackage(), activity.packageName)?.let { intent.setPackage(it) }
            try {
                activity.startActivity(intent)
                invoke.resolve()
            } catch (_: Exception) {
                // ActivityNotFoundException (no browser), or a refusal by the system.
                reject(invoke, "unknown", "No app on this device can open a web address.")
            }
        }
    }

    /**
     * The package that opens a plain web address by default: the default browser, or the
     * system's chooser (`android`) when the person has none. Visible to this app through the
     * `<queries>` entry of the plugin's manifest.
     */
    private fun defaultBrowserPackage(): String? = try {
        val probe = Intent(Intent.ACTION_VIEW, Uri.parse(BrowserChoice.PROBE_ADDRESS))
            .addCategory(Intent.CATEGORY_BROWSABLE)
        activity.packageManager
            .resolveActivity(probe, PackageManager.MATCH_DEFAULT_ONLY)
            ?.activityInfo
            ?.packageName
    } catch (_: Exception) {
        null
    }

    /** The options of a `nativeCreate`/`nativeGet` call, or null after rejecting the call. */
    private fun credentialRequest(invoke: Invoke): String? {
        if (!supported) {
            reject(invoke, PasskeyErrors.of("unsupported"))
            return null
        }
        val requestJson = try {
            invoke.parseArgs(CredentialArgs::class.java).requestJson
        } catch (_: Exception) {
            null
        }
        if (requestJson.isNullOrEmpty()) {
            reject(invoke, "unknown", "The passkey options are missing.")
            return null
        }
        return requestJson
    }

    /**
     * Runs [block] on the UI thread, where the system sheet and the browser are started from. A
     * call always gets an answer: a failure in [block] rejects it.
     */
    private fun onUiThread(invoke: Invoke, block: () -> Unit) {
        if (activity.isFinishing || activity.isDestroyed) {
            reject(invoke, "unknown", "The app's screen is closing; try again.")
            return
        }
        activity.runOnUiThread {
            try {
                block()
            } catch (_: Exception) {
                reject(invoke, "unknown", "The passkey prompt failed.")
            }
        }
    }

    private fun resolve(invoke: Invoke, responseJson: String) {
        val answer = JSObject()
        answer.put("responseJson", responseJson)
        invoke.resolve(answer)
    }

    private fun reject(invoke: Invoke, failure: PasskeyFailure) {
        reject(invoke, failure.code, failure.message)
    }

    /** Rejects with `{ code, message }`; the Rust side turns it into its `PasskeyError`. */
    private fun reject(invoke: Invoke, code: String, message: String) {
        invoke.reject(message, code)
    }
}
