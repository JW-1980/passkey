package com.jw1980.passkey.tauri

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

class BrowserChoiceTest {
    private val own = "com.example.app"

    @Test
    fun theDefaultBrowserIsTheTarget() {
        assertEquals("com.android.chrome", BrowserChoice.pick("com.android.chrome", own))
        assertEquals("org.mozilla.firefox", BrowserChoice.pick("org.mozilla.firefox", own))
    }

    @Test
    fun withoutADefaultBrowserTheSystemChooses() {
        assertNull(BrowserChoice.pick(null, own))
        assertNull(BrowserChoice.pick("", own))
        // The system's chooser: the person has not picked a default browser.
        assertNull(BrowserChoice.pick("android", own))
    }

    @Test
    fun theAppItselfIsNeverTheTarget() {
        assertNull(BrowserChoice.pick(own, own))
    }

    @Test
    fun theProbeAddressIsAnAllowedWebAddressNoAppClaims() {
        assertTrue(WebAddress.isAllowed(BrowserChoice.PROBE_ADDRESS))
        assertTrue(BrowserChoice.PROBE_ADDRESS.startsWith("https://"))
        assertTrue(BrowserChoice.PROBE_ADDRESS.endsWith(".invalid/"))
    }
}
