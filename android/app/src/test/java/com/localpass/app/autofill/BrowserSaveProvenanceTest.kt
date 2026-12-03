package com.localpass.app.autofill

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class BrowserSaveProvenanceTest {
    private val identity = BrowserIdentity("browser", setOf("signer"), 7)
    private val pin = BrowserPin("browser", setOf("signer"), 5L..9L)
    private val frame = CommittedFrame("https", "example.com", 443, true)
    private fun check(frames: List<CommittedFrame>, who: BrowserIdentity = identity) =
        BrowserSaveProvenance.verifiedOrigin(who, frames, listOf(pin))

    @Test fun releaseAllowlistIsEmpty() {
        assertNull(BrowserSaveProvenance.verifiedOrigin(identity, listOf(frame)))
    }
    @Test fun requiresExactSignerVersionAndAllAncestorOrigins() {
        assertEquals("https://example.com", check(listOf(frame, frame)))
        assertNull(check(listOf(frame, frame.copy(port = 8443))))
        assertNull(check(listOf(frame.copy(port = null))))
        assertNull(check(listOf(frame.copy(verified = false))))
        assertNull(check(listOf(frame.copy(scheme = "http"))))
        assertNull(check(listOf(frame), identity.copy(signerSha256 = setOf("rotated"))))
        assertNull(check(listOf(frame), identity.copy(version = 10)))
        assertEquals("https://example.com:8443", check(listOf(frame.copy(port = 8443))))
    }
}
