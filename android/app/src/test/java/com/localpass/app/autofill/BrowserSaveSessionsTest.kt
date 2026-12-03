package com.localpass.app.autofill

import org.junit.Assert.*
import org.junit.Test

class BrowserSaveSessionsTest {
    private val who = BrowserIdentity("test.browser", setOf("signer"), 7)
    private val pin = BrowserPin("test.browser", setOf("signer"), 5L..9L)
    private val frame = CommittedFrame("https", "example.com", 443, true)
    private fun field(id: String) = BrowserField(id, "form-1", BrowserNodeKind.VERIFIED_FORM, listOf(frame, frame))
    private fun evidence() = BrowserFormEvidence(who, "test-adapter", "top-root", BrowserSaveMode.CREATE, field("account"), field("new"), field("confirm"), null)
    private data class Structure(val form: BrowserFormEvidence<String>, val values: Map<String, String>)
    private class Adapter : BrowserSaveAdapter<Structure, String> {
        override val id = "test-adapter"
        var reads = 0
        override fun inspect(structure: Structure, identity: BrowserIdentity) = structure.form
        override fun readValue(structure: Structure, field: String, maxChars: Int): CharArray? {
            reads++
            return structure.values[field]?.takeIf { it.length <= maxChars }?.toCharArray()
        }
    }
    private fun sample(form: BrowserFormEvidence<String> = evidence()) = Structure(form, mapOf("account" to "alice", "new" to "synthetic-password", "confirm" to "synthetic-password"))
    private fun engine(adapter: Adapter, now: () -> Long = { 1_000L }) = BrowserSaveSessions(listOf(BrowserAdapterRegistration(pin, adapter)), now)

    @Test fun verifiedSyntheticSessionReadsOnlyAfterRevalidationAndClearsOwnedBuffers() {
        val adapter = Adapter(); val sessions = engine(adapter); val structure = sample()
        val prepared = sessions.prepare(structure, who, 42, true)!!
        assertEquals(0, adapter.reads)
        val result = sessions.take(structure, who, prepared.token, 42L)!!
        assertEquals(3, adapter.reads)
        assertEquals(42, result.generation)
        assertEquals(61_000, result.deadlineElapsedMs)
        assertEquals("https://example.com", result.origin)
        assertEquals("synthetic-password", result.password.toString(Charsets.UTF_8))
        result.close()
        assertTrue(result.password.all { it == 0.toByte() })
        assertTrue(result.username.all { it == 0.toByte() })
        assertNull(sessions.take(structure, who, prepared.token, 42L))
    }
    @Test fun changedIdentityFieldFormOrAncestorFailsBeforeAnyRead() {
        val variants = listOf(
            evidence().copy(account = field("other")),
            evidence().copy(newPassword = field("new").copy(formOwner = "other")),
            evidence().copy(newPassword = field("new").copy(ancestry = listOf(frame, frame.copy(port = 8443)))),
            evidence().copy(account = field("account").copy(kind = BrowserNodeKind.OMNIBOX)),
            evidence().copy(account = field("account").copy(kind = BrowserNodeKind.EMBEDDED_WEBVIEW)),
            evidence().copy(account = field("account").copy(kind = BrowserNodeKind.NATIVE_APP)),
            evidence().copy(account = field("account").copy(ancestry = listOf(frame.copy(port = null)))),
        )
        for (variant in variants) {
            val adapter = Adapter(); val sessions = engine(adapter); val prepared = sessions.prepare(sample(), who, 2, true)!!
            assertNull(sessions.take(sample(variant), who, prepared.token, 2L))
            assertEquals(0, adapter.reads)
        }
        for (identity in listOf(who.copy(signerSha256 = setOf("rotated")), who.copy(version = 10), who.copy(packageName = "other"))) {
            val adapter = Adapter(); val sessions = engine(adapter); val prepared = sessions.prepare(sample(), who, 2, true)!!
            assertNull(sessions.take(sample(), identity, prepared.token, 2L)); assertEquals(0, adapter.reads)
        }
    }
    @Test fun expiryRevocationInvalidUtf8AndConfirmationMismatchFailClosed() {
        var time = 1_000L; val adapter = Adapter(); val sessions = engine(adapter) { time }
        val expired = sessions.prepare(sample(), who, 2, true)!!; time += 60_000
        assertNull(sessions.take(sample(), who, expired.token, 2L)); assertEquals(0, adapter.reads)
        val disabled = sessions.prepare(sample(), who, 2, true)!!
        assertNull(sessions.take(sample(), who, disabled.token, null)); assertEquals(0, adapter.reads)
        val mismatch = sample().copy(values = mapOf("account" to "alice", "new" to "new", "confirm" to "different"))
        assertNull(sessions.take(mismatch, who, sessions.prepare(mismatch, who, 2, true)!!.token, 2L))
        val invalid = sample().copy(values = mapOf("account" to "alice", "new" to "\uD800", "confirm" to "\uD800"))
        assertNull(sessions.take(invalid, who, sessions.prepare(invalid, who, 2, true)!!.token, 2L))
    }
    @Test fun unregisteredReleaseIdentityCannotPrepare() {
        val adapter = Adapter(); val sessions = BrowserSaveSessions<Structure, String>(emptyList(), { 0L })
        assertNull(sessions.prepare(sample(), who, 0, true)); assertEquals(0, adapter.reads)
    }
    @Test fun staleGenerationAndFullCapacityNeverReadOrEvictLiveTokens() {
        val adapter = Adapter(); val sessions = engine(adapter); val structure = sample()
        val tokens = (1..16).map { sessions.prepare(structure, who, 7, true)!! }
        assertNull(sessions.prepare(structure, who, 7, true))
        assertEquals(0, adapter.reads)
        assertNull(sessions.take(structure, who, tokens[0].token, 8))
        assertEquals(0, adapter.reads)
        val remaining = sessions.take(structure, who, tokens[1].token, 7)!!
        remaining.close()
    }
    @Test fun rejectsControlsBadUtf8AndEncodedLength() {
        for (account in listOf("bad\u202Ename", "bad\u0001name", "x".repeat(513))) {
            val adapter = Adapter(); val sessions = engine(adapter)
            val structure = sample().copy(values = mapOf("account" to account, "new" to "synthetic", "confirm" to "synthetic"))
            val token = sessions.prepare(structure, who, 2, true)!!.token
            assertNull(sessions.take(structure, who, token, 2))
        }
        val adapter = Adapter(); val sessions = engine(adapter)
        val structure = sample().copy(values = mapOf("account" to "alice", "new" to "é".repeat(513), "confirm" to "é".repeat(513)))
        assertNull(sessions.take(structure, who, sessions.prepare(structure, who, 2, true)!!.token, 2))
    }
    @Test fun replaceRequiresVerifiedExistingFieldAndNeverReadsIt() {
        val adapter = Adapter(); val sessions = engine(adapter)
        assertNull(sessions.prepare(sample(evidence().copy(mode = BrowserSaveMode.REPLACE)), who, 2, true))
        val form = evidence().copy(mode = BrowserSaveMode.REPLACE, existingPassword = field("old"))
        val structure = sample(form).copy(values = sample().values + ("old" to "do-not-read"))
        val result = sessions.take(structure, who, sessions.prepare(structure, who, 2, true)!!.token, 2)!!
        assertEquals(3, adapter.reads)
        assertEquals(BrowserSaveMode.REPLACE, result.mode)
        result.close()
    }

    @Test fun expirationDuringReadingStopsAndWipesOwnedCopy() {
        var time = 1000L
        var reads = 0
        val ownedAccount = "alice".toCharArray()
        val adapter = object : BrowserSaveAdapter<Structure, String> {
            override val id = "test-adapter"
            override fun inspect(structure: Structure, identity: BrowserIdentity) = structure.form
            override fun readValue(structure: Structure, field: String, maxChars: Int): CharArray {
                reads++
                time = 61_000L
                return ownedAccount
            }
        }
        val sessions = BrowserSaveSessions(listOf(BrowserAdapterRegistration(pin, adapter)), { time })
        val structure = sample()
        val token = sessions.prepare(structure, who, 2, true)!!.token
        assertNull(sessions.take(structure, who, token, 2))
        assertEquals(1, reads)
        assertTrue(ownedAccount.all { it == '\u0000' })
    }

}
