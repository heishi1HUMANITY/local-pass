package com.localpass.app.protocol

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class OriginMatcherTest {

    @Test
    fun canonicalizesDefaultPortsAndTrailingSlash() {
        val r1 = OriginMatcher.canonicalize("HTTPS://Example.COM:443/")
        assertTrue(r1 is OriginValidationResult.Valid)
        val o1 = (r1 as OriginValidationResult.Valid).origin
        assertEquals("https://example.com", o1.canonicalString)
        assertEquals(443, o1.effectivePort)
        assertFalse(o1.idnWarning)

        val r2 = OriginMatcher.canonicalize("https://app.example.com:8443")
        assertTrue(r2 is OriginValidationResult.Valid)
        val o2 = (r2 as OriginValidationResult.Valid).origin
        assertEquals("https://app.example.com:8443", o2.canonicalString)
        assertEquals(8443, o2.effectivePort)
    }

    @Test
    fun rejectsUserinfoPathsQueriesFragmentsAndInsecureSchemes() {
        val badOrigins = listOf(
            "",
            "http://example.com",
            "http://0.0.0.0:8080",
            "http://192.168.1.24:3000",
            "https://user:pass@example.com",
            "https://example.com/login",
            "https://example.com?foo=bar",
            "https://example.com#frag",
            "file:///etc/passwd",
            "javascript:alert(1)"
        )
        for (raw in badOrigins) {
            val res = OriginMatcher.canonicalize(raw, allowDevLocalhost = true)
            assertTrue("Expected rejection for $raw", res is OriginValidationResult.Rejected)
        }
    }

    @Test
    fun allowsDevLocalhostOnlyWhenEnabled() {
        assertTrue(
            OriginMatcher.canonicalize("http://localhost:3000", allowDevLocalhost = false)
                is OriginValidationResult.Rejected
        )
        val localhost = OriginMatcher.canonicalize("http://localhost:3000", allowDevLocalhost = true)
        assertTrue(localhost is OriginValidationResult.Valid)
        assertEquals("http://localhost:3000", (localhost as OriginValidationResult.Valid).origin.canonicalString)

        val loopback = OriginMatcher.canonicalize("http://127.0.0.1:80/", allowDevLocalhost = true)
        assertTrue(loopback is OriginValidationResult.Valid)
        assertEquals("http://127.0.0.1", (loopback as OriginValidationResult.Valid).origin.canonicalString)
    }

    @Test
    fun detectsPunycodeAndIdnHomographs() {
        val puny = OriginMatcher.canonicalize("https://xn--pple-43d.com")
        assertTrue(puny is OriginValidationResult.Valid)
        val origin = (puny as OriginValidationResult.Valid).origin
        assertTrue(origin.idnWarning)
        assertEquals("xn--pple-43d.com", origin.asciiHost)

        val unicode = OriginMatcher.canonicalize("https://exämple.com")
        assertTrue(unicode is OriginValidationResult.Valid)
        val uOrigin = (unicode as OriginValidationResult.Valid).origin
        assertTrue(uOrigin.idnWarning)
        assertTrue(uOrigin.asciiHost.startsWith("xn--"))
    }

    @Test
    fun rejectsCrossOriginIframe() {
        val res = OriginMatcher.validateRequestOrigins(
            originRaw = "https://auth.evil.com",
            topLevelOriginRaw = "https://bank.com"
        )
        assertTrue(res is OriginValidationResult.Rejected)
        assertEquals(FillStatus.ORIGIN_MISMATCH, (res as OriginValidationResult.Rejected).status)
    }

    @Test
    fun subdomainMatchingEnforcesEtldPlusOneAndPort() {
        val subReq = (OriginMatcher.canonicalize("https://login.example.co.uk") as OriginValidationResult.Valid).origin
        assertTrue(OriginMatcher.matchesEntry(subReq, "https://example.co.uk", allowSubdomains = true))
        assertFalse(OriginMatcher.matchesEntry(subReq, "https://example.co.uk", allowSubdomains = false))
        assertFalse(OriginMatcher.matchesEntry(subReq, "https://co.uk", allowSubdomains = true))
        assertFalse(OriginMatcher.matchesEntry(subReq, "https://example.co.uk:8443", allowSubdomains = true))
        assertFalse(OriginMatcher.matchesEntry(subReq, "https://badexample.co.uk", allowSubdomains = true))
    }

    @Test
    fun normalizesIpv6PerRfc5952AndRejectsPortZero() {
        val ipv6 = OriginMatcher.canonicalize("https://[2001:0DB8:0000:0000::1]:443")
        assertTrue(ipv6 is OriginValidationResult.Valid)
        assertEquals("https://[2001:db8::1]", (ipv6 as OriginValidationResult.Valid).origin.canonicalString)
        assertTrue(OriginMatcher.canonicalize("https://example.com:0") is OriginValidationResult.Rejected)
    }
}
