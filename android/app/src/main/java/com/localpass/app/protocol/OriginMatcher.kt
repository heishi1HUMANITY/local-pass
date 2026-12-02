package com.localpass.app.protocol

import com.ibm.icu.text.IDNA
import java.net.URI
import java.util.Locale

private val uts46 = IDNA.getUTS46Instance(
    IDNA.USE_STD3_RULES or IDNA.CHECK_BIDI or IDNA.CHECK_CONTEXTJ or
        IDNA.NONTRANSITIONAL_TO_ASCII or IDNA.NONTRANSITIONAL_TO_UNICODE
)

private fun domainToAscii(host: String): String {
    val info = IDNA.Info()
    val result = uts46.nameToASCII(host, StringBuilder(), info)
    require(!info.hasErrors()) { "Invalid DNS name" }
    return result.toString().lowercase(Locale.ROOT)
}

data class CanonicalOrigin(
    val scheme: String,
    val asciiHost: String,
    val port: Int?, // null when default port (443 for https, 80 for http)
    val idnWarning: Boolean
) {
    val canonicalString: String = buildString {
        append(scheme)
        append("://")
        append(asciiHost)
        if (port != null) {
            append(':')
            append(port)
        }
    }

    val effectivePort: Int
        get() = port ?: defaultPortForScheme(scheme)

    val unicodeHost: String
        get() = if (asciiHost.startsWith("[")) asciiHost else uts46.nameToUnicode(asciiHost, StringBuilder(), IDNA.Info()).toString()

    companion object {
        fun defaultPortForScheme(scheme: String): Int = when (scheme) {
            "https" -> 443
            "http" -> 80
            else -> -1
        }
    }
}

sealed class OriginValidationResult {
    data class Valid(val origin: CanonicalOrigin) : OriginValidationResult()
    data class Rejected(val reason: String, val status: FillStatus) : OriginValidationResult()
}

/**
 * Origin canonicalization, anti-phishing validation, IDN/Punycode detection,
 * cross-origin iframe rejection, and eTLD+1 safe subdomain matching per spec/protocol.md Section 5.
 */
object OriginMatcher {
    private val IPV4_REGEX = Regex("""^\d{1,3}(\.\d{1,3}){3}$""")

    private data class PublicSuffixRules(
        val exact: MutableSet<String> = HashSet(),
        val wildcard: MutableSet<String> = HashSet(),
        val exception: MutableSet<String> = HashSet()
    )

    private val publicSuffixRules by lazy {
        val rules = PublicSuffixRules()
        checkNotNull(OriginMatcher::class.java.getResourceAsStream("/public_suffix_list.dat"))
            .bufferedReader(Charsets.UTF_8).useLines { lines ->
                lines.map(String::trim).filter { it.isNotEmpty() && !it.startsWith("//") }.forEach { line ->
                    when {
                        line.startsWith("*.") -> rules.wildcard.add(domainToAscii(line.drop(2)))
                        line.startsWith("!") -> rules.exception.add(domainToAscii(line.drop(1)))
                        else -> rules.exact.add(domainToAscii(line))
                    }
                }
            }
        rules
    }

    fun canonicalize(
        rawOrigin: String,
        allowDevLocalhost: Boolean = false
    ): OriginValidationResult {
        val trimmed = rawOrigin.trim()
        if (trimmed.isEmpty()) {
            return OriginValidationResult.Rejected("Empty origin", FillStatus.ORIGIN_MISMATCH)
        }
        if (trimmed.contains('?') || trimmed.contains('#')) {
            return OriginValidationResult.Rejected(
                "Origin must not contain query or fragment",
                FillStatus.ORIGIN_MISMATCH
            )
        }

        val schemeSep = trimmed.indexOf("://")
        if (schemeSep <= 0) {
            return OriginValidationResult.Rejected("Missing scheme", FillStatus.ORIGIN_MISMATCH)
        }
        val scheme = trimmed.substring(0, schemeSep).lowercase(Locale.US)
        val remainder = trimmed.substring(schemeSep + 3)
        if (remainder.contains('@')) {
            return OriginValidationResult.Rejected(
                "Origin must not contain userinfo",
                FillStatus.ORIGIN_MISMATCH
            )
        }

        // Strip at most one trailing '/' when there is no path component
        val cleaned = if (trimmed.endsWith("/") && remainder.indexOf('/') == remainder.length - 1) {
            trimmed.dropLast(1)
        } else {
            trimmed
        }

        val uri = try {
            URI(cleaned)
        } catch (e: Exception) {
            return OriginValidationResult.Rejected(
                "Malformed origin URI: ${e.message}",
                FillStatus.ORIGIN_MISMATCH
            )
        }

        if (uri.rawUserInfo != null) {
            return OriginValidationResult.Rejected(
                "Origin must not contain userinfo",
                FillStatus.ORIGIN_MISMATCH
            )
        }
        val path = uri.rawPath ?: ""
        if (path.isNotEmpty() && path != "/") {
            return OriginValidationResult.Rejected(
                "Origin must not contain a path: '$path'",
                FillStatus.ORIGIN_MISMATCH
            )
        }
        if (uri.rawQuery != null || uri.rawFragment != null) {
            return OriginValidationResult.Rejected(
                "Origin must not contain query or fragment",
                FillStatus.ORIGIN_MISMATCH
            )
        }

        val rawHost = uri.host ?: extractHostFallback(remainder)
        if (rawHost.isNullOrBlank()) {
            return OriginValidationResult.Rejected("Missing host", FillStatus.ORIGIN_MISMATCH)
        }

        val asciiHost = try {
            if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
                rawHost.lowercase(Locale.US)
            } else {
                domainToAscii(rawHost)
            }
        } catch (e: Exception) {
            return OriginValidationResult.Rejected(
                "Invalid IDN host: ${e.message}",
                FillStatus.ORIGIN_MISMATCH
            )
        }

        if (asciiHost.isEmpty() || asciiHost.endsWith(".")) {
            return OriginValidationResult.Rejected("Invalid host '$asciiHost'", FillStatus.ORIGIN_MISMATCH)
        }

        // Scheme enforcement
        when (scheme) {
            "https" -> Unit
            "http" -> {
                val isLocalhost = asciiHost == "localhost" || asciiHost == "127.0.0.1"
                if (!allowDevLocalhost || !isLocalhost) {
                    return OriginValidationResult.Rejected(
                        "HTTP origin rejected (HTTPS required)",
                        FillStatus.ORIGIN_MISMATCH
                    )
                }
            }
            else -> {
                return OriginValidationResult.Rejected(
                    "Unsupported scheme '$scheme'",
                    FillStatus.ORIGIN_MISMATCH
                )
            }
        }

        val authority = uri.rawAuthority.orEmpty()
        val rawPort = authority.substringAfter(rawHost, "")
        val port = when {
            rawPort.isEmpty() || rawPort == ":" -> -1
            rawPort.startsWith(":") && rawPort.drop(1).all { it in '0'..'9' } ->
                rawPort.drop(1).toIntOrNull() ?: -2
            else -> -2
        }
        if (port < -1 || port > 65535) {
            return OriginValidationResult.Rejected("Invalid port $port", FillStatus.ORIGIN_MISMATCH)
        }
        val defaultPort = CanonicalOrigin.defaultPortForScheme(scheme)
        val nonDefaultPort = if (port == -1 || port == defaultPort) null else port

        val idnWarning = asciiHost
            .removePrefix("[")
            .removeSuffix("]")
            .split('.')
            .any { label -> label.startsWith("xn--", ignoreCase = true) }

        return OriginValidationResult.Valid(
            CanonicalOrigin(
                scheme = scheme,
                asciiHost = asciiHost,
                port = nonDefaultPort,
                idnWarning = idnWarning
            )
        )
    }

    /**
     * Validates both frame origin and top-level tab origin, enforcing `origin == top_level_origin`
     * (cross-origin iframe protection).
     */
    fun validateRequestOrigins(
        originRaw: String,
        topLevelOriginRaw: String,
        allowDevLocalhost: Boolean = false
    ): OriginValidationResult {
        val frameResult = canonicalize(originRaw, allowDevLocalhost)
        if (frameResult is OriginValidationResult.Rejected) {
            return frameResult
        }
        val topResult = canonicalize(topLevelOriginRaw, allowDevLocalhost)
        if (topResult is OriginValidationResult.Rejected) {
            return topResult
        }
        val frame = (frameResult as OriginValidationResult.Valid).origin
        val top = (topResult as OriginValidationResult.Valid).origin

        if (frame.canonicalString != top.canonicalString) {
            return OriginValidationResult.Rejected(
                "Cross-origin iframe rejected: frame=${frame.canonicalString} top=${top.canonicalString}",
                FillStatus.ORIGIN_MISMATCH
            )
        }
        return OriginValidationResult.Valid(frame)
    }

    /**
     * Checks whether a canonicalized request origin matches a vault entry's origin.
     * Supports exact match and optional eTLD+1-safe subdomain matching.
     */
    fun matchesEntry(
        requestOrigin: CanonicalOrigin,
        entryRawOrigin: String,
        allowSubdomains: Boolean,
        allowDevLocalhost: Boolean = false
    ): Boolean {
        val entryResult = canonicalize(entryRawOrigin, allowDevLocalhost)
        if (entryResult !is OriginValidationResult.Valid) return false
        val entry = entryResult.origin

        if (requestOrigin.scheme != entry.scheme ||
            requestOrigin.effectivePort != entry.effectivePort
        ) {
            return false
        }

        if (requestOrigin.asciiHost == entry.asciiHost) {
            return true
        }

        if (!allowSubdomains) {
            return false
        }

        val domain = registrableDomain(entry.asciiHost) ?: return false
        return registrableDomain(requestOrigin.asciiHost) == domain &&
            requestOrigin.asciiHost.endsWith(".${entry.asciiHost}")
    }

    fun isRegistrableDomain(asciiHost: String): Boolean =
        registrableDomain(asciiHost.lowercase(Locale.ROOT)) != null

    private fun registrableDomain(host: String): String? {
        if (host.startsWith("[") || IPV4_REGEX.matches(host) || host.endsWith(".localhost") ||
            host.endsWith(".local") || host.split('.').any(String::isEmpty)) return null

        var suffix = host
        var previous: String? = null
        var best: String? = null
        var matched = false
        val rules = publicSuffixRules
        while (true) {
            val next = suffix.substringAfter('.', "")
            if (suffix in rules.exception) return suffix
            if (!matched && (suffix in rules.exact || next in rules.wildcard || next.isEmpty())) {
                best = previous
                matched = true
            }
            if (next.isEmpty()) return best
            previous = suffix
            suffix = next
        }
    }

    private fun extractHostFallback(authorityAndRest: String): String? {
        val authority = authorityAndRest.substringBefore('/')
        if (authority.isEmpty()) return null
        return if (authority.startsWith("[")) {
            val closeIdx = authority.indexOf(']')
            if (closeIdx > 0) authority.substring(0, closeIdx + 1) else null
        } else {
            authority.substringBefore(':').takeIf { it.isNotEmpty() }
        }
    }
}
