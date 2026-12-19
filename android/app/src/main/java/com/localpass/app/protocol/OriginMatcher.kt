package com.localpass.app.protocol

import com.ibm.icu.text.IDNA
import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.sanitizeOriginTag
import uniffi.localpass_core_ffi.FfiCanonicalOrigin
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.canonicalizeOrigin as ffiCanonicalizeOrigin
import uniffi.localpass_core_ffi.isRegistrableDomainFfi as ffiIsRegistrableDomain
import uniffi.localpass_core_ffi.matchesEntryOrigin as ffiMatchesEntryOrigin
import uniffi.localpass_core_ffi.validateRequestOrigins as ffiValidateRequestOrigins

private val uts46 = IDNA.getUTS46Instance(
    IDNA.USE_STD3_RULES or IDNA.CHECK_BIDI or IDNA.CHECK_CONTEXTJ or
        IDNA.NONTRANSITIONAL_TO_ASCII or IDNA.NONTRANSITIONAL_TO_UNICODE
)

data class CanonicalOrigin(
    val scheme: String,
    val asciiHost: String,
    val port: Int?,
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
        get() = if (asciiHost.startsWith("[")) {
            asciiHost
        } else {
            uts46.nameToUnicode(asciiHost, StringBuilder(), IDNA.Info()).toString()
        }

    internal fun toFfi(): FfiCanonicalOrigin = FfiCanonicalOrigin(
        canonical = canonicalString,
        scheme = scheme,
        asciiHost = asciiHost,
        port = port?.toUShort(),
        idnWarning = idnWarning
    )

    companion object {
        fun defaultPortForScheme(scheme: String): Int = when (scheme) {
            "https" -> 443
            "http" -> 80
            else -> -1
        }

        internal fun fromFfi(ffi: FfiCanonicalOrigin): CanonicalOrigin = CanonicalOrigin(
            scheme = ffi.scheme,
            asciiHost = ffi.asciiHost,
            port = ffi.port?.toInt(),
            idnWarning = ffi.idnWarning
        )
    }
}

sealed class OriginValidationResult {
    data class Valid(val origin: CanonicalOrigin) : OriginValidationResult()
    data class Rejected(val reason: String, val status: FillStatus) : OriginValidationResult()
}

/**
 * Origin canonicalization, anti-phishing validation, IDN/Punycode detection,
 * cross-origin iframe rejection, and eTLD+1 safe subdomain matching backed by Rust `localpass-core`.
 */
object OriginMatcher {
    fun canonicalize(
        rawOrigin: String,
        allowDevLocalhost: Boolean = false
    ): OriginValidationResult = try {
        OriginValidationResult.Valid(
            CanonicalOrigin.fromFfi(ffiCanonicalizeOrigin(rawOrigin, allowDevLocalhost))
        )
    } catch (error: MobileFfiException) {
        OriginValidationResult.Rejected(
            error.message ?: "Invalid origin",
            FillStatus.ORIGIN_MISMATCH
        )
    }

    fun validateRequestOrigins(
        originRaw: String,
        topLevelOriginRaw: String,
        allowDevLocalhost: Boolean = false
    ): OriginValidationResult = try {
        val origin = CanonicalOrigin.fromFfi(
            ffiValidateRequestOrigins(originRaw, topLevelOriginRaw, allowDevLocalhost)
        )
        RuntimeTransitionBus.emit {
            RuntimeTransition.OriginValidated(
                allowed = true,
                crossOrigin = false,
                idnWarning = origin.idnWarning,
                originTag = sanitizeOriginTag(origin.canonicalString),
                topOriginTag = sanitizeOriginTag(topLevelOriginRaw)
            )
        }
        OriginValidationResult.Valid(origin)
    } catch (error: MobileFfiException) {
        val reason = error.message ?: "Origin rejected"
        val crossOrigin = originRaw != topLevelOriginRaw ||
            reason.contains("cross-origin", ignoreCase = true) ||
            reason.contains("top-level", ignoreCase = true)
        RuntimeTransitionBus.emit {
            RuntimeTransition.OriginValidated(
                allowed = false,
                crossOrigin = crossOrigin,
                idnWarning = originRaw.contains("xn--", ignoreCase = true),
                originTag = sanitizeOriginTag(originRaw),
                topOriginTag = sanitizeOriginTag(topLevelOriginRaw)
            )
        }
        OriginValidationResult.Rejected(reason, FillStatus.ORIGIN_MISMATCH)
    }

    fun matchesEntry(
        requestOrigin: CanonicalOrigin,
        entryRawOrigin: String,
        allowSubdomains: Boolean,
        allowDevLocalhost: Boolean = false
    ): Boolean {
        val matched = ffiMatchesEntryOrigin(
            requestOrigin.toFfi(),
            entryRawOrigin,
            allowSubdomains,
            allowDevLocalhost
        )
        RuntimeTransitionBus.emit {
            RuntimeTransition.OriginEntryMatched(
                matched = matched,
                allowSubdomains = allowSubdomains,
                requestOriginTag = sanitizeOriginTag(requestOrigin.canonicalString),
                entryOriginTag = sanitizeOriginTag(entryRawOrigin)
            )
        }
        return matched
    }

    fun isRegistrableDomain(asciiHost: String): Boolean = ffiIsRegistrableDomain(asciiHost)
}
