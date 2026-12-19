package com.localpass.app.autofill

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.sanitizeOriginTag
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult

/** Adapter output is valid only after package, current signer set and version pinning. */
internal data class BrowserIdentity(val packageName: String, val signerSha256: Set<String>, val version: Long)
internal data class BrowserPin(val packageName: String, val signerSha256: Set<String>, val versions: LongRange)
internal data class CommittedFrame(val scheme: String?, val host: String?, val port: Int?, val verified: Boolean)

internal object BrowserSaveProvenance {
    // Entries require reviewed physical-device evidence for committed WebContents metadata.
    private val releasePins: List<BrowserPin> = emptyList()

    /** Android browser password generation is explicitly disabled pending physical-device qualification. */
    fun isBrowserGenerationEnabled(): Boolean = false

    fun verifiedOrigin(identity: BrowserIdentity, ancestry: List<CommittedFrame>): String? =
        verifiedOrigin(identity, ancestry, releasePins)

    internal fun verifiedOrigin(identity: BrowserIdentity, ancestry: List<CommittedFrame>, pins: List<BrowserPin>): String? {
        val origin = evaluateOrigin(identity, ancestry, pins)
        RuntimeTransitionBus.emit {
            RuntimeTransition.BrowserProvenanceChecked(
                verified = origin != null,
                originTag = sanitizeOriginTag(origin)
            )
        }
        return origin
    }

    private fun evaluateOrigin(identity: BrowserIdentity, ancestry: List<CommittedFrame>, pins: List<BrowserPin>): String? {
        val pin = pins.singleOrNull { it.packageName == identity.packageName } ?: return null
        if (identity.signerSha256.isEmpty() || identity.signerSha256 != pin.signerSha256 ||
            identity.version !in pin.versions || ancestry.isEmpty()) return null
        var origin: String? = null
        for (frame in ancestry) {
            if (!frame.verified || frame.scheme != "https" || frame.host.isNullOrBlank() ||
                frame.port == null || frame.port !in 1..65535) return null
            val raw = "https://${frame.host}" + if (frame.port == 443) "" else ":${frame.port}"
            val parsed = OriginMatcher.canonicalize(raw, false) as? OriginValidationResult.Valid ?: return null
            if (parsed.origin.canonicalString != raw || origin != null && origin != raw) return null
            origin = raw
        }
        return origin
    }
}
