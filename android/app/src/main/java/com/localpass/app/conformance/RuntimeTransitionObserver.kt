package com.localpass.app.conformance

import java.net.URI

private val SYNTHETIC_EXACT_HOSTS = setOf("localhost", "127.0.0.1", "::1", "example", "test", "invalid")
private val SYNTHETIC_SUFFIXES = listOf(
    ".example",
    ".example.com",
    ".example.org",
    ".example.net",
    ".test",
    ".invalid",
    ".local"
)

internal fun isSyntheticHost(host: String): Boolean {
    val lower = host.lowercase().trimStart('[').trimEnd(']')
    if (lower in SYNTHETIC_EXACT_HOSTS) return true
    return SYNTHETIC_SUFFIXES.any { lower.endsWith(it) }
}

/**
 * Maps an origin or URL string to a synthetic, non-secret conformance tag.
 * Any non-synthetic host is redacted to `"origin-redacted"`.
 */
internal fun sanitizeOriginTag(raw: String?): String {
    if (raw.isNullOrBlank()) return "origin-redacted"
    val trimmed = raw.trim()
    val host = runCatching {
        val candidate = if (trimmed.contains("://")) trimmed else "https://$trimmed"
        URI(candidate).host
    }.getOrNull()?.lowercase() ?: return "origin-redacted"

    if (!isSyntheticHost(host)) return "origin-redacted"
    return when {
        host.contains("xn--") -> "origin-idn"
        host == "app.bank.example" -> "origin-app-bank"
        host == "bank.example" -> "origin-bank"
        host == "evilbank.example" || host == "phish.example" -> "origin-phish"
        host == "other.example" -> "origin-other"
        host == "localhost" || host == "127.0.0.1" || host == "::1" -> "origin-localhost"
        else -> "origin-synthetic"
    }
}

/**
 * Maps an Android package identifier to a synthetic conformance tag.
 * Never leaks arbitrary third-party package names.
 */
internal fun sanitizePackageTag(pkg: String?): String = when (pkg) {
    "appA" -> "appA"
    "appB" -> "appB"
    null, "" -> "app-redacted"
    else -> if (pkg.startsWith("org.example.") || pkg.endsWith(".example") || pkg.endsWith(".test")) {
        "app-synthetic"
    } else {
        "app-redacted"
    }
}

/**
 * Maps a peer ID to a synthetic tag; avoids leaking real device identifiers.
 */
internal fun sanitizePeerTag(peerId: String?): String = when {
    peerId.isNullOrBlank() -> "unknownPeer"
    peerId in setOf("allowedCandidate", "otherPeer", "pc1", "paired1", "unknownPeer") -> peerId
    peerId.length <= 24 && peerId.all { it.isLetterOrDigit() || it == '-' || it == '_' } -> peerId
    else -> "peer-redacted"
}

/**
 * Zero-secret abstract runtime transition emitted by live Android state machines.
 * Must never contain passwords, secrets, usernames, DEKs, raw keys, TOTP seeds,
 * recovery keys, passphrases, or non-synthetic hostnames.
 */
internal sealed interface RuntimeTransition {
    // --- FEAT-01: QR Pairing & 6-Digit SAS ---
    data class PairingInitiated(
        val validToken: Boolean,
        val keyConflict: Boolean,
        val accepted: Boolean
    ) : RuntimeTransition

    data class PairingSasDecided(val confirmed: Boolean) : RuntimeTransition
    data class PairingTrustCommitted(val accepted: Boolean) : RuntimeTransition
    data class PairingUnpaired(val removed: Boolean) : RuntimeTransition

    // --- FEAT-02 & FEAT-03: Autofill, Origin & Replay ---
    data class OriginValidated(
        val allowed: Boolean,
        val crossOrigin: Boolean,
        val idnWarning: Boolean,
        val originTag: String,
        val topOriginTag: String
    ) : RuntimeTransition

    data class OriginEntryMatched(
        val matched: Boolean,
        val allowSubdomains: Boolean,
        val requestOriginTag: String,
        val entryOriginTag: String
    ) : RuntimeTransition

    data class ReplayChecked(
        val reqTag: Int,
        val accepted: Boolean,
        val clockSkewRejected: Boolean
    ) : RuntimeTransition

    data class FillRequestAdmitted(
        val reqTag: Int,
        val originTag: String,
        val topOriginTag: String,
        val action: String
    ) : RuntimeTransition

    data class FillRequestRejected(
        val reqTag: Int,
        val originTag: String,
        val topOriginTag: String,
        val reason: String
    ) : RuntimeTransition

    data class FillRequestResolved(
        val reqTag: Int,
        val status: String
    ) : RuntimeTransition

    // --- FEAT-04: Vault & Keystore ---
    data class VaultUnlocked(val generation: Long) : RuntimeTransition
    data class VaultWriteStarted(val generation: Long) : RuntimeTransition
    data class VaultWriteCommitted(val generation: Long, val entryCount: Int) : RuntimeTransition
    data class VaultLocked(val wasUnlocked: Boolean) : RuntimeTransition
    data class VaultKeyUnavailable(val invalidated: Boolean) : RuntimeTransition
    data class VaultRecoveryStarted(val generation: Long) : RuntimeTransition
    data class VaultRecoveryCommitted(val generation: Long, val entryCount: Int) : RuntimeTransition

    // --- FEAT-05: Backup & Recovery ---
    data class BackupPickerLaunched(val kind: String) : RuntimeTransition
    data object BackupSessionLocked : RuntimeTransition
    data class BackupPickerEvaluated(val kind: String, val allowed: Boolean) : RuntimeTransition
    data class BackupRestoreCommitted(val entryCount: Int, val merge: Boolean) : RuntimeTransition

    // --- FEAT-06: Transport & BLE Chunking ---
    data class TransportDemuxEvaluated(
        val transport: String,
        val kind: String,
        val accepted: Boolean
    ) : RuntimeTransition

    data class TransportDisconnected(val transport: String) : RuntimeTransition

    data class BleChunkProcessed(
        val isStart: Boolean,
        val isEnd: Boolean,
        val seq: Int,
        val validHeader: Boolean,
        val outcome: String
    ) : RuntimeTransition

    data object BleReassemblerReset : RuntimeTransition

    // --- FEAT-07: Device-Local Android App Autofill ---
    data class NativeFieldsEvaluated(val accepted: Boolean) : RuntimeTransition
    data class NativeAppLookup(val appTag: String, val matchCount: Int) : RuntimeTransition
    data class NativeAppCredentialReleased(val appTag: String, val released: Boolean) : RuntimeTransition
    data class NativeFillTornDown(val alreadyTornDown: Boolean) : RuntimeTransition

    // --- FEAT-08: Password Save & Update ---
    data class SavePolicyUpdated(
        val pcEnabled: Boolean,
        val browserEnabled: Boolean,
        val allowedPeerCount: Int
    ) : RuntimeTransition

    data class RemoteSaveQuoted(val peerTag: String, val accepted: Boolean) : RuntimeTransition
    data class RemoteSaveAdmitted(val mode: String, val accepted: Boolean) : RuntimeTransition
    data class RemoteSaveReviewPrepared(val accepted: Boolean) : RuntimeTransition
    data class RemoteSaveReviewFinished(
        val serviceConfirmed: Boolean,
        val valueConfirmed: Boolean,
        val status: String
    ) : RuntimeTransition

    data class RemoteSaveStatusQueried(val status: String) : RuntimeTransition
    data class RemoteSaveCancelled(val isOwner: Boolean, val status: String) : RuntimeTransition

    data class BrowserProvenanceChecked(val verified: Boolean, val originTag: String) : RuntimeTransition
    data class BrowserSaveAuthorized(val allowed: Boolean) : RuntimeTransition
    data class BrowserSaveAdmitted(val mode: String, val accepted: Boolean) : RuntimeTransition
    data class BrowserSaveReviewPrepared(val accepted: Boolean) : RuntimeTransition
    data class BrowserSaveReviewFinished(val status: String) : RuntimeTransition

    // --- FEAT-09: CSPRNG Password Generation ---
    data class GeneratedDraftOpened(val mode: String, val accepted: Boolean) : RuntimeTransition
    data class GeneratedDraftRegenerated(val accepted: Boolean) : RuntimeTransition
    data class GeneratedDraftBiometricPrepared(val accepted: Boolean) : RuntimeTransition
    data class GeneratedDraftCommitted(val result: String) : RuntimeTransition
    data class GeneratedDraftClosed(val expired: Boolean) : RuntimeTransition
}

internal fun interface RuntimeTransitionListener {
    fun onTransition(transition: RuntimeTransition)
}

/**
 * Process-local zero-overhead hook bus. When no listener is installed (all production runs),
 * `emit` returns immediately without allocating transition objects.
 */
internal object RuntimeTransitionBus {
    @Volatile
    private var listener: RuntimeTransitionListener? = null

    fun setListener(newListener: RuntimeTransitionListener?) {
        listener = newListener
    }

    inline fun emit(build: () -> RuntimeTransition) {
        val active = listener ?: return
        active.onTransition(build())
    }

    inline fun emitTo(local: RuntimeTransitionListener?, build: () -> RuntimeTransition) {
        val target = local ?: listener ?: return
        target.onTransition(build())
    }
}
