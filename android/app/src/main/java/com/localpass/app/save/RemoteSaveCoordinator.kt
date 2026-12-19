package com.localpass.app.save

import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.conformance.sanitizePeerTag
import com.localpass.app.protocol.SaveCommand
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import java.io.Closeable
import java.security.SecureRandom
import java.util.Base64
import javax.crypto.Cipher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

/** Runtime-owned authority. All transitions share the repository's writer monitor. */
internal class RemoteSaveCoordinator(
    private val vault: VaultRepository,
    private val pairings: PairingStore,
    private val elapsed: () -> Long,
    private val wall: () -> Long,
    private val onResolution: (Status) -> Unit,
    private val onReviewClosed: (String) -> Unit,
    private val onPendingChanged: () -> Unit,
    private val random: SecureRandom = SecureRandom(),
    private val otherActiveCount: () -> Int = { 0 },
    private val transitionObserver: RuntimeTransitionListener? = null
) : Closeable {
    internal enum class Status { PENDING, DONE, NOT_SAVED, UNKNOWN }
    internal data class QuoteReply(val operationId: ByteArray, val ttlMs: Long)
    internal data class PendingSummary(val operationId: ByteArray, val peer: ByteArray, val source: String)
    private data class Quote(val owner: String, val session: Any, val generation: Long, val deadline: Long)
    private class Pending(val quote: Quote, val origin: String, val username: String,
                          val mode: VaultRepository.AutomaticWriteMode, var password: ByteArray?,
                          var deadline: Long, val prompt: Any = Any(),
                          var challenge: VaultRepository.AutomaticWriteChallenge? = null) {
        fun clear() { password?.fill(0); password = null; challenge?.close(); challenge = null }
    }
    private data class Receipt(val owner: String, val status: Status, val expires: Long)
    private val replay = SaveReplayWindow(elapsed, wall)
    private val quotes = mutableMapOf<String, Quote>()
    private val pending = mutableMapOf<String, Pending>()
    private val receipts = mutableMapOf<String, Receipt>()
    private val quoteAttempts = mutableMapOf<String, MutableList<Long>>()
    private val controlAttempts = mutableMapOf<String, MutableList<Long>>()
    private val expiryScope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var closed = false

    private fun owner(key: ByteArray): String = Base64.getEncoder().encodeToString(key)
    private fun peerTag(key: ByteArray): String = sanitizePeerTag(pairings.findByPublicKey(key)?.pcId)
    private fun id(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
    private fun authorized(key: ByteArray): Boolean {
        if (closed || key.size != 32 || pairings.findByPublicKey(key) == null) return false
        val policy = pairings.savePolicy()
        return policy.pcEnabled && owner(key) in policy.peerKeys
    }
    fun isAuthorized(key: ByteArray): Boolean = vault.withWriterAuthority { authorized(key) }
    internal fun activeSlotCount(): Int = vault.withWriterAuthority {
        expire()
        pending.size + receipts.size
    }
    fun endSession(session: Any) = vault.withWriterAuthority {
        quotes.entries.removeAll { it.value.session === session }
    }
    private fun plus(now: Long, duration: Long) = if (now > Long.MAX_VALUE - duration) Long.MAX_VALUE else now + duration
    private fun budget(table: MutableMap<String, MutableList<Long>>, owner: String, limit: Int): Boolean {
        val now = elapsed()
        table.values.forEach { it.removeAll { at -> now - at >= 60_000L } }
        table.entries.removeAll { it.value.isEmpty() }
        if (owner !in table && table.size >= 64) return false
        val attempts = table.getOrPut(owner) { mutableListOf() }
        if (attempts.size >= limit) return false
        attempts.add(now)
        return true
    }
    private fun expire() {
        val now = elapsed()
        quotes.entries.removeAll { it.value.deadline <= now }
        val expired = pending.filterValues { it.deadline <= now }.keys.toList()
        expired.forEach { operation ->
            val value = pending.remove(operation) ?: return@forEach
            if (value.challenge != null) runCatching { onReviewClosed(operation) }
            value.clear()
            receipts[operation] = Receipt(value.quote.owner, Status.NOT_SAVED, plus(now, 120_000))
        }
        if (expired.isNotEmpty()) onPendingChanged()
        receipts.entries.removeAll { it.value.expires <= now }
    }
    private fun scheduleExpiry(deadline: Long) {
        expiryScope.launch {
            while (true) {
                delay((deadline - elapsed()).coerceAtLeast(1L))
                val done = vault.withWriterAuthority {
                    expire()
                    elapsed() >= deadline || closed
                }
                if (done) break
            }
        }
    }

    fun quote(peer: ByteArray, session: Any, requestId: ByteArray, timestamp: Long): QuoteReply? = vault.withWriterAuthority {
        expire()
        val tag = peerTag(peer)
        if (!authorized(peer)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveQuoted(tag, accepted = false) }
            return@withWriterAuthority null
        }
        val owner = owner(peer)
        val external = otherActiveCount()
        if (!budget(quoteAttempts, owner, 3) || quotes.values.any { it.owner == owner } ||
            pending.values.any { it.quote.owner == owner } || quotes.size + external >= 4 ||
            pending.size + receipts.size + external >= 4 ||
            !replay.checkAndRecord(owner, requestId, timestamp)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveQuoted(tag, accepted = false) }
            return@withWriterAuthority null
        }
        val operation = ByteArray(16).also(random::nextBytes)
        val token = id(operation)
        if (token in quotes || token in pending || token in receipts) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveQuoted(tag, accepted = false) }
            return@withWriterAuthority null
        }
        quotes[token] = Quote(owner, session, vault.currentGeneration(), plus(elapsed(), 120_000))
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveQuoted(tag, accepted = true) }
        QuoteReply(operation, 120_000)
    }

    fun admit(peer: ByteArray, session: Any, request: SaveCommand.Password): Status = vault.withWriterAuthority {
        expire()
        val modeTag = if (request.mode == "create") "create" else "replace"
        if (!authorized(peer)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = false) }
            return@withWriterAuthority Status.NOT_SAVED
        }
        val owner = owner(peer)
        val operation = id(request.operationId)
        val quote = quotes[operation] ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = false) }
            return@withWriterAuthority Status.NOT_SAVED
        }
        if (quote.owner != owner || quote.session !== session) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = false) }
            return@withWriterAuthority Status.NOT_SAVED
        }
        if (quote.generation != vault.currentGeneration()) {
            quotes.remove(operation)
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = false) }
            return@withWriterAuthority Status.NOT_SAVED
        }
        if (
            pending.size + receipts.size + otherActiveCount() >= 4 ||
            !replay.checkAndRecord(owner, request.requestId, request.timestampMs)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = false) }
            return@withWriterAuthority Status.NOT_SAVED
        }
        quotes.remove(operation)
        val deadline = minOf(quote.deadline, plus(elapsed(), 60_000))
        val mode = if (request.mode == "create") VaultRepository.AutomaticWriteMode.CREATE else VaultRepository.AutomaticWriteMode.REPLACE
        pending[operation] = Pending(quote, request.origin, request.username, mode, request.password.copyOf(), deadline)
        scheduleExpiry(deadline)
        onPendingChanged()
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveAdmitted(modeTag, accepted = true) }
        Status.PENDING
    }

    fun pendingSummaries(): List<PendingSummary> = vault.withWriterAuthority {
        expire()
        pending.mapNotNull { (operation, entry) ->
            val peer = runCatching { Base64.getDecoder().decode(entry.quote.owner) }.getOrNull() ?: return@mapNotNull null
            val pc = pairings.findByPublicKey(peer) ?: return@mapNotNull null
            val id = ByteArray(16) { i -> operation.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
            PendingSummary(id, peer, pc.pcName)
        }
    }

    /** Returns the frozen review challenge without decrypting the vault index. */
    fun prepareReview(peer: ByteArray, operationId: ByteArray,
                      cipher: (VaultRepository.DeviceWrap) -> Cipher): VaultRepository.AutomaticWriteChallenge? = vault.withWriterAuthority {
        expire()
        val operation = id(operationId)
        val entry = pending[operation] ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        if (!authorized(peer) || entry.quote.owner != owner(peer) || entry.challenge != null) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        val password = entry.password ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveReviewPrepared(accepted = false) }
            return@withWriterAuthority null
        }
        entry.deadline = minOf(entry.deadline, plus(elapsed(), 30_000))
        scheduleExpiry(entry.deadline)
        entry.password = null
        try {
            val challenge = vault.prepareAutomaticWrite(entry.quote.owner, operation, entry.origin, entry.username, entry.mode,
                password, entry.quote.generation, entry.prompt, cipher).also { entry.challenge = it }
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveReviewPrepared(accepted = true) }
            challenge
        } catch (_: Exception) {
            password.fill(0)
            pending.remove(operation)
            entry.clear()
            receipts[operation] = Receipt(entry.quote.owner, Status.NOT_SAVED, plus(elapsed(), 120_000))
            onPendingChanged()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveReviewPrepared(accepted = false) }
            null
        }
    }

    fun finishReview(peer: ByteArray, operationId: ByteArray, challenge: VaultRepository.AutomaticWriteChallenge,
                     authenticatedCipher: Cipher, serviceConfirmed: Boolean, valueConfirmed: Boolean): Status = vault.withWriterAuthority {
        expire()
        val operation = id(operationId)
        val entry = pending[operation] ?: run {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.RemoteSaveReviewFinished(serviceConfirmed, valueConfirmed, Status.NOT_SAVED.name)
            }
            return@withWriterAuthority Status.NOT_SAVED
        }
        if (!serviceConfirmed || !valueConfirmed || !authorized(peer) || entry.quote.owner != owner(peer) ||
            entry.challenge !== challenge) {
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.RemoteSaveReviewFinished(serviceConfirmed, valueConfirmed, Status.NOT_SAVED.name)
            }
            return@withWriterAuthority Status.NOT_SAVED
        }
        val result = vault.finishAutomaticWrite(challenge, entry.prompt, authenticatedCipher, { source, token ->
            pending[token] === entry && source == entry.quote.owner && entry.deadline > elapsed() && authorized(peer)
        })
        pending.remove(operation)
        runCatching { onReviewClosed(operation) }
        entry.clear()
        val status = when (result) {
            VaultRepository.AutomaticWriteResult.DONE -> Status.DONE
            VaultRepository.AutomaticWriteResult.NOT_SAVED -> Status.NOT_SAVED
            VaultRepository.AutomaticWriteResult.UNKNOWN -> Status.UNKNOWN
        }
        if (status == Status.UNKNOWN) quotes.clear()
        receipts[operation] = Receipt(entry.quote.owner, status, plus(elapsed(), 120_000))
        onPendingChanged()
        RuntimeTransitionBus.emitTo(transitionObserver) {
            RuntimeTransition.RemoteSaveReviewFinished(serviceConfirmed, valueConfirmed, status.name)
        }
        if (status == Status.DONE || status == Status.UNKNOWN) onResolution(status)
        status
    }

    fun status(peer: ByteArray, requestId: ByteArray, timestamp: Long, operationId: ByteArray): Status = vault.withWriterAuthority {
        expire()
        if (!authorized(peer)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveStatusQueried(Status.UNKNOWN.name) }
            return@withWriterAuthority Status.UNKNOWN
        }
        val owner = owner(peer)
        if (!budget(controlAttempts, owner, 20) || !replay.checkAndRecord(owner, requestId, timestamp)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveStatusQueried(Status.UNKNOWN.name) }
            return@withWriterAuthority Status.UNKNOWN
        }
        val operation = id(operationId)
        val result = if (pending[operation]?.quote?.owner == owner) Status.PENDING
        else receipts[operation]?.takeIf { it.owner == owner }?.status ?: Status.UNKNOWN
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveStatusQueried(result.name) }
        result
    }

    fun cancel(peer: ByteArray, requestId: ByteArray, timestamp: Long, operationId: ByteArray): Status = vault.withWriterAuthority {
        expire()
        if (!authorized(peer)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveCancelled(isOwner = false, Status.UNKNOWN.name) }
            return@withWriterAuthority Status.UNKNOWN
        }
        val owner = owner(peer)
        if (!budget(controlAttempts, owner, 20) || !replay.checkAndRecord(owner, requestId, timestamp)) {
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveCancelled(isOwner = false, Status.UNKNOWN.name) }
            return@withWriterAuthority Status.UNKNOWN
        }
        val operation = id(operationId)
        val entry = pending[operation]
        if (entry?.quote?.owner == owner) {
            pending.remove(operation)
            if (entry.challenge != null) runCatching { onReviewClosed(operation) }
            entry.clear()
            receipts[operation] = Receipt(owner, Status.NOT_SAVED, plus(elapsed(), 120_000))
            onPendingChanged()
            RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveCancelled(isOwner = true, Status.NOT_SAVED.name) }
            Status.NOT_SAVED
        } else {
            val ownedQuote = quotes[operation]?.owner == owner
            if (ownedQuote) quotes.remove(operation)
            val result = receipts[operation]?.takeIf { it.owner == owner }?.status ?: Status.UNKNOWN
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.RemoteSaveCancelled(isOwner = ownedQuote || result != Status.UNKNOWN, result.name)
            }
            result
        }
    }

    fun cancelLocally(peer: ByteArray, operationId: ByteArray) = vault.withWriterAuthority {
        expire()
        val operation = id(operationId)
        val entry = pending[operation] ?: return@withWriterAuthority
        if (entry.quote.owner != owner(peer)) return@withWriterAuthority
        pending.remove(operation)
        if (entry.challenge != null) runCatching { onReviewClosed(operation) }
        entry.clear()
        receipts[operation] = Receipt(entry.quote.owner, Status.NOT_SAVED, plus(elapsed(), 120_000))
        onPendingChanged()
        RuntimeTransitionBus.emitTo(transitionObserver) { RuntimeTransition.RemoteSaveCancelled(isOwner = true, Status.NOT_SAVED.name) }
    }

    /** Must run inside the same writer authority as policy revocation/unpair. */
    fun revoke(peerKey: ByteArray) = vault.withWriterAuthority {
        val owner = owner(peerKey)
        quotes.entries.removeAll { it.value.owner == owner }
        pending.entries.removeAll {
            if (it.value.quote.owner == owner) {
                if (it.value.challenge != null) runCatching { onReviewClosed(it.key) }
                it.value.clear(); true
            } else false
        }
        receipts.entries.removeAll { it.value.owner == owner }
        onPendingChanged()
    }

    /** Must run inside the same writer authority as disabling PC password saving globally. */
    fun revokeAll() = vault.withWriterAuthority {
        quotes.clear()
        pending.forEach { (operation, entry) ->
            if (entry.challenge != null) runCatching { onReviewClosed(operation) }
            entry.clear()
        }
        pending.clear()
        receipts.clear()
        onPendingChanged()
    }

    override fun close() = vault.withWriterAuthority {
        closed = true
        expiryScope.cancel()
        pending.forEach { (operation, entry) ->
            if (entry.challenge != null) runCatching { onReviewClosed(operation) }
            entry.clear()
        }
        pending.clear(); quotes.clear(); receipts.clear()
        onPendingChanged()
    }
}
