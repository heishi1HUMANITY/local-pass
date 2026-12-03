package com.localpass.app.save

import java.security.SecureRandom

/** Volatile staging; the runtime must not expose it until the vault writer is integrated. */
internal class SaveStaging(private val now: () -> Long, private val random: SecureRandom = SecureRandom()) {
    internal enum class Status { PENDING, NOT_SAVED, UNKNOWN }
    internal enum class Mode { CREATE, REPLACE }
    private data class Quote(val owner: String, val generation: Long, val deadline: Long)
    private data class Candidate(val quote: Quote, val password: ByteArray, val deadline: Long)
    private val quotes = mutableMapOf<String, Quote>()
    private val candidates = mutableMapOf<String, Candidate>()
    private val receipts = mutableMapOf<String, Pair<String, Long>>()
    private val attempts = mutableMapOf<String, MutableList<Long>>()

    @Synchronized fun quote(owner: String, generation: Long): String? {
        expire()
        val t = now()
        val budget = attempts.getOrPut(owner) { mutableListOf() }
        budget.removeAll { t - it >= 60_000L }
        if (budget.size >= 3) return null
        budget.add(t)
        if (quotes.values.any { it.owner == owner } ||
            candidates.values.any { it.quote.owner == owner } || quotes.size >= 4) return null
        val id = ByteArray(16).also(random::nextBytes).joinToString("") { "%02x".format(it) }
        if (id in quotes || id in candidates || id in receipts) return null
        quotes[id] = Quote(owner, generation, t + 120_000L)
        return id
    }

    @Synchronized fun admit(owner: String, id: String, password: ByteArray): Status {
        expire()
        val quote = quotes[id] ?: return Status.NOT_SAVED
        if (quote.owner != owner || candidates.size >= 4 || candidates.size + receipts.size >= 4) return Status.NOT_SAVED
        quotes.remove(id)
        candidates[id] = Candidate(quote, password.copyOf(), minOf(quote.deadline, now() + 60_000L))
        return Status.PENDING
    }

    @Synchronized fun status(owner: String, id: String): Status {
        expire()
        if (candidates[id]?.quote?.owner == owner) return Status.PENDING
        return if (receipts[id]?.first == owner) Status.NOT_SAVED else Status.UNKNOWN
    }

    @Synchronized fun cancel(owner: String, id: String): Status {
        expire()
        val candidate = candidates[id]
        if (candidate?.quote?.owner == owner) {
            candidates.remove(id)
            candidate.password.fill(0)
            receipts[id] = owner to (now() + 120_000L)
            return Status.NOT_SAVED
        }
        if (quotes[id]?.owner == owner) quotes.remove(id)
        return status(owner, id)
    }

    @Synchronized fun revoke(owner: String) {
        quotes.entries.removeAll { it.value.owner == owner }
        candidates.entries.removeAll { if (it.value.quote.owner == owner) { it.value.password.fill(0); true } else false }
        receipts.entries.removeAll { it.value.first == owner }
        attempts.remove(owner)
    }

    private fun expire() {
        val t = now()
        quotes.entries.removeAll { it.value.deadline <= t }
        candidates.entries.removeAll { if (it.value.deadline <= t) { it.value.password.fill(0); true } else false }
        receipts.entries.removeAll { it.value.second <= t }
    }
}
