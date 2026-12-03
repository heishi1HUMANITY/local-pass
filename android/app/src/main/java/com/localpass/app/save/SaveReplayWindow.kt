package com.localpass.app.save

/** Bounded per-peer replay state. Call only after the relevant admission budget succeeds. */
internal class SaveReplayWindow(private val monotonicNow: () -> Long, private val wallNow: () -> Long) {
    private data class Nonce(val owner: String, val id: String, val expires: Long)
    private val entries = mutableListOf<Nonce>()

    @Synchronized fun checkAndRecord(owner: String, requestId: ByteArray, timestamp: Long): Boolean {
        val wall = wallNow()
        if (requestId.size != 16 || timestamp < 0 || wall < 0 ||
            (timestamp > wall && timestamp - wall > 30_000L) ||
            (timestamp <= wall && wall - timestamp > 30_000L)) return false
        val now = monotonicNow()
        entries.removeAll { it.expires <= now }
        val id = requestId.joinToString("") { "%02x".format(it) }
        if (entries.size >= 256 || entries.count { it.owner == owner } >= 32 ||
            entries.any { it.owner == owner && it.id == id }) return false
        val expires = if (now > Long.MAX_VALUE - 60_000L) Long.MAX_VALUE else now + 60_000L
        entries.add(Nonce(owner, id, expires))
        return true
    }

    @Synchronized fun revoke(owner: String) { entries.removeAll { it.owner == owner } }
    @Synchronized fun clear() = entries.clear()
}
