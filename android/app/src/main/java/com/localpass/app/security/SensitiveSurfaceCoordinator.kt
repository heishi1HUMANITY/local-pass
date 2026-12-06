package com.localpass.app.security

/** Single process-wide owner for protected UI and the biometric prompt it opens. */
class SensitiveSurfaceCoordinator {
    enum class Kind { PC_FILL, NATIVE_FILL, SAVE_REVIEW, MANUAL_VAULT, HISTORY_RECOVERY, GENERATED_EDITOR }

    private class Slot(val token: Any, val kind: Kind, var closing: Boolean = false, var prompt: Any? = null)
    private val lock = Any()
    private var slot: Slot? = null

    fun tryAcquire(kind: Kind): SurfaceLease? = synchronized(lock) {
        if (slot != null) return@synchronized null
        val token = Any()
        slot = Slot(token, kind)
        SurfaceLease(this, token, kind)
    }

    private fun acquirePrompt(token: Any): BiometricLease? = synchronized(lock) {
        val current = slot
        if (current == null || current.token !== token || current.closing || current.prompt != null) return@synchronized null
        val prompt = Any()
        current.prompt = prompt
        BiometricLease(this, token, prompt)
    }

    private fun releaseSurface(token: Any) = synchronized(lock) {
        val current = slot
        if (current != null && current.token === token) {
            if (current.prompt == null) slot = null else current.closing = true
        }
    }

    private fun releasePrompt(token: Any, prompt: Any) = synchronized(lock) {
        val current = slot
        if (current != null && current.token === token && current.prompt === prompt) {
            current.prompt = null
            if (current.closing) slot = null
        }
    }

    class SurfaceLease internal constructor(
        private val owner: SensitiveSurfaceCoordinator,
        private val token: Any,
        val kind: Kind,
    ) : AutoCloseable {
        fun tryAcquireBiometric(): BiometricLease? = owner.acquirePrompt(token)
        override fun close() = owner.releaseSurface(token)
    }

    class BiometricLease internal constructor(
        private val owner: SensitiveSurfaceCoordinator,
        private val token: Any,
        private val prompt: Any,
    ) : AutoCloseable {
        override fun close() = owner.releasePrompt(token, prompt)
    }
}
