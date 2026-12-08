package com.localpass.app.crypto

import uniffi.localpass_core_ffi.FfiNoiseHandshake
import uniffi.localpass_core_ffi.FfiNoisePattern
import uniffi.localpass_core_ffi.FfiNoiseRole
import uniffi.localpass_core_ffi.FfiNoiseTransport
import uniffi.localpass_core_ffi.deriveSas as ffiDeriveSas
import uniffi.localpass_core_ffi.generateX25519Keypair as ffiGenerateX25519Keypair
import uniffi.localpass_core_ffi.x25519FromPrivateKey as ffiX25519FromPrivateKey

data class X25519KeyPair(
    val privateKey: ByteArray,
    val publicKey: ByteArray
) {
    init {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        require(publicKey.size == 32) { "X25519 public key must be 32 bytes" }
    }

    fun zeroize() {
        privateKey.zeroize()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is X25519KeyPair) return false
        return privateKey.contentEquals(other.privateKey) &&
            publicKey.contentEquals(other.publicKey)
    }

    override fun hashCode(): Int =
        31 * privateKey.contentHashCode() + publicKey.contentHashCode()
}

enum class NoisePattern {
    IK_PAIR,
    KK_SESS,
    KK_SAVE;

    internal fun toFfi(): FfiNoisePattern = when (this) {
        IK_PAIR -> FfiNoisePattern.IK_PAIR
        KK_SESS -> FfiNoisePattern.KK_SESS
        KK_SAVE -> FfiNoisePattern.KK_SAVE
    }
}

enum class NoiseRole {
    INITIATOR,
    RESPONDER;

    internal fun toFfi(): FfiNoiseRole = when (this) {
        INITIATOR -> FfiNoiseRole.INITIATOR
        RESPONDER -> FfiNoiseRole.RESPONDER
    }
}

/**
 * Post-handshake Noise transport backed by Rust `localpass-core-ffi`.
 */
class NoiseTransport internal constructor(
    private val ffi: FfiNoiseTransport
) {
    val handshakeHash: ByteArray = ffi.handshakeHash()
    val remoteStaticPublicKey: ByteArray = ffi.remoteStaticPublicKey()
    val sas: String = ffi.sas()

    fun encrypt(plaintext: ByteArray): ByteArray = ffi.encrypt(plaintext)

    fun decrypt(ciphertext: ByteArray): ByteArray = ffi.decrypt(ciphertext)

    fun zeroize() {
        ffi.zeroize()
        handshakeHash.zeroize()
    }
}

/**
 * Noise Protocol Framework session delegating to Rust `localpass-core` via UniFFI.
 */
class NoiseSession private constructor(
    val pattern: NoisePattern,
    val role: NoiseRole,
    private val ffi: FfiNoiseHandshake
) {
    val isHandshakeFinished: Boolean get() = ffi.isHandshakeFinished()

    fun writeMessage(payload: ByteArray = ByteArray(0)): ByteArray =
        ffi.writeMessage(payload)

    fun readMessage(message: ByteArray): ByteArray =
        ffi.readMessage(message)

    fun intoTransport(): NoiseTransport =
        NoiseTransport(ffi.intoTransport())

    companion object {
        fun createPairingSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray? = null
        ): NoiseSession = NoiseSession(
            pattern = NoisePattern.IK_PAIR,
            role = role,
            ffi = FfiNoiseHandshake(
                pattern = FfiNoisePattern.IK_PAIR,
                role = role.toFfi(),
                localPrivateKey = localStatic.privateKey,
                remoteStaticPub = remoteStaticPub
            )
        )

        fun createAuthenticatedSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray
        ): NoiseSession = createKkSession(NoisePattern.KK_SESS, role, localStatic, remoteStaticPub)

        fun createSaveSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray
        ): NoiseSession = createKkSession(NoisePattern.KK_SAVE, role, localStatic, remoteStaticPub)

        private fun createKkSession(
            pattern: NoisePattern,
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray
        ): NoiseSession = NoiseSession(
            pattern = pattern,
            role = role,
            ffi = FfiNoiseHandshake(
                pattern = pattern.toFfi(),
                role = role.toFfi(),
                localPrivateKey = localStatic.privateKey,
                remoteStaticPub = remoteStaticPub
            )
        )
    }
}

object NoiseCrypto {
    fun generateX25519KeyPair(): X25519KeyPair {
        val kp = ffiGenerateX25519Keypair()
        return X25519KeyPair(kp.privateKey, kp.publicKey)
    }

    fun x25519FromPrivateKey(privateKey: ByteArray): X25519KeyPair {
        val kp = ffiX25519FromPrivateKey(privateKey)
        return X25519KeyPair(kp.privateKey, kp.publicKey)
    }

    fun deriveSas(handshakeHash: ByteArray): String = ffiDeriveSas(handshakeHash)
}
