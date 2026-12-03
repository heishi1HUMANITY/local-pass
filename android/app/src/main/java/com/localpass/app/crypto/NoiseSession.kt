package com.localpass.app.crypto

import org.bouncycastle.crypto.digests.Blake2sDigest
import org.bouncycastle.crypto.modes.ChaCha20Poly1305
import org.bouncycastle.crypto.params.AEADParameters
import org.bouncycastle.crypto.params.KeyParameter
import org.bouncycastle.math.ec.rfc7748.X25519
import java.security.SecureRandom
import java.util.Locale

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

enum class NoisePattern(val protocolName: String, val prologue: ByteArray) {
    /**
     * Pairing session (0x01): Phone = Initiator, PC = Responder.
     */
    IK_PAIR(
        protocolName = "Noise_IK_25519_ChaChaPoly_BLAKE2s",
        prologue = "localpass-v1-pair".toByteArray(Charsets.UTF_8)
    ),

    /**
     * Authenticated fill session (0x02): PC = Initiator, Phone = Responder.
     */
    KK_SESS(
        protocolName = "Noise_KK_25519_ChaChaPoly_BLAKE2s",
        prologue = "localpass-v1-sess".toByteArray(Charsets.UTF_8)
    ),
    KK_SAVE(
        protocolName = "Noise_KK_25519_ChaChaPoly_BLAKE2s",
        prologue = "localpass-v1-save".toByteArray(Charsets.UTF_8)
    )
}

enum class NoiseRole {
    INITIATOR,
    RESPONDER
}

/**
 * Post-handshake Noise transport cipher state pair.
 */
class NoiseTransport(
    private val sendCipher: NoiseCipherState,
    private val recvCipher: NoiseCipherState,
    val handshakeHash: ByteArray,
    val remoteStaticPublicKey: ByteArray
) {
    val sas: String = NoiseCrypto.deriveSas(handshakeHash)

    fun encrypt(plaintext: ByteArray): ByteArray = sendCipher.encryptWithAd(EMPTY, plaintext)

    fun decrypt(ciphertext: ByteArray): ByteArray = recvCipher.decryptWithAd(EMPTY, ciphertext)

    fun zeroize() {
        sendCipher.zeroize()
        recvCipher.zeroize()
        handshakeHash.zeroize()
    }

    companion object {
        private val EMPTY = ByteArray(0)
    }
}

/**
 * Pure Noise Protocol Framework implementation for:
 * - `Noise_IK_25519_ChaChaPoly_BLAKE2s` (prologue `localpass-v1-pair`)
 * - `Noise_KK_25519_ChaChaPoly_BLAKE2s` (prologue `localpass-v1-sess`)
 */
class NoiseSession private constructor(
    val pattern: NoisePattern,
    val role: NoiseRole,
    private val localStatic: X25519KeyPair,
    private var remoteStaticPub: ByteArray?,
    private val symmetric: NoiseSymmetricState,
    private val ephemeralGenerator: () -> X25519KeyPair = { NoiseCrypto.generateX25519KeyPair() }
) {
    private var localEphemeral: X25519KeyPair? = null
    private var remoteEphemeralPub: ByteArray? = null
    private var messageIndex: Int = 0
    private var finished: Boolean = false

    val isHandshakeFinished: Boolean get() = finished

    /**
     * Writes the next handshake message.
     * - For IK Initiator: call at step 0 (`-> e, es, s, ss`).
     * - For IK Responder: call at step 1 (`<- e, ee, se`).
     * - For KK Initiator: call at step 0 (`-> e, es, ss`).
     * - For KK Responder: call at step 1 (`<- e, ee, se`).
     */
    fun writeMessage(payload: ByteArray = ByteArray(0)): ByteArray {
        check(!finished) { "Handshake already finished" }
        val isMyTurn = (role == NoiseRole.INITIATOR && messageIndex == 0) ||
            (role == NoiseRole.RESPONDER && messageIndex == 1)
        check(isMyTurn) { "Not this role's turn to write handshake message $messageIndex" }

        val e = ephemeralGenerator()
        localEphemeral = e
        symmetric.mixHash(e.publicKey)

        val out = when (pattern) {
            NoisePattern.IK_PAIR -> {
                if (role == NoiseRole.INITIATOR) {
                    val rs = requireNotNull(remoteStaticPub) { "Remote static key required for IK initiator" }
                    // -> e, es, s, ss
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, rs))
                    val encryptedS = symmetric.encryptAndHash(localStatic.publicKey)
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, rs))
                    val encryptedPayload = symmetric.encryptAndHash(payload)
                    e.publicKey + encryptedS + encryptedPayload
                } else {
                    val re = requireNotNull(remoteEphemeralPub) { "Remote ephemeral missing" }
                    val rs = requireNotNull(remoteStaticPub) { "Remote static missing" }
                    // <- e, ee, se
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, re))
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, rs))
                    val encryptedPayload = symmetric.encryptAndHash(payload)
                    e.publicKey + encryptedPayload
                }
            }

            NoisePattern.KK_SESS, NoisePattern.KK_SAVE -> {
                val rs = requireNotNull(remoteStaticPub) { "Remote static key required for KK" }
                if (role == NoiseRole.INITIATOR) {
                    // -> e, es, ss
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, rs))
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, rs))
                    val encryptedPayload = symmetric.encryptAndHash(payload)
                    e.publicKey + encryptedPayload
                } else {
                    val re = requireNotNull(remoteEphemeralPub) { "Remote ephemeral missing" }
                    // <- e, ee, se
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, re))
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, rs))
                    val encryptedPayload = symmetric.encryptAndHash(payload)
                    e.publicKey + encryptedPayload
                }
            }
        }

        messageIndex++
        if (messageIndex >= 2) {
            finished = true
        }
        return out
    }

    /**
     * Reads and authenticates the peer's handshake message, returning its decrypted payload.
     */
    fun readMessage(message: ByteArray): ByteArray {
        check(!finished) { "Handshake already finished" }
        val isMyTurn = (role == NoiseRole.RESPONDER && messageIndex == 0) ||
            (role == NoiseRole.INITIATOR && messageIndex == 1)
        check(isMyTurn) { "Not this role's turn to read handshake message $messageIndex" }
        require(message.size >= 32) { "Handshake message too short: ${message.size}" }

        val re = message.copyOfRange(0, 32)
        remoteEphemeralPub = re
        symmetric.mixHash(re)

        val payload = when (pattern) {
            NoisePattern.IK_PAIR -> {
                if (role == NoiseRole.RESPONDER) {
                    // <- reads -> e, es, s, ss
                    require(message.size >= 32 + 48) { "IK message 1 too short" }
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, re))
                    val encS = message.copyOfRange(32, 80)
                    val rs = symmetric.decryptAndHash(encS)
                    require(rs.size == 32) { "Decrypted static key is not 32 bytes" }
                    remoteStaticPub = rs
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, rs))
                    val encPayload = message.copyOfRange(80, message.size)
                    symmetric.decryptAndHash(encPayload)
                } else {
                    // Initiator reads <- e, ee, se
                    val e = requireNotNull(localEphemeral) { "Local ephemeral missing" }
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, re))
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, re))
                    val encPayload = message.copyOfRange(32, message.size)
                    symmetric.decryptAndHash(encPayload)
                }
            }

            NoisePattern.KK_SESS, NoisePattern.KK_SAVE -> {
                if (role == NoiseRole.RESPONDER) {
                    val rs = requireNotNull(remoteStaticPub) { "Remote static missing for KK" }
                    // Responder reads -> e, es, ss
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, re))
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, rs))
                    val encPayload = message.copyOfRange(32, message.size)
                    symmetric.decryptAndHash(encPayload)
                } else {
                    // Initiator reads <- e, ee, se
                    val e = requireNotNull(localEphemeral) { "Local ephemeral missing" }
                    symmetric.mixKey(NoiseCrypto.dh(e.privateKey, re))
                    symmetric.mixKey(NoiseCrypto.dh(localStatic.privateKey, re))
                    val encPayload = message.copyOfRange(32, message.size)
                    symmetric.decryptAndHash(encPayload)
                }
            }
        }

        messageIndex++
        if (messageIndex >= 2) {
            finished = true
        }
        return payload
    }

    /**
     * Converts the completed handshake into a bidirectional [NoiseTransport].
     */
    fun intoTransport(): NoiseTransport {
        check(finished) { "Cannot split Noise session before handshake finishes" }
        val (c1, c2) = symmetric.split()
        val (send, recv) = if (role == NoiseRole.INITIATOR) {
            c1 to c2
        } else {
            c2 to c1
        }
        val hsHash = symmetric.handshakeHash.copyOf()
        val rs = requireNotNull(remoteStaticPub) { "Remote static key missing" }.copyOf()
        localEphemeral?.zeroize()
        symmetric.zeroize()
        return NoiseTransport(
            sendCipher = send,
            recvCipher = recv,
            handshakeHash = hsHash,
            remoteStaticPublicKey = rs
        )
    }

    companion object {
        /**
         * Creates a `Noise_IK_25519_ChaChaPoly_BLAKE2s` pairing session.
         * - Phone acts as [NoiseRole.INITIATOR] and MUST provide [remoteStaticPub] (`pc_pub` from QR).
         * - PC acts as [NoiseRole.RESPONDER] with [remoteStaticPub] = null.
         */
        fun createPairingSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray? = null,
            ephemeralGenerator: () -> X25519KeyPair = { NoiseCrypto.generateX25519KeyPair() }
        ): NoiseSession {
            val pattern = NoisePattern.IK_PAIR
            val sym = NoiseSymmetricState(pattern.protocolName)
            sym.mixHash(pattern.prologue)
            when (role) {
                NoiseRole.INITIATOR -> {
                    val rs = requireNotNull(remoteStaticPub) {
                        "IK initiator requires responder static public key"
                    }
                    require(rs.size == 32) { "Remote static public key must be 32 bytes" }
                    sym.mixHash(rs)
                }
                NoiseRole.RESPONDER -> {
                    sym.mixHash(localStatic.publicKey)
                }
            }
            return NoiseSession(
                pattern = pattern,
                role = role,
                localStatic = localStatic,
                remoteStaticPub = remoteStaticPub?.copyOf(),
                symmetric = sym,
                ephemeralGenerator = ephemeralGenerator
            )
        }

        /**
         * Creates a `Noise_KK_25519_ChaChaPoly_BLAKE2s` authenticated session.
         * Both [localStatic] and [remoteStaticPub] are required.
         */
        fun createAuthenticatedSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray,
            ephemeralGenerator: () -> X25519KeyPair = { NoiseCrypto.generateX25519KeyPair() }
        ): NoiseSession = createKkSession(NoisePattern.KK_SESS, role, localStatic, remoteStaticPub, ephemeralGenerator)

        fun createSaveSession(
            role: NoiseRole,
            localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray,
            ephemeralGenerator: () -> X25519KeyPair = { NoiseCrypto.generateX25519KeyPair() }
        ): NoiseSession = createKkSession(NoisePattern.KK_SAVE, role, localStatic, remoteStaticPub, ephemeralGenerator)

        private fun createKkSession(
            pattern: NoisePattern, role: NoiseRole, localStatic: X25519KeyPair,
            remoteStaticPub: ByteArray, ephemeralGenerator: () -> X25519KeyPair
        ): NoiseSession {
            require(remoteStaticPub.size == 32) { "Remote static public key must be 32 bytes" }
            val sym = NoiseSymmetricState(pattern.protocolName)
            sym.mixHash(pattern.prologue)
            if (role == NoiseRole.INITIATOR) {
                sym.mixHash(localStatic.publicKey)
                sym.mixHash(remoteStaticPub)
            } else {
                sym.mixHash(remoteStaticPub)
                sym.mixHash(localStatic.publicKey)
            }
            return NoiseSession(
                pattern = pattern,
                role = role,
                localStatic = localStatic,
                remoteStaticPub = remoteStaticPub.copyOf(),
                symmetric = sym,
                ephemeralGenerator = ephemeralGenerator
            )
        }
    }
}

object NoiseCrypto {
    private val secureRandom = SecureRandom()
    private val SAS_DOMAIN_SEP = "localpass-sas-v1".toByteArray(Charsets.UTF_8)
    private const val BLAKE2S_BLOCK_LEN = 64
    private const val BLAKE2S_HASH_LEN = 32

    fun generateX25519KeyPair(): X25519KeyPair {
        val priv = ByteArray(32)
        X25519.generatePrivateKey(secureRandom, priv)
        val pub = ByteArray(32)
        X25519.scalarMultBase(priv, 0, pub, 0)
        return X25519KeyPair(priv, pub)
    }

    fun x25519FromPrivateKey(privateKey: ByteArray): X25519KeyPair {
        require(privateKey.size == 32) { "X25519 private key must be 32 bytes" }
        val pub = ByteArray(32)
        X25519.scalarMultBase(privateKey, 0, pub, 0)
        return X25519KeyPair(privateKey.copyOf(), pub)
    }

    fun dh(privateKey: ByteArray, publicKey: ByteArray): ByteArray {
        require(privateKey.size == 32 && publicKey.size == 32) {
            "X25519 keys must be 32 bytes"
        }
        val shared = ByteArray(32)
        val ok = X25519.calculateAgreement(privateKey, 0, publicKey, 0, shared, 0)
        if (!ok) {
            shared.zeroize()
            throw IllegalArgumentException("X25519 DH resulted in all-zero shared secret")
        }
        return shared
    }

    fun blake2s256(vararg chunks: ByteArray): ByteArray {
        val digest = Blake2sDigest(256)
        for (chunk in chunks) {
            if (chunk.isNotEmpty()) {
                digest.update(chunk, 0, chunk.size)
            }
        }
        val out = ByteArray(BLAKE2S_HASH_LEN)
        digest.doFinal(out, 0)
        return out
    }

    fun hmacBlake2s(key: ByteArray, data: ByteArray): ByteArray {
        val normalizedKey = if (key.size > BLAKE2S_BLOCK_LEN) {
            blake2s256(key)
        } else {
            key
        }
        val kPad = ByteArray(BLAKE2S_BLOCK_LEN)
        System.arraycopy(normalizedKey, 0, kPad, 0, normalizedKey.size)

        val iPad = ByteArray(BLAKE2S_BLOCK_LEN)
        val oPad = ByteArray(BLAKE2S_BLOCK_LEN)
        for (i in 0 until BLAKE2S_BLOCK_LEN) {
            iPad[i] = (kPad[i].toInt() xor 0x36).toByte()
            oPad[i] = (kPad[i].toInt() xor 0x5c).toByte()
        }

        val inner = blake2s256(iPad, data)
        val outer = blake2s256(oPad, inner)
        kPad.zeroize()
        iPad.zeroize()
        oPad.zeroize()
        inner.zeroize()
        return outer
    }

    fun hkdf2(chainingKey: ByteArray, ikm: ByteArray): Pair<ByteArray, ByteArray> {
        val tempKey = hmacBlake2s(chainingKey, ikm)
        val out1 = hmacBlake2s(tempKey, byteArrayOf(0x01))
        val out2 = hmacBlake2s(tempKey, out1 + byteArrayOf(0x02))
        tempKey.zeroize()
        return out1 to out2
    }

    /**
     * Derives the 6-digit SAS from the final Noise handshake hash `h` per spec/protocol.md 1.4:
     * `digest = BLAKE2s256(h || b"localpass-sas-v1")`
     * `val = u32::from_be_bytes(digest[0..4])`
     * `sas = format!("{:06}", val % 1_000_000)`
     */
    fun deriveSas(handshakeHash: ByteArray): String {
        val digest = blake2s256(handshakeHash, SAS_DOMAIN_SEP)
        val u32 = ((digest[0].toLong() and 0xFFL) shl 24) or
            ((digest[1].toLong() and 0xFFL) shl 16) or
            ((digest[2].toLong() and 0xFFL) shl 8) or
            (digest[3].toLong() and 0xFFL)
        return String.format(Locale.US, "%06d", u32 % 1_000_000L)
    }

    fun chaChaPolyEncrypt(key: ByteArray, nonceCounter: Long, ad: ByteArray, plaintext: ByteArray): ByteArray {
        val nonce = buildNoiseNonce(nonceCounter)
        val cipher = ChaCha20Poly1305()
        cipher.init(true, AEADParameters(KeyParameter(key), 128, nonce, ad))
        val out = ByteArray(cipher.getOutputSize(plaintext.size))
        val len = cipher.processBytes(plaintext, 0, plaintext.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }

    fun chaChaPolyDecrypt(key: ByteArray, nonceCounter: Long, ad: ByteArray, ciphertext: ByteArray): ByteArray {
        require(ciphertext.size >= 16) { "ChaChaPoly ciphertext shorter than 16-byte tag" }
        val nonce = buildNoiseNonce(nonceCounter)
        val cipher = ChaCha20Poly1305()
        cipher.init(false, AEADParameters(KeyParameter(key), 128, nonce, ad))
        val out = ByteArray(cipher.getOutputSize(ciphertext.size))
        val len = cipher.processBytes(ciphertext, 0, ciphertext.size, out, 0)
        cipher.doFinal(out, len)
        return out
    }

    private fun buildNoiseNonce(n: Long): ByteArray {
        val nonce = ByteArray(12)
        // First 4 bytes are 0x00, next 8 bytes are little-endian u64 n
        var v = n
        for (i in 0 until 8) {
            nonce[4 + i] = (v and 0xFFL).toByte()
            v = v ushr 8
        }
        return nonce
    }
}

class NoiseCipherState(initialKey: ByteArray? = null) {
    private var key: ByteArray? = initialKey?.copyOf()
    private var nonce: Long = 0L

    val hasKey: Boolean get() = key != null

    fun initializeKey(newKey: ByteArray?) {
        key?.zeroize()
        key = newKey?.copyOf()
        nonce = 0L
    }

    fun encryptWithAd(ad: ByteArray, plaintext: ByteArray): ByteArray {
        val k = key ?: return plaintext.copyOf()
        check(nonce != -1L) { "Noise nonce exhausted" }
        val ct = NoiseCrypto.chaChaPolyEncrypt(k, nonce, ad, plaintext)
        nonce++
        return ct
    }

    fun decryptWithAd(ad: ByteArray, ciphertext: ByteArray): ByteArray {
        val k = key ?: return ciphertext.copyOf()
        check(nonce != -1L) { "Noise nonce exhausted" }
        val pt = NoiseCrypto.chaChaPolyDecrypt(k, nonce, ad, ciphertext)
        nonce++
        return pt
    }

    fun zeroize() {
        key?.zeroize()
        key = null
        nonce = 0L
    }
}

private class NoiseSymmetricState(protocolName: String) {
    private val cipher = NoiseCipherState()
    private var ck: ByteArray
    var handshakeHash: ByteArray
        private set

    init {
        val nameBytes = protocolName.toByteArray(Charsets.UTF_8)
        handshakeHash = if (nameBytes.size <= 32) {
            ByteArray(32).also { System.arraycopy(nameBytes, 0, it, 0, nameBytes.size) }
        } else {
            NoiseCrypto.blake2s256(nameBytes)
        }
        ck = handshakeHash.copyOf()
    }

    fun mixKey(ikm: ByteArray) {
        val (newCk, tempK) = NoiseCrypto.hkdf2(ck, ikm)
        ck.zeroize()
        ck = newCk
        cipher.initializeKey(tempK)
        tempK.zeroize()
    }

    fun mixHash(data: ByteArray) {
        handshakeHash = NoiseCrypto.blake2s256(handshakeHash, data)
    }

    fun encryptAndHash(plaintext: ByteArray): ByteArray {
        val ciphertext = cipher.encryptWithAd(handshakeHash, plaintext)
        mixHash(ciphertext)
        return ciphertext
    }

    fun decryptAndHash(ciphertext: ByteArray): ByteArray {
        val plaintext = cipher.decryptWithAd(handshakeHash, ciphertext)
        mixHash(ciphertext)
        return plaintext
    }

    fun split(): Pair<NoiseCipherState, NoiseCipherState> {
        val (k1, k2) = NoiseCrypto.hkdf2(ck, ByteArray(0))
        return try {
            NoiseCipherState(k1) to NoiseCipherState(k2)
        } finally {
            k1.zeroize()
            k2.zeroize()
        }
    }

    fun zeroize() {
        cipher.zeroize()
        ck.zeroize()
    }
}
