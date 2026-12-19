package com.localpass.app.vault

import android.os.Build
import com.localpass.app.conformance.RuntimeTransition
import com.localpass.app.conformance.RuntimeTransitionBus
import com.localpass.app.conformance.RuntimeTransitionListener
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.crypto.zeroize
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
import com.localpass.app.crypto.NoiseTransport
import com.localpass.app.crypto.X25519KeyPair
import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.PairingQrPayload
import com.localpass.app.protocol.PairingRequest
import com.localpass.app.transport.FramedStreamTransport
import com.localpass.app.transport.ProtocolFraming
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.Closeable
import java.net.Inet6Address
import java.net.InetAddress
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.channels.FileChannel
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import java.util.UUID
import uniffi.localpass_core_ffi.parseLocalEndpointFfi

data class PairedPcRecord(
    val pcId: String,
    val pcName: String,
    val pcPub: ByteArray,
    val pairedAtEpochSec: Long,
    val lastEndpoint: String?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PairedPcRecord) return false
        return pcId == other.pcId &&
            pcName == other.pcName &&
            pcPub.contentEquals(other.pcPub) &&
            pairedAtEpochSec == other.pairedAtEpochSec &&
            lastEndpoint == other.lastEndpoint
    }

    override fun hashCode(): Int {
        var result = pcId.hashCode()
        result = 31 * result + pcName.hashCode()
        result = 31 * result + pcPub.contentHashCode()
        result = 31 * result + pairedAtEpochSec.hashCode()
        result = 31 * result + (lastEndpoint?.hashCode() ?: 0)
        return result
    }
}

class PendingPairingHandshake(
    val qrPayload: PairingQrPayload,
    val sas: String,
    val endpointUsed: String,
    internal val socket: Socket,
    internal val transport: FramedStreamTransport,
    internal val noise: NoiseTransport
) : Closeable {
    override fun close() {
        transport.close()
        noise.zeroize()
    }
}

/**
 * Persists the Phone's identity (UUID, display name, X25519 static keypair)
 * and paired PC public keys inside app-private storage (excluded from backups).
 */
class PairingStore(
    private val storeDir: File,
    private val wrapper: PairingKeyWrapper
) {
    @Volatile
    private var transitionObserver: RuntimeTransitionListener? = null

    internal constructor(
        storeDir: File,
        wrapper: PairingKeyWrapper,
        transitionObserver: RuntimeTransitionListener
    ) : this(storeDir, wrapper) {
        this.transitionObserver = transitionObserver
    }
    private val storeFile = File(storeDir, "pairing_store.enc")
    private val legacyFile = File(storeDir, "pairing_store.json")
    private val revocationIntent = File(storeDir, "save-revoke.pending")
    private val b64 = Base64.getEncoder()
    private val b64Dec = Base64.getDecoder()

    var phoneId: String
        private set
    var phoneName: String
        private set
    private var phoneKeyPair: X25519KeyPair
    private val pairedPcs = mutableMapOf<String, PairedPcRecord>()
    private var pcSaveEnabled = false
    private var browserSaveEnabled = false
    private val savePeerKeys = mutableSetOf<String>()

    internal data class SavePolicy(val pcEnabled: Boolean, val browserEnabled: Boolean, val peerKeys: Set<String>)

    init {
        if (!storeDir.exists()) storeDir.mkdirs()
        val encrypted = storeFile.exists()
        if (encrypted || legacyFile.exists()) {
            val bytes = if (encrypted) wrapper.unprotect(storeFile.readBytes()) else legacyFile.readBytes()
            val root = try {
                JSONObject(bytes.toString(Charsets.UTF_8))
            } finally {
                bytes.zeroize()
            }
            phoneId = root.getString("phone_id")
            phoneName = root.getString("phone_name")
            val priv = b64Dec.decode(root.getString("phone_priv"))
            phoneKeyPair = try { NoiseCrypto.x25519FromPrivateKey(priv) } finally { priv.zeroize() }
            val pcs = root.optJSONArray("pcs") ?: JSONArray()
            for (i in 0 until pcs.length()) {
                val obj = pcs.getJSONObject(i)
                val rec = PairedPcRecord(
                    pcId = obj.getString("pc_id"),
                    pcName = obj.getString("pc_name"),
                    pcPub = b64Dec.decode(obj.getString("pc_pub")),
                    pairedAtEpochSec = obj.getLong("paired_at"),
                    lastEndpoint = obj.optString("last_endpoint", "").ifEmpty { null }
                )
                pairedPcs[rec.pcId] = rec
            }
            pcSaveEnabled = encrypted && root.optBoolean("pc_save_enabled", false)
            browserSaveEnabled = encrypted && root.optBoolean("browser_save_enabled", false)
            val grants = if (encrypted) root.optJSONArray("save_peer_keys") ?: JSONArray() else JSONArray()
            val pairedKeys = pairedPcs.values.map { b64.encodeToString(it.pcPub) }.toSet()
            for (i in 0 until grants.length()) {
                val key = grants.optString(i, "")
                if (key in pairedKeys) savePeerKeys.add(key)
            }
            if (revocationIntent.exists()) {
                pcSaveEnabled = false
                browserSaveEnabled = false
                savePeerKeys.clear()
                runCatching {
                    persistLocked()
                    Files.deleteIfExists(revocationIntent.toPath())
                    syncStoreDirectory()
                }
            }
            if (!encrypted) persistLocked()
            Files.deleteIfExists(legacyFile.toPath())
        } else {
            phoneId = UUID.randomUUID().toString()
            phoneName = "${Build.MANUFACTURER ?: "Android"} ${Build.MODEL ?: "Phone"}".trim()
            phoneKeyPair = NoiseCrypto.generateX25519KeyPair()
            persistLocked()
        }
    }

    @Synchronized
    fun getPhoneKeyPair(): X25519KeyPair = phoneKeyPair

    @Synchronized
    fun listPairedPcs(): List<PairedPcRecord> = pairedPcs.values.toList()

    @Synchronized
    fun findByPublicKey(pcPub: ByteArray): PairedPcRecord? =
        pairedPcs.values.firstOrNull { it.pcPub.contentEquals(pcPub) }

    @Synchronized
    fun findById(pcId: String): PairedPcRecord? = pairedPcs[pcId]

    @Synchronized
    internal fun savePolicy(): SavePolicy = SavePolicy(pcSaveEnabled, browserSaveEnabled, savePeerKeys.toSet())

    /** The caller supplies the revocation action; both execute under vault writer authority. */
    internal fun updateSavePolicy(
        repository: VaultRepository, pcEnabled: Boolean, browserEnabled: Boolean,
        peerKeys: Set<String>, revoke: (SavePolicy, SavePolicy) -> Unit
    ) = repository.withWriterAuthority {
        synchronized(this) {
            if (revocationIntent.exists()) {
                val prior = savePolicy()
                pcSaveEnabled = false
                browserSaveEnabled = false
                savePeerKeys.clear()
                revoke(prior, savePolicy())
                persistLocked()
                Files.deleteIfExists(revocationIntent.toPath())
                syncStoreDirectory()
            }
            val before = savePolicy()
            val pairedKeys = pairedPcs.values.map { b64.encodeToString(it.pcPub) }.toSet()
            require(peerKeys.all { it in pairedKeys }) { "Save grant requires a paired key" }
            val enabling = (!before.pcEnabled && pcEnabled) || (!before.browserEnabled && browserEnabled) ||
                peerKeys.any { it !in before.peerKeys }
            check(!enabling || repository.isUnlocked()) { "Unlock the vault to enable password saving" }
            pcSaveEnabled = pcEnabled
            browserSaveEnabled = browserEnabled
            savePeerKeys.clear()
            savePeerKeys.addAll(peerKeys)
            val after = savePolicy()
            try {
                revoke(before, after)
                val intentResult = if (before != after) runCatching {
                    revocationIntent.outputStream().use { it.write(1); it.fd.sync() }
                    syncStoreDirectory()
                } else Result.success(Unit)
                if (enabling) intentResult.getOrThrow()
                persistLocked()
                if (before != after) {
                    runCatching {
                        Files.deleteIfExists(revocationIntent.toPath())
                        syncStoreDirectory()
                    }
                }
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.SavePolicyUpdated(pcSaveEnabled, browserSaveEnabled, savePeerKeys.size)
                }
            } catch (error: Exception) {
                // Failed grants must never become effective in this process.
                pcSaveEnabled = before.pcEnabled && pcEnabled
                browserSaveEnabled = before.browserEnabled && browserEnabled
                savePeerKeys.retainAll(before.peerKeys)
                throw error
            }
        }
    }

    @Synchronized
    fun savePairedPc(record: PairedPcRecord) {
        val previous = pairedPcs[record.pcId]
        require(previous == null || previous.pcPub.contentEquals(record.pcPub)) {
            "PC ID already belongs to another key. Remove it before pairing again."
        }
        pairedPcs[record.pcId] = record
        try {
            persistLocked()
            RuntimeTransitionBus.emitTo(transitionObserver) {
                RuntimeTransition.PairingTrustCommitted(accepted = true)
            }
        } catch (error: Exception) {
            if (previous == null) pairedPcs.remove(record.pcId) else pairedPcs[record.pcId] = previous
            throw error
        }
    }

    internal fun removePairedPc(repository: VaultRepository, pcId: String, revoke: (SavePolicy, SavePolicy) -> Unit): Boolean =
        repository.withWriterAuthority {
            synchronized(this) {
                val previous = pairedPcs[pcId] ?: return@synchronized false
                val key = b64.encodeToString(previous.pcPub)
                val before = savePolicy()
                updateSavePolicy(repository, before.pcEnabled, before.browserEnabled, before.peerKeys - key, revoke)
                pairedPcs.remove(pcId)
                try {
                    persistLocked()
                    RuntimeTransitionBus.emitTo(transitionObserver) {
                        RuntimeTransition.PairingUnpaired(removed = true)
                    }
                } catch (error: Exception) {
                    pairedPcs[pcId] = previous
                    throw error
                }
                true
            }
        }

    /**
     * Connects to the PC Helper endpoint from a scanned QR payload, completes `Noise_IK`
     * pairing exchange, and returns the 6-digit SAS for user verification before saving.
     */
    suspend fun initiatePairing(qr: PairingQrPayload): PendingPairingHandshake =
        withContext(Dispatchers.IO) {
            val notExpired = System.currentTimeMillis() / 1000L < qr.exp
            if (!notExpired) {
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.PairingInitiated(validToken = false, keyConflict = false, accepted = false)
                }
                throw IllegalArgumentException("Pairing QR code has expired")
            }
            val existing = findById(qr.pcId)
            val keyConflict = existing != null && !existing.pcPub.contentEquals(qr.pcPub)
            if (keyConflict) {
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.PairingInitiated(validToken = true, keyConflict = true, accepted = false)
                }
                throw IllegalArgumentException("PC ID already belongs to another key. Remove it before pairing again.")
            }
            var lastError: Exception? = null
            for (endpoint in qr.endpoints) {
                val address = parseEndpoint(endpoint) ?: continue
                val socket = Socket()
                var active: NoiseTransport? = null
                var handedOff = false
                try {
                    socket.connect(address, 3_000)
                    socket.soTimeout = 5_000
                    socket.tcpNoDelay = true
                    val transport = FramedStreamTransport(socket.getInputStream(), socket.getOutputStream(), socket)
                    transport.writeFrame(byteArrayOf(ProtocolFraming.DEMUX_PAIRING))
                    val handshake = NoiseSession.createPairingSession(
                        role = NoiseRole.INITIATOR, localStatic = getPhoneKeyPair(), remoteStaticPub = qr.pcPub
                    )
                    transport.writeFrame(handshake.writeMessage(ByteArray(0)))
                    handshake.readMessage(transport.readFrame())
                    val noise = handshake.intoTransport()
                    active = noise
                    val request = CborCodec.encodePairingRequest(PairingRequest(qr.token, phoneId, phoneName))
                    try {
                        transport.writeFrame(noise.encrypt(request))
                    } finally {
                        request.zeroize()
                    }
                    CborCodec.requirePairingReady(noise.decrypt(transport.readFrame()))
                    RuntimeTransitionBus.emitTo(transitionObserver) {
                        RuntimeTransition.PairingInitiated(validToken = true, keyConflict = false, accepted = true)
                    }
                    handedOff = true
                    return@withContext PendingPairingHandshake(qr, noise.sas, endpoint, socket, transport, noise)
                } catch (error: kotlinx.coroutines.CancellationException) {
                    throw error
                } catch (error: Exception) {
                    lastError = error
                } finally {
                    if (!handedOff) {
                        runCatching { socket.close() }
                        active?.zeroize()
                    }
                }
            }
            throw lastError ?: IllegalStateException("No reachable local endpoints in pairing QR")
        }

    suspend fun finishPairing(pending: PendingPairingHandshake, confirmed: Boolean) =
        withContext(Dispatchers.IO) {
            pending.use {
                val remaining = (pending.qrPayload.exp * 1000L - System.currentTimeMillis()).coerceAtMost(120_000L)
                require(remaining > 0) { "Pairing QR code has expired" }
                pending.socket.soTimeout = remaining.toInt()
                pending.transport.writeFrame(pending.noise.encrypt(CborCodec.encodePairingConfirmation(confirmed)))
                RuntimeTransitionBus.emitTo(transitionObserver) {
                    RuntimeTransition.PairingSasDecided(confirmed = confirmed)
                }
                if (confirmed) {
                    val result = CborCodec.decodePairingResponse(pending.noise.decrypt(pending.transport.readFrame()))
                    require(result.accepted) { result.error ?: "PC rejected pairing" }
                    savePairedPc(PairedPcRecord(
                        pending.qrPayload.pcId, pending.qrPayload.pcName, pending.qrPayload.pcPub,
                        System.currentTimeMillis() / 1000L, pending.endpointUsed
                    ))
                }
            }
        }

    private fun parseEndpoint(endpoint: String): InetSocketAddress? {
        val parsed = parseLocalEndpointFfi(endpoint) ?: return null
        val scopeId = parsed.scopeId
        val address = if (scopeId != null && scopeId != 0u) {
            Inet6Address.getByAddress(null, parsed.ipBytes, scopeId.toInt())
        } else {
            InetAddress.getByAddress(parsed.ipBytes)
        }
        return InetSocketAddress(address, parsed.port.toInt())
    }

    private fun persistLocked() {
        val pcsArr = JSONArray()
        for (rec in pairedPcs.values) {
            pcsArr.put(
                JSONObject().apply {
                    put("pc_id", rec.pcId)
                    put("pc_name", rec.pcName)
                    put("pc_pub", b64.encodeToString(rec.pcPub))
                    put("paired_at", rec.pairedAtEpochSec)
                    if (rec.lastEndpoint != null) {
                        put("last_endpoint", rec.lastEndpoint)
                    }
                }
            )
        }
        val root = JSONObject().apply {
            put("phone_id", phoneId)
            put("phone_name", phoneName)
            put("phone_priv", b64.encodeToString(phoneKeyPair.privateKey))
            put("pcs", pcsArr)
            put("pc_save_enabled", pcSaveEnabled)
            put("browser_save_enabled", browserSaveEnabled)
            put("save_peer_keys", JSONArray(savePeerKeys.sorted()))
        }
        val plaintext = root.toString().toByteArray(Charsets.UTF_8)
        val protected = try {
            wrapper.protect(plaintext)
        } finally {
            plaintext.zeroize()
        }
        val tmp = File.createTempFile(".pairing-", ".tmp", storeDir)
        try {
            tmp.outputStream().use {
                it.write(protected)
                it.fd.sync()
            }
            Files.move(tmp.toPath(), storeFile.toPath(), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            syncStoreDirectory()
        } finally {
            tmp.delete()
        }
    }

    private fun syncStoreDirectory() {
        if (!System.getProperty("os.name", "").orEmpty().startsWith("Windows", ignoreCase = true)) {
            FileChannel.open(storeDir.toPath(), StandardOpenOption.READ).use { it.force(true) }
        }
    }
}
