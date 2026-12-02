package com.localpass.app.vault

import android.os.Build
import com.localpass.app.crypto.PairingKeyWrapper
import com.localpass.app.crypto.zeroize
import com.localpass.app.crypto.NoiseCrypto
import com.localpass.app.crypto.NoiseRole
import com.localpass.app.crypto.NoiseSession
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
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.net.InetSocketAddress
import java.net.Socket
import java.util.Base64
import java.util.UUID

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

data class PendingPairingHandshake(
    val qrPayload: PairingQrPayload,
    val sas: String,
    val endpointUsed: String
)

/**
 * Persists the Phone's identity (UUID, display name, X25519 static keypair)
 * and paired PC public keys inside app-private storage (excluded from backups).
 */
class PairingStore(private val storeDir: File, private val wrapper: PairingKeyWrapper) {
    private val storeFile = File(storeDir, "pairing_store.enc")
    private val legacyFile = File(storeDir, "pairing_store.json")
    private val b64 = Base64.getEncoder()
    private val b64Dec = Base64.getDecoder()

    var phoneId: String
        private set
    var phoneName: String
        private set
    private var phoneKeyPair: X25519KeyPair
    private val pairedPcs = mutableMapOf<String, PairedPcRecord>()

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
    fun savePairedPc(record: PairedPcRecord) {
        pairedPcs[record.pcId] = record
        persistLocked()
    }

    @Synchronized
    fun removePairedPc(pcId: String): Boolean {
        val removed = pairedPcs.remove(pcId) != null
        if (removed) persistLocked()
        return removed
    }

    /**
     * Connects to the PC Helper endpoint from a scanned QR payload, completes `Noise_IK`
     * pairing exchange, and returns the 6-digit SAS for user verification before saving.
     */
    suspend fun initiatePairing(qr: PairingQrPayload): PendingPairingHandshake =
        withContext(Dispatchers.IO) {
            val nowSec = System.currentTimeMillis() / 1000L
            require(nowSec <= qr.exp) { "Pairing QR code has expired" }

            var lastError: Exception? = null
            for (endpoint in qr.endpoints) {
                val hostPort = parseHostPort(endpoint) ?: continue
                try {
                    Socket().use { socket ->
                        socket.connect(InetSocketAddress(hostPort.first, hostPort.second), 5000)
                        socket.soTimeout = 10_000
                        socket.tcpNoDelay = true
                        val transport = FramedStreamTransport(
                            socket.getInputStream(),
                            socket.getOutputStream(),
                            socket
                        )

                        // Send 1-byte pairing session demux
                        transport.writeFrame(byteArrayOf(ProtocolFraming.DEMUX_PAIRING))

                        val noise = NoiseSession.createPairingSession(
                            role = NoiseRole.INITIATOR,
                            localStatic = getPhoneKeyPair(),
                            remoteStaticPub = qr.pcPub
                        )

                        // IK msg 1: -> e, es, s, ss (empty payload or pair_req)
                        val msg1 = noise.writeMessage(ByteArray(0))
                        transport.writeFrame(msg1)

                        // IK msg 2: <- e, ee, se
                        val msg2 = transport.readFrame()
                        noise.readMessage(msg2)

                        val session = noise.intoTransport()
                        try {
                            val reqBytes = CborCodec.encodePairingRequest(
                                PairingRequest(
                                    token = qr.token,
                                    phoneId = phoneId,
                                    phoneName = phoneName
                                )
                            )
                            transport.writeFrame(session.encrypt(reqBytes))

                            val resCipher = transport.readFrame()
                            val resBytes = session.decrypt(resCipher)
                            val response = CborCodec.decodePairingResponse(resBytes)
                            require(response.accepted) {
                                response.error ?: "PC rejected pairing request"
                            }

                            return@withContext PendingPairingHandshake(
                                qrPayload = qr,
                                sas = session.sas,
                                endpointUsed = endpoint
                            )
                        } finally {
                            session.zeroize()
                        }
                    }
                } catch (e: Exception) {
                    lastError = e
                }
            }
            throw (lastError ?: IllegalStateException("No reachable endpoints in QR payload"))
        }

    private fun parseHostPort(endpoint: String): Pair<String, Int>? {
        val lastColon = endpoint.lastIndexOf(':')
        if (lastColon <= 0 || lastColon == endpoint.length - 1) return null
        val host = endpoint.substring(0, lastColon).removePrefix("[").removeSuffix("]")
        val port = endpoint.substring(lastColon + 1).toIntOrNull() ?: return null
        if (port !in 1..65535) return null
        return host to port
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
        } finally {
            tmp.delete()
        }
    }
}
