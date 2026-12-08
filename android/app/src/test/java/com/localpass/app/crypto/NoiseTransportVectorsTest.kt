package com.localpass.app.crypto

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.io.File

class NoiseTransportVectorsTest {
    private val vectors = JSONObject(
        listOf(
            File("../../spec/noise-transport-vectors.json"),
            File("../spec/noise-transport-vectors.json"),
            File("spec/noise-transport-vectors.json")
        ).first { it.isFile }.readText()
    )

    private val phoneStatic = NoiseCrypto.x25519FromPrivateKey(vectors.bytes("phone_static_hex"))
    private val pcStatic = NoiseCrypto.x25519FromPrivateKey(vectors.bytes("pc_static_hex"))

    @Test
    fun phonePairingInitiatorMatchesRustTransport() {
        val vector = vectors.getJSONObject("ik_pair")
        val phone = NoiseSession.createPairingSession(
            role = NoiseRole.INITIATOR,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey
        )
        val pc = NoiseSession.createPairingSession(
            role = NoiseRole.RESPONDER,
            localStatic = pcStatic
        )

        val m1 = phone.writeMessage()
        assertArrayEquals(ByteArray(0), pc.readMessage(m1))
        val m2 = pc.writeMessage()
        assertArrayEquals(ByteArray(0), phone.readMessage(m2))
        verifyBidirectionalTransport(phone.intoTransport(), pc.intoTransport(), vector)
    }

    @Test
    fun phoneFillResponderMatchesRustTransport() {
        val vector = vectors.getJSONObject("kk_session")
        val pc = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.INITIATOR,
            localStatic = pcStatic,
            remoteStaticPub = phoneStatic.publicKey
        )
        val phone = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey
        )

        val m1 = pc.writeMessage()
        assertArrayEquals(ByteArray(0), phone.readMessage(m1))
        val m2 = phone.writeMessage()
        assertArrayEquals(ByteArray(0), pc.readMessage(m2))
        verifyBidirectionalTransport(phone.intoTransport(), pc.intoTransport(), vector)
    }

    @Test
    fun phoneSaveResponderMatchesRustTransport() {
        val vector = vectors.getJSONObject("kk_save")
        val pc = NoiseSession.createSaveSession(
            role = NoiseRole.INITIATOR,
            localStatic = pcStatic,
            remoteStaticPub = phoneStatic.publicKey
        )
        val phone = NoiseSession.createSaveSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey
        )

        val m1 = pc.writeMessage()
        assertArrayEquals(ByteArray(0), phone.readMessage(m1))
        val m2 = phone.writeMessage()
        assertArrayEquals(ByteArray(0), pc.readMessage(m2))
        verifyBidirectionalTransport(phone.intoTransport(), pc.intoTransport(), vector)
    }

    private fun verifyBidirectionalTransport(
        phone: NoiseTransport,
        pc: NoiseTransport,
        vector: JSONObject
    ) {
        try {
            assertEquals(pc.sas, phone.sas)
            assertArrayEquals(pc.handshakeHash, phone.handshakeHash)
            val outgoing = vector.getJSONArray("phone_to_pc")
            val incoming = vector.getJSONArray("pc_to_phone")
            verifyFrames(outgoing) { frame ->
                val plain = frame.bytes("payload_hex")
                assertArrayEquals(plain, pc.decrypt(phone.encrypt(plain)))
            }
            verifyFrames(incoming) { frame ->
                val plain = frame.bytes("payload_hex")
                assertArrayEquals(plain, phone.decrypt(pc.encrypt(plain)))
            }
        } finally {
            phone.zeroize()
            pc.zeroize()
        }
    }

    private fun verifyFrames(frames: JSONArray, verify: (JSONObject) -> Unit) {
        for (index in 0 until frames.length()) verify(frames.getJSONObject(index))
    }

    private fun JSONObject.bytes(key: String): ByteArray =
        getString(key).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
