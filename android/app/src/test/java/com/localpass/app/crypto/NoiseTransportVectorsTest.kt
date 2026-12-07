package com.localpass.app.crypto

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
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
            remoteStaticPub = pcStatic.publicKey,
            ephemeralGenerator = ::phoneEphemeral
        )

        assertArrayEquals(vector.bytes("first_handshake_hex"), phone.writeMessage())
        assertArrayEquals(ByteArray(0), phone.readMessage(vector.bytes("second_handshake_hex")))
        verifyTransport(phone.intoTransport(), vector)
    }

    @Test
    fun phoneFillResponderMatchesRustTransport() {
        val vector = vectors.getJSONObject("kk_session")
        val phone = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey,
            ephemeralGenerator = ::phoneEphemeral
        )

        assertArrayEquals(ByteArray(0), phone.readMessage(vector.bytes("first_handshake_hex")))
        assertArrayEquals(vector.bytes("second_handshake_hex"), phone.writeMessage())
        verifyTransport(phone.intoTransport(), vector)
    }

    @Test
    fun phoneSaveResponderMatchesRustTransport() {
        val vector = vectors.getJSONObject("kk_save")
        val phone = NoiseSession.createSaveSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey,
            ephemeralGenerator = ::phoneEphemeral
        )

        assertArrayEquals(ByteArray(0), phone.readMessage(vector.bytes("first_handshake_hex")))
        assertArrayEquals(vector.bytes("second_handshake_hex"), phone.writeMessage())
        verifyTransport(phone.intoTransport(), vector)
    }

    private fun phoneEphemeral(): X25519KeyPair =
        NoiseCrypto.x25519FromPrivateKey(vectors.bytes("phone_ephemeral_hex"))

    private fun verifyTransport(phone: NoiseTransport, vector: JSONObject) {
        try {
            val outgoing = vector.getJSONArray("phone_to_pc")
            val incoming = vector.getJSONArray("pc_to_phone")
            verifyFrames(outgoing) { frame ->
                assertArrayEquals(frame.bytes("ciphertext_hex"), phone.encrypt(frame.bytes("payload_hex")))
            }
            verifyFrames(incoming) { frame ->
                assertArrayEquals(frame.bytes("payload_hex"), phone.decrypt(frame.bytes("ciphertext_hex")))
            }
        } finally {
            phone.zeroize()
        }
    }

    private fun verifyFrames(frames: JSONArray, verify: (JSONObject) -> Unit) {
        for (index in 0 until frames.length()) verify(frames.getJSONObject(index))
    }

    private fun JSONObject.bytes(key: String): ByteArray =
        getString(key).chunked(2).map { it.toInt(16).toByte() }.toByteArray()
}
