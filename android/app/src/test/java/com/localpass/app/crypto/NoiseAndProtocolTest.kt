package com.localpass.app.crypto

import com.localpass.app.protocol.CborCodec
import com.localpass.app.protocol.CredentialPayload
import com.localpass.app.protocol.FillAction
import com.localpass.app.protocol.FillRequest
import com.localpass.app.protocol.FillResponse
import com.localpass.app.protocol.FillStatus
import com.localpass.app.protocol.PairingRequest
import com.localpass.app.protocol.PairingResponse
import com.localpass.app.transport.BleChunkCodec
import com.localpass.app.transport.BleFrameReassembler
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class NoiseAndProtocolTest {

    @Test
    fun saveHandshakeUsesSeparatePrologue() {
        val pc = NoiseCrypto.generateX25519KeyPair()
        val phone = NoiseCrypto.generateX25519KeyPair()
        val initiator = NoiseSession.createSaveSession(NoiseRole.INITIATOR, pc, phone.publicKey)
        val saveResponder = NoiseSession.createSaveSession(NoiseRole.RESPONDER, phone, pc.publicKey)
        val fillResponder = NoiseSession.createAuthenticatedSession(NoiseRole.RESPONDER, phone, pc.publicKey)
        val first = initiator.writeMessage()
        assertTrue(runCatching { fillResponder.readMessage(first) }.isFailure)
        saveResponder.readMessage(first)
        initiator.readMessage(saveResponder.writeMessage())
        val sent = initiator.intoTransport()
        val received = saveResponder.intoTransport()
        assertArrayEquals(byteArrayOf(1, 2), received.decrypt(sent.encrypt(byteArrayOf(1, 2))))
        sent.zeroize()
        received.zeroize()
    }

    @Test
    fun noiseIkPairingHandshakeAndSasMatch() {
        val phoneStatic = NoiseCrypto.generateX25519KeyPair()
        val pcStatic = NoiseCrypto.generateX25519KeyPair()

        val initiator = NoiseSession.createPairingSession(
            role = NoiseRole.INITIATOR,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey
        )
        val responder = NoiseSession.createPairingSession(
            role = NoiseRole.RESPONDER,
            localStatic = pcStatic
        )

        val msg1 = initiator.writeMessage(ByteArray(0))
        val p1 = responder.readMessage(msg1)
        assertEquals(0, p1.size)

        val msg2 = responder.writeMessage(ByteArray(0))
        val p2 = initiator.readMessage(msg2)
        assertEquals(0, p2.size)

        assertTrue(initiator.isHandshakeFinished)
        assertTrue(responder.isHandshakeFinished)

        val phoneTransport = initiator.intoTransport()
        val pcTransport = responder.intoTransport()

        assertArrayEquals(phoneTransport.handshakeHash, pcTransport.handshakeHash)
        assertEquals(phoneTransport.sas, pcTransport.sas)
        assertEquals(6, phoneTransport.sas.length)
        assertArrayEquals(phoneStatic.publicKey, pcTransport.remoteStaticPublicKey)

        val pairReq = CborCodec.encodePairingRequest(
            PairingRequest(
                token = ByteArray(16) { 0x55 },
                phoneId = "11111111-2222-4333-8444-555555555555",
                phoneName = "Pixel 9"
            )
        )
        val decodedReq = CborCodec.decodePairingRequest(pcTransport.decrypt(phoneTransport.encrypt(pairReq)))
        assertEquals("Pixel 9", decodedReq.phoneName)

        val pairRes = CborCodec.encodePairingResponse(PairingResponse(accepted = true))
        val decodedRes = CborCodec.decodePairingResponse(phoneTransport.decrypt(pcTransport.encrypt(pairRes)))
        assertTrue(decodedRes.accepted)
    }

    @Test
    fun noiseKkSessionRejectsUnknownStaticKey() {
        val pcStatic = NoiseCrypto.generateX25519KeyPair()
        val phoneStatic = NoiseCrypto.generateX25519KeyPair()
        val attackerStatic = NoiseCrypto.generateX25519KeyPair()

        val pcInit = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.INITIATOR,
            localStatic = pcStatic,
            remoteStaticPub = phoneStatic.publicKey
        )
        val phoneResp = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = pcStatic.publicKey
        )
        val wrongResp = NoiseSession.createAuthenticatedSession(
            role = NoiseRole.RESPONDER,
            localStatic = phoneStatic,
            remoteStaticPub = attackerStatic.publicKey
        )

        val m1 = pcInit.writeMessage(ByteArray(0))

        // Wrong peer static key MUST fail AEAD tag on msg1
        var rejectedWrongKey = false
        try {
            wrongResp.readMessage(m1)
        } catch (_: Exception) {
            rejectedWrongKey = true
        }
        assertTrue(rejectedWrongKey)

        phoneResp.readMessage(m1)
        val m2 = phoneResp.writeMessage(ByteArray(0))
        pcInit.readMessage(m2)

        val pcSess = pcInit.intoTransport()
        val phoneSess = phoneResp.intoTransport()
        assertEquals(pcSess.sas, phoneSess.sas)

        val fillReq = FillRequest(
            requestId = ByteArray(16) { 0xAA.toByte() },
            timestampMs = 1_700_000_000_000L,
            timeoutMs = 30_000L,
            origin = "https://github.com",
            topLevelOrigin = "https://github.com",
            action = FillAction.LOGIN
        )
        val decodedFillReq = CborCodec.decodeFillRequest(
            phoneSess.decrypt(pcSess.encrypt(CborCodec.encodeFillRequest(fillReq)))
        )
        assertEquals(fillReq, decodedFillReq)

        val fillRes = FillResponse(
            requestId = fillReq.requestId,
            status = FillStatus.APPROVED,
            credential = CredentialPayload(username = "octocat", secret = "pw", maxUseTtlMs = 5000L)
        )
        val decodedFillRes = CborCodec.decodeFillResponse(
            pcSess.decrypt(phoneSess.encrypt(CborCodec.encodeFillResponse(fillRes)))
        )
        assertEquals(fillRes, decodedFillRes)
    }

    @Test
    fun bleChunkingAndReassemblyAtMultipleMtus() {
        val payload = ByteArray(500) { i -> (i and 0xFF).toByte() }
        for (mtu in listOf(20, 185, 512)) {
            val chunks = BleChunkCodec.chunkFramePayload(payload, mtu)
            for (c in chunks) {
                assertTrue(c.size <= mtu)
            }
            val reassembler = BleFrameReassembler()
            var output: ByteArray? = null
            for (c in chunks) {
                output = reassembler.feedChunk(c)
            }
            assertArrayEquals(payload, output)
        }
    }
}
