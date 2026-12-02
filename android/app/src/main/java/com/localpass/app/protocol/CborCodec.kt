package com.localpass.app.protocol

import co.nstant.`in`.cbor.CborDecoder
import co.nstant.`in`.cbor.CborEncoder
import co.nstant.`in`.cbor.model.ByteString
import co.nstant.`in`.cbor.model.DataItem
import co.nstant.`in`.cbor.model.Map as CborMap
import co.nstant.`in`.cbor.model.SimpleValue
import co.nstant.`in`.cbor.model.SimpleValueType
import co.nstant.`in`.cbor.model.UnicodeString
import co.nstant.`in`.cbor.model.UnsignedInteger
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.util.Base64

data class PairingQrPayload(
    val version: Int,
    val pcId: String,
    val pcName: String,
    val pcPub: ByteArray,
    val token: ByteArray,
    val endpoints: List<String>,
    val exp: Long
) {
    init {
        require(version == 1) { "Unsupported QR version: $version" }
        require(pcId.isNotBlank()) { "pc_id must not be blank" }
        require(pcName.length in 1..64) { "pc_name must be 1..64 chars" }
        require(pcPub.size == 32) { "pc_pub must be 32 bytes" }
        require(token.size == 16) { "token must be 16 bytes" }
        require(endpoints.isNotEmpty()) { "endpoints must not be empty" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PairingQrPayload) return false
        return version == other.version &&
            pcId == other.pcId &&
            pcName == other.pcName &&
            pcPub.contentEquals(other.pcPub) &&
            token.contentEquals(other.token) &&
            endpoints == other.endpoints &&
            exp == other.exp
    }

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + pcId.hashCode()
        result = 31 * result + pcName.hashCode()
        result = 31 * result + pcPub.contentHashCode()
        result = 31 * result + token.contentHashCode()
        result = 31 * result + endpoints.hashCode()
        result = 31 * result + exp.hashCode()
        return result
    }
}

enum class FillAction(val wireName: String) {
    LOGIN("login"),
    TOTP("totp");

    companion object {
        fun fromWire(value: String): FillAction =
            entries.firstOrNull { it.wireName == value }
                ?: throw IllegalArgumentException("Unknown FillAction: '$value'")
    }
}

enum class FillStatus(val wireName: String) {
    APPROVED("APPROVED"),
    DENIED("DENIED"),
    NOT_FOUND("NOT_FOUND"),
    ORIGIN_MISMATCH("ORIGIN_MISMATCH"),
    EXPIRED("EXPIRED");

    companion object {
        fun fromWire(value: String): FillStatus =
            entries.firstOrNull { it.wireName == value }
                ?: throw IllegalArgumentException("Unknown FillStatus: '$value'")
    }
}

data class PairingRequest(
    val token: ByteArray,
    val phoneId: String,
    val phoneName: String
) {
    init {
        require(token.size == 16) { "Pairing token must be 16 bytes" }
        require(phoneId.isNotBlank()) { "phone_id must not be blank" }
        require(phoneName.isNotBlank()) { "phone_name must not be blank" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is PairingRequest) return false
        return token.contentEquals(other.token) &&
            phoneId == other.phoneId &&
            phoneName == other.phoneName
    }

    override fun hashCode(): Int {
        var result = token.contentHashCode()
        result = 31 * result + phoneId.hashCode()
        result = 31 * result + phoneName.hashCode()
        return result
    }
}

data class PairingResponse(
    val accepted: Boolean,
    val error: String? = null
)

data class FillRequest(
    val requestId: ByteArray,
    val timestampMs: Long,
    val timeoutMs: Long,
    val origin: String,
    val topLevelOrigin: String,
    val action: FillAction
) {
    init {
        require(requestId.size == 16) { "request_id must be 16 bytes" }
        require(timestampMs >= 0L) { "timestamp_ms must be non-negative" }
        require(timeoutMs >= 0L) { "timeout_ms must be non-negative" }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FillRequest) return false
        return requestId.contentEquals(other.requestId) &&
            timestampMs == other.timestampMs &&
            timeoutMs == other.timeoutMs &&
            origin == other.origin &&
            topLevelOrigin == other.topLevelOrigin &&
            action == other.action
    }

    override fun hashCode(): Int {
        var result = requestId.contentHashCode()
        result = 31 * result + timestampMs.hashCode()
        result = 31 * result + timeoutMs.hashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + topLevelOrigin.hashCode()
        result = 31 * result + action.hashCode()
        return result
    }
}

data class CredentialPayload(
    val username: String,
    val secret: String,
    val maxUseTtlMs: Long = DEFAULT_MAX_USE_TTL_MS
) {
    init {
        require(maxUseTtlMs in 1..MAX_ALLOWED_TTL_MS) {
            "max_use_ttl_ms must be in 1..$MAX_ALLOWED_TTL_MS (got $maxUseTtlMs)"
        }
    }

    companion object {
        const val DEFAULT_MAX_USE_TTL_MS = 5000L
        const val MAX_ALLOWED_TTL_MS = 5000L
    }
}

data class FillResponse(
    val requestId: ByteArray,
    val status: FillStatus,
    val credential: CredentialPayload? = null,
    val error: String? = null
) {
    init {
        require(requestId.size == 16) { "request_id must be 16 bytes" }
        if (status == FillStatus.APPROVED) {
            require(credential != null) { "APPROVED FillResponse must include credential" }
        } else {
            require(credential == null) { "Non-APPROVED FillResponse must NOT include credential" }
        }
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is FillResponse) return false
        return requestId.contentEquals(other.requestId) &&
            status == other.status &&
            credential == other.credential &&
            error == other.error
    }

    override fun hashCode(): Int {
        var result = requestId.contentHashCode()
        result = 31 * result + status.hashCode()
        result = 31 * result + (credential?.hashCode() ?: 0)
        result = 31 * result + (error?.hashCode() ?: 0)
        return result
    }
}

/**
 * CBOR wire codec (using exact text-string keys per spec/protocol.md Section 3)
 * and Pairing QR JSON parser/serializer (Section 2).
 */
object CborCodec {
    private val b64UrlDecoder = Base64.getUrlDecoder()
    private val b64UrlEncoder = Base64.getUrlEncoder().withoutPadding()

    fun parsePairingQr(jsonStr: String): PairingQrPayload {
        val obj = JSONObject(jsonStr)
        val version = obj.getInt("v")
        val pcId = obj.getString("pc_id")
        val pcName = obj.getString("pc_name")
        val pcPubStr = obj.getString("pc_pub")
        val tokenStr = obj.getString("token")
        require(!pcPubStr.contains('=') && !tokenStr.contains('=')) {
            "Base64url fields in QR must not contain padding"
        }
        val pcPub = b64UrlDecoder.decode(pcPubStr)
        val token = b64UrlDecoder.decode(tokenStr)
        val epJson = obj.getJSONArray("endpoints")
        val endpoints = List(epJson.length()) { i -> epJson.getString(i) }
        val exp = obj.getLong("exp")
        return PairingQrPayload(
            version = version,
            pcId = pcId,
            pcName = pcName,
            pcPub = pcPub,
            token = token,
            endpoints = endpoints,
            exp = exp
        )
    }

    fun encodePairingQr(payload: PairingQrPayload): String {
        val obj = JSONObject().apply {
            put("v", payload.version)
            put("pc_id", payload.pcId)
            put("pc_name", payload.pcName)
            put("pc_pub", b64UrlEncoder.encodeToString(payload.pcPub))
            put("token", b64UrlEncoder.encodeToString(payload.token))
            put("endpoints", JSONArray(payload.endpoints))
            put("exp", payload.exp)
        }
        return obj.toString()
    }

    fun encodePairingRequest(req: PairingRequest): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString("pair_req"))
            put(UnicodeString("token"), ByteString(req.token))
            put(UnicodeString("phone_id"), UnicodeString(req.phoneId))
            put(UnicodeString("phone_name"), UnicodeString(req.phoneName))
        }
        return encodeMap(map)
    }

    fun decodePairingRequest(bytes: ByteArray): PairingRequest {
        val map = decodeMap(bytes)
        require(map.requireText("type") == "pair_req") { "Expected type='pair_req'" }
        return PairingRequest(
            token = map.requireBytes("token"),
            phoneId = map.requireText("phone_id"),
            phoneName = map.requireText("phone_name")
        )
    }

    fun requirePairingReady(bytes: ByteArray) {
        val map = decodeMap(bytes)
        when (map.requireText("type")) {
            "pair_ready" -> return
            "pair_res" -> error(map.optionalText("error") ?: "PC did not accept the pairing request")
            else -> error("Expected type='pair_ready'")
        }
    }

    fun encodePairingConfirmation(confirmed: Boolean): ByteArray = encodeMap(CborMap().apply {
        put(UnicodeString("type"), UnicodeString("pair_confirm"))
        put(UnicodeString("confirmed"), if (confirmed) SimpleValue.TRUE else SimpleValue.FALSE)
    })

    fun encodePairingResponse(res: PairingResponse): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString("pair_res"))
            put(
                UnicodeString("accepted"),
                if (res.accepted) SimpleValue.TRUE else SimpleValue.FALSE
            )
            if (res.error != null) {
                put(UnicodeString("error"), UnicodeString(res.error))
            }
        }
        return encodeMap(map)
    }

    fun decodePairingResponse(bytes: ByteArray): PairingResponse {
        val map = decodeMap(bytes)
        require(map.requireText("type") == "pair_res") { "Expected type='pair_res'" }
        return PairingResponse(
            accepted = map.requireBool("accepted"),
            error = map.optionalText("error")
        )
    }

    fun encodeFillRequest(req: FillRequest): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString("fill_req"))
            put(UnicodeString("request_id"), ByteString(req.requestId))
            put(UnicodeString("timestamp_ms"), UnsignedInteger(req.timestampMs))
            put(UnicodeString("timeout_ms"), UnsignedInteger(req.timeoutMs))
            put(UnicodeString("origin"), UnicodeString(req.origin))
            put(UnicodeString("top_level_origin"), UnicodeString(req.topLevelOrigin))
            put(UnicodeString("action"), UnicodeString(req.action.wireName))
        }
        return encodeMap(map)
    }

    fun decodeFillRequest(bytes: ByteArray): FillRequest {
        val map = decodeMap(bytes)
        require(map.requireText("type") == "fill_req") { "Expected type='fill_req'" }
        return FillRequest(
            requestId = map.requireBytes("request_id"),
            timestampMs = map.requireUInt("timestamp_ms"),
            timeoutMs = map.requireUInt("timeout_ms"),
            origin = map.requireText("origin"),
            topLevelOrigin = map.requireText("top_level_origin"),
            action = FillAction.fromWire(map.requireText("action"))
        )
    }

    fun encodeFillResponse(res: FillResponse): ByteArray {
        val map = CborMap().apply {
            put(UnicodeString("type"), UnicodeString("fill_res"))
            put(UnicodeString("request_id"), ByteString(res.requestId))
            put(UnicodeString("status"), UnicodeString(res.status.wireName))
            if (res.credential != null) {
                val credMap = CborMap().apply {
                    put(UnicodeString("username"), UnicodeString(res.credential.username))
                    put(UnicodeString("secret"), UnicodeString(res.credential.secret))
                    put(
                        UnicodeString("max_use_ttl_ms"),
                        UnsignedInteger(res.credential.maxUseTtlMs)
                    )
                }
                put(UnicodeString("credential"), credMap)
            }
            if (res.error != null) {
                put(UnicodeString("error"), UnicodeString(res.error))
            }
        }
        return encodeMap(map)
    }

    fun decodeFillResponse(bytes: ByteArray): FillResponse {
        val map = decodeMap(bytes)
        require(map.requireText("type") == "fill_res") { "Expected type='fill_res'" }
        val status = FillStatus.fromWire(map.requireText("status"))
        val credItem = map.get(UnicodeString("credential"))
        val credential = if (credItem != null &&
            !(credItem is SimpleValue && credItem.simpleValueType == SimpleValueType.NULL)
        ) {
            val cm = credItem as? CborMap
                ?: throw IllegalArgumentException("'credential' must be a CBOR map")
            CredentialPayload(
                username = cm.requireText("username"),
                secret = cm.requireText("secret"),
                maxUseTtlMs = cm.requireUInt("max_use_ttl_ms")
            )
        } else {
            null
        }
        return FillResponse(
            requestId = map.requireBytes("request_id"),
            status = status,
            credential = credential,
            error = map.optionalText("error")
        )
    }

    private fun encodeMap(map: CborMap): ByteArray {
        val baos = ByteArrayOutputStream()
        CborEncoder(baos).nonCanonical().encode(listOf<DataItem>(map))
        return baos.toByteArray()
    }

    private fun decodeMap(bytes: ByteArray): CborMap {
        val items = CborDecoder.decode(bytes)
        require(items.size == 1 && items[0] is CborMap) { "Expected top-level CBOR map" }
        return items[0] as CborMap
    }

    private fun CborMap.requireText(key: String): String =
        (get(UnicodeString(key)) as? UnicodeString)?.string
            ?: throw IllegalArgumentException("Missing or non-text CBOR key '$key'")

    private fun CborMap.optionalText(key: String): String? {
        val v = get(UnicodeString(key)) ?: return null
        if (v is SimpleValue && v.simpleValueType == SimpleValueType.NULL) return null
        return (v as? UnicodeString)?.string
            ?: throw IllegalArgumentException("Expected text CBOR key '$key'")
    }

    private fun CborMap.requireBytes(key: String): ByteArray =
        (get(UnicodeString(key)) as? ByteString)?.bytes
            ?: throw IllegalArgumentException("Missing or non-bytes CBOR key '$key'")

    private fun CborMap.requireUInt(key: String): Long =
        (get(UnicodeString(key)) as? UnsignedInteger)?.value?.toLong()
            ?: throw IllegalArgumentException("Missing or non-uint CBOR key '$key'")

    private fun CborMap.requireBool(key: String): Boolean {
        val v = get(UnicodeString(key)) as? SimpleValue
            ?: throw IllegalArgumentException("Missing or non-bool CBOR key '$key'")
        return when (v.simpleValueType) {
            SimpleValueType.TRUE -> true
            SimpleValueType.FALSE -> false
            else -> throw IllegalArgumentException("Non-boolean SimpleValue for '$key'")
        }
    }
}
