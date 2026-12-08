package com.localpass.app.protocol

import uniffi.localpass_core_ffi.FfiCredentialPayload
import uniffi.localpass_core_ffi.FfiFillAction
import uniffi.localpass_core_ffi.FfiFillRequest
import uniffi.localpass_core_ffi.FfiFillResponse
import uniffi.localpass_core_ffi.FfiFillStatus
import uniffi.localpass_core_ffi.FfiPairingQrPayload
import uniffi.localpass_core_ffi.FfiPairingRequest
import uniffi.localpass_core_ffi.FfiPairingResponse
import uniffi.localpass_core_ffi.MobileFfiException
import uniffi.localpass_core_ffi.decodeFillRequest as ffiDecodeFillRequest
import uniffi.localpass_core_ffi.decodeFillResponse as ffiDecodeFillResponse
import uniffi.localpass_core_ffi.decodePairingRequest as ffiDecodePairingRequest
import uniffi.localpass_core_ffi.decodePairingResponse as ffiDecodePairingResponse
import uniffi.localpass_core_ffi.encodeFillRequest as ffiEncodeFillRequest
import uniffi.localpass_core_ffi.encodeFillResponse as ffiEncodeFillResponse
import uniffi.localpass_core_ffi.encodePairingConfirmation as ffiEncodePairingConfirmation
import uniffi.localpass_core_ffi.encodePairingQr as ffiEncodePairingQr
import uniffi.localpass_core_ffi.encodePairingRequest as ffiEncodePairingRequest
import uniffi.localpass_core_ffi.encodePairingResponse as ffiEncodePairingResponse
import uniffi.localpass_core_ffi.parsePairingQr as ffiParsePairingQr
import uniffi.localpass_core_ffi.requirePairingReady as ffiRequirePairingReady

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
        require(exp >= 0L) { "exp must be non-negative" }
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

    internal fun toFfi(): FfiFillAction = when (this) {
        LOGIN -> FfiFillAction.LOGIN
        TOTP -> FfiFillAction.TOTP
    }

    companion object {
        fun fromWire(value: String): FillAction =
            entries.firstOrNull { it.wireName == value }
                ?: throw IllegalArgumentException("Unknown FillAction: '$value'")

        internal fun fromFfi(action: FfiFillAction): FillAction = when (action) {
            FfiFillAction.LOGIN -> LOGIN
            FfiFillAction.TOTP -> TOTP
        }
    }
}

enum class FillStatus(val wireName: String) {
    APPROVED("APPROVED"),
    DENIED("DENIED"),
    NOT_FOUND("NOT_FOUND"),
    ORIGIN_MISMATCH("ORIGIN_MISMATCH"),
    EXPIRED("EXPIRED");

    internal fun toFfi(): FfiFillStatus = when (this) {
        APPROVED -> FfiFillStatus.APPROVED
        DENIED -> FfiFillStatus.DENIED
        NOT_FOUND -> FfiFillStatus.NOT_FOUND
        ORIGIN_MISMATCH -> FfiFillStatus.ORIGIN_MISMATCH
        EXPIRED -> FfiFillStatus.EXPIRED
    }

    companion object {
        fun fromWire(value: String): FillStatus =
            entries.firstOrNull { it.wireName == value }
                ?: throw IllegalArgumentException("Unknown FillStatus: '$value'")

        internal fun fromFfi(status: FfiFillStatus): FillStatus = when (status) {
            FfiFillStatus.APPROVED -> APPROVED
            FfiFillStatus.DENIED -> DENIED
            FfiFillStatus.NOT_FOUND -> NOT_FOUND
            FfiFillStatus.ORIGIN_MISMATCH -> ORIGIN_MISMATCH
            FfiFillStatus.EXPIRED -> EXPIRED
        }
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
        require(timeoutMs in 0L..UInt.MAX_VALUE.toLong()) { "timeout_ms out of range" }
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
 * Hardened CBOR wire codec and Pairing QR JSON parser/serializer backed by Rust `localpass-core`.
 */
object CborCodec {
    private inline fun <T> mapArgs(block: () -> T): T = try {
        block()
    } catch (error: MobileFfiException) {
        throw IllegalArgumentException(error.message ?: "Wire codec error", error)
    }

    fun parsePairingQr(jsonStr: String): PairingQrPayload = mapArgs {
        val parsed = ffiParsePairingQr(jsonStr)
        PairingQrPayload(
            version = parsed.version.toInt(),
            pcId = parsed.pcId,
            pcName = parsed.pcName,
            pcPub = parsed.pcPub,
            token = parsed.token,
            endpoints = parsed.endpoints,
            exp = parsed.exp.toLong()
        )
    }

    fun encodePairingQr(payload: PairingQrPayload): String = mapArgs {
        ffiEncodePairingQr(
            FfiPairingQrPayload(
                version = payload.version.toUByte(),
                pcId = payload.pcId,
                pcName = payload.pcName,
                pcPub = payload.pcPub,
                token = payload.token,
                endpoints = payload.endpoints,
                exp = payload.exp.toULong()
            )
        )
    }

    fun encodePairingRequest(req: PairingRequest): ByteArray = mapArgs {
        ffiEncodePairingRequest(FfiPairingRequest(req.token, req.phoneId, req.phoneName))
    }

    fun decodePairingRequest(bytes: ByteArray): PairingRequest = mapArgs {
        val decoded = ffiDecodePairingRequest(bytes)
        PairingRequest(decoded.token, decoded.phoneId, decoded.phoneName)
    }

    fun requirePairingReady(bytes: ByteArray) {
        try {
            ffiRequirePairingReady(bytes)
        } catch (error: MobileFfiException.InvalidState) {
            error(error.message ?: "PC did not accept the pairing request")
        } catch (error: MobileFfiException) {
            error(error.message ?: "Expected type='pair_ready'")
        }
    }

    fun encodePairingConfirmation(confirmed: Boolean): ByteArray = mapArgs {
        ffiEncodePairingConfirmation(confirmed)
    }

    fun encodePairingResponse(res: PairingResponse): ByteArray = mapArgs {
        ffiEncodePairingResponse(FfiPairingResponse(res.accepted, res.error))
    }

    fun decodePairingResponse(bytes: ByteArray): PairingResponse = mapArgs {
        val decoded = ffiDecodePairingResponse(bytes)
        PairingResponse(decoded.accepted, decoded.error)
    }

    fun encodeFillRequest(req: FillRequest): ByteArray = mapArgs {
        ffiEncodeFillRequest(
            FfiFillRequest(
                requestId = req.requestId,
                timestampMs = req.timestampMs.toULong(),
                timeoutMs = req.timeoutMs.toUInt(),
                origin = req.origin,
                topLevelOrigin = req.topLevelOrigin,
                action = req.action.toFfi()
            )
        )
    }

    fun decodeFillRequest(bytes: ByteArray): FillRequest = mapArgs {
        val decoded = ffiDecodeFillRequest(bytes)
        FillRequest(
            requestId = decoded.requestId,
            timestampMs = decoded.timestampMs.toLong(),
            timeoutMs = decoded.timeoutMs.toLong(),
            origin = decoded.origin,
            topLevelOrigin = decoded.topLevelOrigin,
            action = FillAction.fromFfi(decoded.action)
        )
    }

    fun encodeFillResponse(res: FillResponse): ByteArray = mapArgs {
        ffiEncodeFillResponse(
            FfiFillResponse(
                requestId = res.requestId,
                status = res.status.toFfi(),
                credential = res.credential?.let {
                    FfiCredentialPayload(it.username, it.secret, it.maxUseTtlMs.toUInt())
                },
                error = res.error
            )
        )
    }

    fun decodeFillResponse(bytes: ByteArray): FillResponse = mapArgs {
        val decoded = ffiDecodeFillResponse(bytes)
        FillResponse(
            requestId = decoded.requestId,
            status = FillStatus.fromFfi(decoded.status),
            credential = decoded.credential?.let {
                CredentialPayload(it.username, it.secret, it.maxUseTtlMs.toLong())
            },
            error = decoded.error
        )
    }
}
