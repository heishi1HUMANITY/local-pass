package com.localpass.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import com.localpass.app.LocalPassRuntime
import com.localpass.app.protocol.CborCodec
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PendingPairingHandshake
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch

/** QR pairing handshake, paired-PC list, unpairing, and per-peer save grants. */
internal class PairingViewModel(
    private val runtime: LocalPassRuntime,
    dispatcher: CoroutineDispatcher = Dispatchers.Main.immediate,
    private val wallClockMs: () -> Long = System::currentTimeMillis,
) : ViewModel() {
    private val scope = CoroutineScope(SupervisorJob() + dispatcher)
    private val pairingStore get() = runtime.pairingStore

    private val _pairedPcs = MutableStateFlow(pairingStore.listPairedPcs())
    val pairedPcs: StateFlow<List<PairedPcRecord>> = _pairedPcs.asStateFlow()
    private val _pendingPairing = MutableStateFlow<PendingPairingHandshake?>(null)
    val pendingPairing: StateFlow<PendingPairingHandshake?> = _pendingPairing.asStateFlow()
    private val _pairingStatus = MutableStateFlow<String?>(null)
    val pairingStatus: StateFlow<String?> = _pairingStatus.asStateFlow()
    val savePolicy = runtime.savePolicy
    private var expiryJob: Job? = null

    fun refreshPairedPcs() {
        _pairedPcs.value = pairingStore.listPairedPcs()
    }

    fun startQrPairing(qrJson: String) {
        if (_pendingPairing.value != null || _pairingStatus.value == "Connecting to PC...") return
        scope.launch {
            _pairingStatus.value = "Connecting to PC..."
            runCatching {
                val qr = CborCodec.parsePairingQr(qrJson)
                pairingStore.initiatePairing(qr)
            }.onSuccess { pending ->
                _pendingPairing.value = pending
                _pairingStatus.value = "Verify SAS code on your PC."
                expiryJob?.cancel()
                expiryJob = scope.launch {
                    delay((pending.qrPayload.exp * 1000L - wallClockMs()).coerceAtLeast(0))
                    if (_pendingPairing.value === pending) {
                        _pendingPairing.value = null
                        pending.close()
                        _pairingStatus.value = "Pairing expired."
                    }
                }
            }.onFailure { err ->
                _pairingStatus.value = "Pairing failed: ${err.message}"
            }
        }
    }

    fun finishQrPairing(pending: PendingPairingHandshake, confirmed: Boolean) {
        if (_pendingPairing.value !== pending) return
        expiryJob?.cancel()
        expiryJob = null
        _pendingPairing.value = null
        scope.launch {
            _pairingStatus.value = if (confirmed) "Waiting for PC confirmation..." else "Rejecting pairing..."
            runCatching { pairingStore.finishPairing(pending, confirmed) }
                .onSuccess {
                    refreshPairedPcs()
                    _pairingStatus.value = if (confirmed) "Paired with ${pending.qrPayload.pcName}" else "Pairing rejected."
                }
                .onFailure { _pairingStatus.value = "Pairing failed: ${it.message}" }
        }
    }

    fun cancelPendingPairing() {
        _pendingPairing.value?.let { finishQrPairing(it, false) }
    }

    fun removePairedPc(pcId: String) {
        runCatching { runtime.removePairedPc(pcId) }
            .onFailure { _pairingStatus.value = "Could not remove the paired PC." }
        refreshPairedPcs()
    }

    fun setPeerSaveGrant(pcId: String, enabled: Boolean) {
        runCatching { runtime.setPeerSaveGrant(pcId, enabled) }
            .onSuccess {
                _pairingStatus.value = if (enabled) {
                    "Password saving enabled for this PC."
                } else {
                    "Password saving disabled for this PC."
                }
            }
            .onFailure { error ->
                _pairingStatus.value = formatSavePolicyError(runtime.vault.value.unlocked, error)
            }
    }

    override fun onCleared() {
        expiryJob?.cancel()
        expiryJob = null
        _pendingPairing.value?.close()
        _pendingPairing.value = null
        scope.cancel()
    }
}
