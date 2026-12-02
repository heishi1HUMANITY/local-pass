package com.localpass.app.transport

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.IOException
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

/**
 * BLE GATT Server & Chunked [ReliableFrameTransport] matching spec/protocol.md Section 1.5:
 * - Service UUID: `7a6c0001-4b92-4c6e-9c0c-71d200000001`
 * - Write Char (PC -> Phone): `7a6c0002-4b92-4c6e-9c0c-71d200000001`
 * - Notify Char (Phone -> PC): `7a6c0003-4b92-4c6e-9c0c-71d200000001`
 */
@SuppressLint("MissingPermission")
class BleGattTransport(
    private val context: Context,
    private val scope: CoroutineScope,
    private val onSession: suspend (demuxByte: Byte, transport: ReliableFrameTransport) -> Unit
) {
    private val bluetoothManager: BluetoothManager? =
        context.applicationContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
    private val bluetoothAdapter: BluetoothAdapter? = bluetoothManager?.adapter

    private var gattServer: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var notifyCharacteristic: BluetoothGattCharacteristic? = null

    private val sessions = ConcurrentHashMap<String, BleDeviceTransport>()
    private val notifyLock = Mutex()
    private val pendingNotificationAcks = ConcurrentHashMap<String, CompletableDeferred<Int>>()

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings) = Unit
        override fun onStartFailure(errorCode: Int) = Unit
    }

    private val gattCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                pendingNotificationAcks.remove(device.address)?.cancel()
                sessions.remove(device.address)?.close()
            }
        }

        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            sessions[device.address]?.updateAttMtu(mtu)
        }

        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            if (characteristic.uuid != CHAR_WRITE_UUID || value == null) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
                }
                return
            }

            if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
            }

            val session = sessions.computeIfAbsent(device.address) {
                BleDeviceTransport(device).also { transport ->
                    scope.launch(Dispatchers.IO) {
                        try {
                            val demux = transport.readFrame()
                            if (demux.size == 1 && (demux[0] == ProtocolFraming.DEMUX_PAIRING ||
                                    demux[0] == ProtocolFraming.DEMUX_FILL)
                            ) {
                                onSession(demux[0], transport)
                            } else {
                                transport.close()
                            }
                        } catch (_: Exception) {
                            transport.close()
                        }
                    }
                }
            }
            session.onChunkReceived(value)
        }

        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray?
        ) {
            if (descriptor.uuid == CCCD_UUID) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, 0, null)
                }
            } else if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
            }
        }

        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            pendingNotificationAcks[device.address]?.complete(status)
        }
    }

    fun start(): Boolean {
        val manager = bluetoothManager ?: return false
        val adapter = bluetoothAdapter ?: return false
        if (!adapter.isEnabled) return false

        val server = manager.openGattServer(context, gattCallback) ?: return false
        val writeChar = BluetoothGattCharacteristic(
            CHAR_WRITE_UUID,
            BluetoothGattCharacteristic.PROPERTY_WRITE or
                BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
            BluetoothGattCharacteristic.PERMISSION_WRITE
        )
        val notifyChar = BluetoothGattCharacteristic(
            CHAR_NOTIFY_UUID,
            BluetoothGattCharacteristic.PROPERTY_NOTIFY,
            BluetoothGattCharacteristic.PERMISSION_READ
        ).apply {
            addDescriptor(
                BluetoothGattDescriptor(
                    CCCD_UUID,
                    BluetoothGattDescriptor.PERMISSION_READ or
                        BluetoothGattDescriptor.PERMISSION_WRITE
                )
            )
        }

        val service = BluetoothGattService(
            SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY
        ).apply {
            addCharacteristic(writeChar)
            addCharacteristic(notifyChar)
        }

        if (!server.addService(service)) {
            server.close()
            return false
        }
        gattServer = server
        notifyCharacteristic = notifyChar

        val bleAdvertiser = adapter.bluetoothLeAdvertiser
        advertiser = bleAdvertiser
        if (bleAdvertiser != null) {
            val settings = AdvertiseSettings.Builder()
                .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
                .setConnectable(true)
                .setTimeout(0)
                .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
                .build()
            val data = AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addServiceUuid(ParcelUuid(SERVICE_UUID))
                .build()
            runCatching {
                bleAdvertiser.startAdvertising(settings, data, advertiseCallback)
            }
        }
        return true
    }

    fun stop() {
        runCatching { advertiser?.stopAdvertising(advertiseCallback) }
        advertiser = null
        sessions.values.forEach { it.close() }
        sessions.clear()
        pendingNotificationAcks.values.forEach { it.cancel() }
        pendingNotificationAcks.clear()
        runCatching { gattServer?.close() }
        gattServer = null
        notifyCharacteristic = null
    }

    private suspend fun sendNotificationChunk(device: BluetoothDevice, chunk: ByteArray) {
        notifyLock.withLock {
            val server = gattServer ?: throw IOException("BLE GATT server is closed")
            val char = notifyCharacteristic ?: throw IOException("Notify characteristic unavailable")
            val deferred = CompletableDeferred<Int>()
            pendingNotificationAcks[device.address] = deferred
            try {

                val queued = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    server.notifyCharacteristicChanged(device, char, false, chunk) ==
                        BluetoothGatt.GATT_SUCCESS
                } else {
                    @Suppress("DEPRECATION")
                    char.value = chunk
                    @Suppress("DEPRECATION")
                    server.notifyCharacteristicChanged(device, char, false)
                }
                if (!queued) {
                    throw IOException("Failed to queue BLE notification chunk")
                }
                val status = withTimeout(3_000L) { deferred.await() }
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    throw IOException("BLE notification failed with GATT status $status")
                }
            } finally {
                pendingNotificationAcks.remove(device.address, deferred)
            }
        }
    }

    private inner class BleDeviceTransport(
        private val device: BluetoothDevice
    ) : ReliableFrameTransport {
        private val reassembler = BleFrameReassembler()
        private val incomingFrames = Channel<ByteArray>(64)
        @Volatile
        private var chunkMtu: Int = BleChunkCodec.MIN_MTU
        @Volatile
        private var closed = false

        fun updateAttMtu(attMtu: Int) {
            // ATT notification payload is attMtu - 3; keep >= MIN_MTU (20)
            chunkMtu = maxOf(BleChunkCodec.MIN_MTU, attMtu - 3)
        }

        fun onChunkReceived(packet: ByteArray) {
            if (closed) return
            try {
                val frame = reassembler.feedChunk(packet)
                if (frame != null) {
                    if (incomingFrames.trySend(frame).isFailure) close()
                }
            } catch (e: Exception) {
                incomingFrames.close(e)
                close()
            }
        }

        override suspend fun readFrame(): ByteArray {
            return withTimeout(10_000L) { incomingFrames.receiveCatching().getOrNull() }
                ?: throw IOException("BLE transport closed")
        }

        override suspend fun writeFrame(payload: ByteArray) {
            if (closed) throw IOException("BLE transport closed")
            val chunks = BleChunkCodec.chunkFramePayload(payload, chunkMtu)
            for (chunk in chunks) {
                sendNotificationChunk(device, chunk)
            }
        }

        override fun close() {
            if (closed) return
            closed = true
            reassembler.reset()
            incomingFrames.close()
            sessions.remove(device.address, this)
        }
    }

    companion object {
        val SERVICE_UUID: UUID = UUID.fromString("7a6c0001-4b92-4c6e-9c0c-71d200000001")
        val CHAR_WRITE_UUID: UUID = UUID.fromString("7a6c0002-4b92-4c6e-9c0c-71d200000001")
        val CHAR_NOTIFY_UUID: UUID = UUID.fromString("7a6c0003-4b92-4c6e-9c0c-71d200000001")
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
}
