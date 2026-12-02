package com.localpass.app.transport

import android.content.Context
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo

/**
 * Advertises the Phone's LocalPass TCP endpoint over mDNS/DNS-SD (`_localpass._tcp.`).
 * TXT records: `v=1`, `phone_id=<uuid>`.
 */
class NsdAdvertiser(context: Context) {
    private val nsdManager: NsdManager? =
        context.applicationContext.getSystemService(Context.NSD_SERVICE) as? NsdManager

    private var registrationListener: NsdManager.RegistrationListener? = null

    fun start(port: Int, phoneId: String, serviceName: String = "LocalPass-${phoneId.take(8)}") {
        stop()
        val manager = nsdManager ?: return
        val serviceInfo = NsdServiceInfo().apply {
            this.serviceName = serviceName
            this.serviceType = SERVICE_TYPE
            this.port = port
            setAttribute("v", "1")
            setAttribute("phone_id", phoneId)
        }

        val listener = object : NsdManager.RegistrationListener {
            override fun onServiceRegistered(info: NsdServiceInfo) = Unit
            override fun onRegistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
            override fun onServiceUnregistered(info: NsdServiceInfo) = Unit
            override fun onUnregistrationFailed(serviceInfo: NsdServiceInfo, errorCode: Int) = Unit
        }
        registrationListener = listener
        runCatching {
            manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
        }
    }

    fun stop() {
        val listener = registrationListener ?: return
        registrationListener = null
        runCatching {
            nsdManager?.unregisterService(listener)
        }
    }

    companion object {
        const val SERVICE_TYPE = "_localpass._tcp."
    }
}
