package com.localpass.app.autofill

import android.app.PendingIntent
import android.content.Intent
import android.net.Uri
import android.os.CancellationSignal
import android.os.SystemClock
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.SaveCallback
import android.service.autofill.SaveRequest
import android.widget.RemoteViews
import com.localpass.app.vault.NativeAppBinding
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap

internal data class PendingNativeFill(val form: NativeForm, val binding: NativeAppBinding, val expires: Long)
internal object PendingNativeFills {
    private val requests = ConcurrentHashMap<String, PendingNativeFill>()
    fun put(token: String, form: NativeForm, binding: NativeAppBinding) {
        val now = SystemClock.elapsedRealtime()
        requests.entries.removeAll { it.value.expires < now }
        if (requests.size >= 128) requests.clear()
        requests[token] = PendingNativeFill(form, binding, now + 60_000)
    }
    fun take(token: String): PendingNativeFill? = requests.remove(token)?.takeIf { it.expires >= SystemClock.elapsedRealtime() }
}

class LocalPassAutofillService : AutofillService() {
    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val browserResponse = structure?.let {
            runCatching { BrowserAutofillSession.prepare(it, packageManager, BrowserAutofillSession.admission) }.getOrNull()
        }
        if (browserResponse != null && !cancellationSignal.isCanceled) {
            callback.onSuccess(browserResponse); return
        }
        val form = structure?.let { runCatching { NativeFormParser.parse(it) }.getOrNull() }
        val binding = form?.let { installedAppBinding(packageManager, it.packageName) }
        if (form == null || form.packageName == packageName || binding == null || cancellationSignal.isCanceled) {
            callback.onSuccess(null); return
        }
        val token = UUID.randomUUID().toString()
        PendingNativeFills.put(token, form, binding)
        val intent = Intent(this, NativeFillActivity::class.java).setData(Uri.parse("localpass://fill/$token"))
        val pending = PendingIntent.getActivity(this, 0, intent,
            PendingIntent.FLAG_ONE_SHOT or PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_MUTABLE)
        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
            setTextViewText(android.R.id.text1, "Unlock LocalPass")
        }
        val dataset = Dataset.Builder(presentation).apply {
            setValue(form.password, null)
            form.username?.let { setValue(it, null) }
            setAuthentication(pending.intentSender)
        }.build()
        callback.onSuccess(FillResponse.Builder().addDataset(dataset).build())
    }
    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        val structure = request.fillContexts.lastOrNull()?.structure
        val review = structure?.let {
            runCatching { BrowserAutofillSession.admit(it, request.clientState, packageManager, BrowserAutofillSession.admission) }.getOrNull()
        }
        if (review == null) callback.onFailure("Saving is not supported") else callback.onSuccess(review)
    }
}
