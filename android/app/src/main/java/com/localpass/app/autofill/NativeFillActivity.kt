package com.localpass.app.autofill

import android.app.Activity
import android.app.AlertDialog
import android.app.assist.AssistStructure
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.SystemClock
import android.service.autofill.Dataset
import android.view.MotionEvent
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.localpass.app.LocalPassApplication
import com.localpass.app.crypto.zeroize
import com.localpass.app.vault.VaultRepository

class NativeFillActivity : FragmentActivity() {
    private var dek: ByteArray? = null
    private val expiryHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val expire = Runnable { finish() }
    private val runtime get() = (application as LocalPassApplication).runtime

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        if (Build.VERSION.SDK_INT >= 31) window.setHideOverlayWindows(true)
        setResult(Activity.RESULT_CANCELED)
        val token = intent.data?.lastPathSegment ?: return finish()
        val pending = PendingNativeFills.take(token) ?: return finish()
        @Suppress("DEPRECATION")
        val structure = runCatching { intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE) }.getOrNull()
        if (structure == null || runCatching { NativeFormParser.parse(structure) }.getOrNull() != pending.form || !valid(pending)) return finish()
        expiryHandler.postDelayed(expire, (pending.expires - SystemClock.elapsedRealtime()).coerceAtLeast(0))
        val wrap = runCatching { runtime.vaultRepository.readDeviceWrap() }.getOrNull() ?: return finish()
        val keystore = runtime.keystore.forVaultKey(wrap.keyId)
        val cipher = runCatching { keystore.createUnwrapCipher(wrap.bytes) }.getOrNull() ?: return finish()
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) { finish() }
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (isFinishing || isDestroyed || !valid(pending) || !sameWrap(wrap)) return finish()
                val authenticated = result.cryptoObject?.cipher ?: return finish()
                val key = runCatching { keystore.unwrapDek(authenticated, wrap.bytes) }.getOrNull() ?: return finish()
                dek = key
                if (!valid(pending) || !sameWrap(wrap)) return finish()
                val entries = runCatching { runtime.vaultRepository.findNativeAppEntries(key, pending.binding) }.getOrNull()
                    ?.takeIf { it.isNotEmpty() } ?: return finish()
                val dialog = AlertDialog.Builder(this@NativeFillActivity).setTitle("Choose a login")
                    .setItems(entries.map { "${it.username} — ${it.canonicalOrigin}" }.toTypedArray()) { _, index ->
                        if (!valid(pending) || !sameWrap(wrap)) { finish(); return@setItems }
                        val key = dek ?: return@setItems finish()
                        val credential = runCatching {
                            runtime.vaultRepository.releaseNativeAppCredential(key, pending.binding, entries[index].entryId)
                        }.getOrNull() ?: return@setItems finish()
                        val presentation = RemoteViews(packageName, android.R.layout.simple_list_item_1).apply {
                            setTextViewText(android.R.id.text1, "LocalPass")
                        }
                        val dataset = Dataset.Builder(presentation).apply {
                            setValue(pending.form.password, AutofillValue.forText(credential.password))
                            pending.form.username?.let { setValue(it, AutofillValue.forText(credential.username)) }
                        }.build()
                        val resultIntent = Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, dataset)
                        if (Build.VERSION.SDK_INT >= 31) resultIntent.putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT_EPHEMERAL_DATASET, true)
                        setResult(Activity.RESULT_OK, resultIntent)
                        finish()
                    }.setOnCancelListener { finish() }.create()
                dialog.window?.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
                if (Build.VERSION.SDK_INT >= 31) dialog.window?.setHideOverlayWindows(true)
                dialog.setOnShowListener {
                    dialog.window?.let { dialogWindow ->
                        val callback = dialogWindow.callback
                        dialogWindow.callback = object : android.view.Window.Callback by callback {
                            override fun dispatchTouchEvent(event: MotionEvent): Boolean {
                                val obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED or
                                    MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
                                return if (event.flags and obscured != 0) true else callback.dispatchTouchEvent(event)
                            }
                        }
                    }
                }
                dialog.show()
            }
        })
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle("Unlock LocalPass")
            .setSubtitle("Fill in ${pending.form.packageName}").setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(), BiometricPrompt.CryptoObject(cipher))
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        val obscured = MotionEvent.FLAG_WINDOW_IS_OBSCURED or MotionEvent.FLAG_WINDOW_IS_PARTIALLY_OBSCURED
        if (event.flags and obscured != 0) return false
        return super.dispatchTouchEvent(event)
    }

    private fun valid(pending: PendingNativeFill) = SystemClock.elapsedRealtime() <= pending.expires &&
        installedAppBinding(packageManager, pending.form.packageName) == pending.binding

    private fun sameWrap(expected: VaultRepository.DeviceWrap): Boolean {
        val current = runCatching { runtime.vaultRepository.readDeviceWrap() }.getOrNull() ?: return false
        return current.keyId == expected.keyId && current.bytes.contentEquals(expected.bytes)
    }

    override fun finish() {
        expiryHandler.removeCallbacks(expire)
        dek?.zeroize()
        dek = null
        super.finish()
    }

    override fun onStop() {
        super.onStop()
        if (dek != null) finish()
    }

    override fun onDestroy() { expiryHandler.removeCallbacks(expire); dek?.zeroize(); dek = null; super.onDestroy() }
}
