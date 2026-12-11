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
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.RemoteViews
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.localpass.app.LocalPassApplication
import com.localpass.app.FillPromptHandle
import com.localpass.app.NativeFillTeardown
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.security.SensitiveWindow
import com.localpass.app.vault.VaultRepository

class NativeFillActivity : FragmentActivity() {
    private val teardown = NativeFillTeardown()
    private var accountDialog: AlertDialog? = null
    private val expiryHandler = android.os.Handler(android.os.Looper.getMainLooper())
    private val expire = Runnable { finish() }
    private val runtime get() = (application as LocalPassApplication).runtime

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SensitiveWindow.protect(window)
        setResult(Activity.RESULT_CANCELED)
        val token = intent.data?.lastPathSegment ?: return finish()
        val pending = PendingNativeFills.take(token) ?: return finish()
        @Suppress("DEPRECATION")
        val structure = runCatching { intent.getParcelableExtra<AssistStructure>(AutofillManager.EXTRA_ASSIST_STRUCTURE) }.getOrNull()
        if (structure == null || runCatching { NativeFormParser.parse(structure) }.getOrNull() != pending.form || !valid(pending)) return finish()
        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.NATIVE_FILL) ?: return finish()
        teardown.surfaceLease = lease
        teardown.cancelExpiry = { expiryHandler.removeCallbacks(expire) }
        expiryHandler.postDelayed(expire, (pending.expires - SystemClock.elapsedRealtime()).coerceAtLeast(0))
        val wrap = runCatching { runtime.vaultRepository.readDeviceWrap() }.getOrNull() ?: return finish()
        val keystore = runtime.keystore.forVaultKey(wrap.keyId)
        val cipher = runCatching { keystore.createUnwrapCipher(wrap.bytes) }.getOrNull() ?: return finish()
        val bioLease = lease.tryAcquireBiometric() ?: return finish()
        teardown.biometricLease = bioLease
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this), object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (teardown.tornDown) return
                teardown.biometricLease?.close()
                teardown.biometricLease = null
                teardown.prompt = null
                finish()
            }
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                teardown.biometricLease?.close()
                teardown.biometricLease = null
                teardown.prompt = null
                if (teardown.tornDown || isFinishing || isDestroyed || !valid(pending) || !sameWrap(wrap)) return finish()
                val authenticated = result.cryptoObject?.cipher ?: return finish()
                val key = runCatching { keystore.unwrapDek(authenticated, wrap.bytes) }.getOrNull() ?: return finish()
                teardown.dek = key
                if (!valid(pending) || !sameWrap(wrap)) return finish()
                val entries = runCatching { runtime.vaultRepository.findNativeAppEntries(key, pending.binding) }.getOrNull()
                    ?.takeIf { it.isNotEmpty() } ?: return finish()
                val dialog = AlertDialog.Builder(this@NativeFillActivity).setTitle("Choose a login")
                    .setItems(entries.map { "${it.username} — ${it.canonicalOrigin}" }.toTypedArray()) { _, index ->
                        if (!valid(pending) || !sameWrap(wrap)) { finish(); return@setItems }
                        val activeKey = teardown.dek ?: return@setItems finish()
                        val credential = runCatching {
                            runtime.vaultRepository.releaseNativeAppCredential(activeKey, pending.binding, entries[index].entryId)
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
                dialog.window?.let { SensitiveWindow.protect(it) }
                dialog.setOnShowListener {
                    dialog.window?.let { dialogWindow ->
                        dialogWindow.callback = SensitiveWindow.guardedCallback(dialogWindow.callback, ::remaskSensitiveContent)
                    }
                }
                accountDialog = dialog
                teardown.dialogDismiss = { accountDialog = null; dialog.dismiss() }
                dialog.show()
            }
        })
        teardown.prompt = FillPromptHandle { prompt.cancelAuthentication() }
        prompt.authenticate(BiometricPrompt.PromptInfo.Builder().setTitle("Unlock LocalPass")
            .setSubtitle("Fill in ${pending.form.packageName}").setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG).build(), BiometricPrompt.CryptoObject(cipher))
    }

    private fun remaskSensitiveContent() {
        accountDialog?.dismiss()
        accountDialog = null
        teardown.dialogDismiss = null
        if (teardown.dek != null) finish()
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (SensitiveWindow.rejectTouch(event, ::remaskSensitiveContent)) return true
        return super.dispatchTouchEvent(event)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus && teardown.biometricLease == null && accountDialog == null && teardown.dek != null) {
            remaskSensitiveContent()
        }
    }

    private fun valid(pending: PendingNativeFill) = SystemClock.elapsedRealtime() <= pending.expires &&
        installedAppBinding(packageManager, pending.form.packageName) == pending.binding

    private fun sameWrap(expected: VaultRepository.DeviceWrap): Boolean {
        val current = runCatching { runtime.vaultRepository.readDeviceWrap() }.getOrNull() ?: return false
        return current.keyId == expected.keyId && current.bytes.contentEquals(expected.bytes)
    }

    override fun finish() {
        teardown.teardown()
        super.finish()
    }

    override fun onStop() {
        teardown.teardown()
        if (!isFinishing) finish()
        super.onStop()
    }

    override fun onDestroy() {
        teardown.teardown()
        super.onDestroy()
    }
}
