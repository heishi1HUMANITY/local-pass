package com.localpass.app.autofill

import android.app.assist.AssistStructure
import android.content.IntentSender
import android.content.pm.PackageManager
import android.os.Bundle
import android.os.SystemClock
import android.service.autofill.FillResponse
import android.service.autofill.SaveInfo
import android.view.autofill.AutofillId
import java.security.MessageDigest

/** Runtime must recheck the local switch and generation under writer authority before admission.
 * It must copy/take ownership synchronously and return only a private one-shot immutable review intent.
 */
internal interface BrowserSaveAdmission {
    fun authorizationIfEnabled(): BrowserSaveAuthorization?
    fun admit(candidate: BrowserSaveCandidate): IntentSender?
}

/** Browser adapters and pins are empty until reviewed against physical devices and package versions. */
internal object BrowserAutofillSession {
    private const val TOKEN_KEY = "com.localpass.browser_save.token"
    private val releaseRegistrations = emptyList<BrowserAdapterRegistration<AssistStructure, AutofillId>>()
    private val sessions = BrowserSaveSessions(releaseRegistrations, SystemClock::elapsedRealtime)

    internal fun hasSupportedBrowsers(registrations: List<BrowserAdapterRegistration<*, *>> = releaseRegistrations): Boolean =
        registrations.isNotEmpty()

    /** True only when this build ships at least one reviewed browser adapter. */
    fun isSupportedInBuild(): Boolean = hasSupportedBrowsers(releaseRegistrations)

    @Volatile
    var admission: BrowserSaveAdmission? = null
        private set

    internal fun installAdmission(value: BrowserSaveAdmission?) {
        admission = value
    }

    fun prepare(structure: AssistStructure, packageManager: PackageManager, admission: BrowserSaveAdmission?): FillResponse? {
        if (admission == null || releaseRegistrations.isEmpty()) return null
        val identity = identity(structure, packageManager) ?: return null
        val authorization = admission.authorizationIfEnabled() ?: return null
        val prepared = sessions.prepare(structure, identity, authorization) ?: return null
        val required = arrayOf(prepared.account, prepared.newPassword)
        val saveInfo = SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_USERNAME or SaveInfo.SAVE_DATA_TYPE_PASSWORD, required).apply {
            prepared.confirmation?.let { setOptionalIds(arrayOf(it)) }
        }.build()
        val state = Bundle().apply { putString(TOKEN_KEY, prepared.token) }
        return FillResponse.Builder().setSaveInfo(saveInfo).setClientState(state).build()
    }

    fun admit(structure: AssistStructure, state: Bundle?, packageManager: PackageManager, admission: BrowserSaveAdmission?): IntentSender? {
        if (admission == null || releaseRegistrations.isEmpty()) return null
        val token = state?.getString(TOKEN_KEY) ?: return null
        val identity = identity(structure, packageManager) ?: return null
        val authorization = admission.authorizationIfEnabled()
        val candidate = sessions.take(structure, identity, token, authorization) ?: return null
        return try { admission.admit(candidate) } finally { candidate.close() }
    }

    private fun identity(structure: AssistStructure, packageManager: PackageManager): BrowserIdentity? {
        val packageName = structure.activityComponent?.packageName ?: return null
        if (releaseRegistrations.none { it.pin.packageName == packageName }) return null
        return runCatching {
            @Suppress("DEPRECATION")
            val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
            val signatures = requireNotNull(info.signingInfo).apkContentsSigners
            val signers = signatures.map { signature ->
                MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                    .joinToString("") { "%02x".format(it.toInt() and 0xff) }
            }.toSet()
            BrowserIdentity(packageName, signers, info.longVersionCode)
        }.getOrNull()
    }
}
