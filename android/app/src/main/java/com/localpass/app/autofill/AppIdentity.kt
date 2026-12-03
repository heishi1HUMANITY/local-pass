package com.localpass.app.autofill

import android.content.pm.PackageManager
import com.localpass.app.vault.NativeAppBinding
import java.security.MessageDigest

internal fun installedAppBinding(packageManager: PackageManager, packageName: String): NativeAppBinding? =
    runCatching {
        @Suppress("DEPRECATION")
        val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val signers = requireNotNull(info.signingInfo).apkContentsSigners
        val fingerprints = signers.map { signature ->
            MessageDigest.getInstance("SHA-256").digest(signature.toByteArray())
                .joinToString("") { "%02x".format(it.toInt() and 0xff) }
        }.toSet()
        NativeAppBinding(packageName, fingerprints)
    }.getOrNull()
