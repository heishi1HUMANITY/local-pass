package com.localpass.app.di

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.localpass.app.FillSessionCoordinator
import com.localpass.app.ApprovalNotificationSink
import com.localpass.app.LocalPassApplication
import com.localpass.app.LocalPassNotifications
import com.localpass.app.LocalPassRuntime
import com.localpass.app.crypto.KeystoreManager
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.ui.AppPreferences
import com.localpass.app.ui.viewmodel.FillApprovalViewModel
import com.localpass.app.ui.viewmodel.PairingViewModel
import com.localpass.app.ui.viewmodel.SaveViewModel
import com.localpass.app.ui.viewmodel.SettingsViewModel
import com.localpass.app.ui.viewmodel.UiStatusHolder
import com.localpass.app.ui.viewmodel.VaultViewModel
import com.localpass.app.vault.PairingStore
import com.localpass.app.vault.VaultRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import java.io.File

/**
 * Explicit application dependency graph (no DI framework). Process-wide singletons are created here;
 * [LocalPassRuntime] builds the coordinators whose callbacks feed back into its own state.
 */
internal class AppContainer(private val application: LocalPassApplication) {
    val keystore = KeystoreManager(application)
    val vaultRepository = VaultRepository(File(application.filesDir, "vault"))
    val pairingStore = PairingStore(File(application.filesDir, "pairing"), keystore.pairingKeyWrapper())
    val surfaceCoordinator = SensitiveSurfaceCoordinator()
    val appScope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    val uiStatus = UiStatusHolder()
    val fillSessions = FillSessionCoordinator(
        pairingStore = pairingStore,
        surfaceCoordinator = surfaceCoordinator,
        notifications = object : ApprovalNotificationSink {
            override fun showApproval() = LocalPassNotifications.showApproval(application)
            override fun clearApproval() = LocalPassNotifications.clearApproval(application)
        },
    )
    val runtime: LocalPassRuntime by lazy { LocalPassRuntime(application, this) }

    fun viewModelFactory(uiPrefs: AppPreferences): ViewModelProvider.Factory = object : ViewModelProvider.Factory {
        @Suppress("UNCHECKED_CAST")
        override fun <T : ViewModel> create(modelClass: Class<T>): T = when (modelClass) {
            VaultViewModel::class.java -> VaultViewModel(runtime, uiStatus)
            PairingViewModel::class.java -> PairingViewModel(runtime)
            SaveViewModel::class.java -> SaveViewModel(runtime, uiStatus)
            SettingsViewModel::class.java -> SettingsViewModel(runtime, uiPrefs, uiStatus)
            FillApprovalViewModel::class.java -> FillApprovalViewModel(runtime)
            else -> throw IllegalArgumentException("Unknown ViewModel ${modelClass.name}")
        } as T
    }
}
