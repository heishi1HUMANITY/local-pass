package com.localpass.app.ui.viewmodel

import androidx.lifecycle.ViewModel
import com.localpass.app.ListenerSettings
import com.localpass.app.autofill.BrowserAutofillSession
import com.localpass.app.ui.AppLanguage
import com.localpass.app.ui.AppPreferences
import com.localpass.app.vault.PairingStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** The slice of the runtime that settings and save-policy switches need. */
internal interface SettingsRuntimeBridge {
    val settings: StateFlow<ListenerSettings>
    val savePolicy: StateFlow<PairingStore.SavePolicy>
    fun isVaultUnlocked(): Boolean
    fun setPcSaveEnabled(enabled: Boolean)
    fun setBrowserSaveEnabled(enabled: Boolean)
    fun setDevLocalhost(enabled: Boolean)
}

/** Language, tab/onboarding navigation state, listener settings, and save-policy switches. */
internal class SettingsViewModel(
    private val runtime: SettingsRuntimeBridge,
    private val uiPrefs: AppPreferences,
    private val uiStatus: UiStatusHolder,
    private val browserSaveSupported: () -> Boolean = BrowserAutofillSession::isSupportedInBuild,
) : ViewModel() {
    val settings = runtime.settings
    val savePolicy = runtime.savePolicy
    val browserSaveSupportedInBuild: Boolean get() = browserSaveSupported()

    private val _appLanguage = MutableStateFlow(uiPrefs.loadLanguage())
    val appLanguage: StateFlow<AppLanguage> = _appLanguage.asStateFlow()
    private val _showOnboarding = MutableStateFlow(false)
    val showOnboarding: StateFlow<Boolean> = _showOnboarding.asStateFlow()
    private val _startDevicesInScan = MutableStateFlow(false)
    val startDevicesInScan: StateFlow<Boolean> = _startDevicesInScan.asStateFlow()
    private val _activeTab = MutableStateFlow(0)
    val activeTab: StateFlow<Int> = _activeTab.asStateFlow()
    private var uiStateInitialized = false

    /** Applies saved-instance UI state once; later calls (for example after rotation) keep live state. */
    fun initializeUiState(saved: Boolean, showOnboarding: Boolean, activeTab: Int, startDevicesInScan: Boolean, vaultInitialized: Boolean) {
        if (uiStateInitialized) return
        uiStateInitialized = true
        if (saved) {
            _showOnboarding.value = showOnboarding
            _activeTab.value = activeTab
            _startDevicesInScan.value = startDevicesInScan
        } else {
            _showOnboarding.value = !vaultInitialized && !uiPrefs.isOnboardingCompleted()
        }
    }

    fun selectLanguage(chosen: AppLanguage) {
        _appLanguage.value = chosen
        uiPrefs.saveLanguage(chosen)
    }

    fun selectTab(tab: Int) {
        if (tab != 1) _startDevicesInScan.value = false
        _activeTab.value = tab
    }

    fun goToTab(tab: Int) { _activeTab.value = tab }

    fun completeOnboarding(openDeviceScan: Boolean) {
        uiPrefs.setOnboardingCompleted(true)
        _showOnboarding.value = false
        _startDevicesInScan.value = openDeviceScan
        _activeTab.value = if (openDeviceScan) 1 else 0
    }

    /** Vault recovery installed a vault: onboarding is done without changing the visible tab. */
    fun markOnboardingCompleted() {
        uiPrefs.setOnboardingCompleted(true)
        _showOnboarding.value = false
    }

    fun replayTutorial() { _showOnboarding.value = true }

    fun setPcSaveEnabled(enabled: Boolean) = updateSavePolicy { runtime.setPcSaveEnabled(enabled) }

    fun setBrowserSaveEnabled(enabled: Boolean) {
        if (enabled && !browserSaveSupported()) {
            uiStatus.post(BROWSER_SAVE_UNSUPPORTED)
            return
        }
        updateSavePolicy { runtime.setBrowserSaveEnabled(enabled) }
    }

    fun setDevLocalhost(enabled: Boolean) = runtime.setDevLocalhost(enabled)

    private fun updateSavePolicy(action: () -> Unit) {
        runCatching(action).onFailure { error -> uiStatus.post(formatSavePolicyError(runtime.isVaultUnlocked(), error)) }
    }

    companion object {
        const val BROWSER_SAVE_UNSUPPORTED = "No supported Android browser in this build."
    }
}

internal fun formatSavePolicyError(vaultUnlocked: Boolean, error: Throwable): String {
    val message = error.message
    return if (!vaultUnlocked && message?.contains("Unlock the vault", ignoreCase = true) == true) {
        "Unlock the vault to enable password saving."
    } else {
        message ?: "Could not update password saving settings."
    }
}
