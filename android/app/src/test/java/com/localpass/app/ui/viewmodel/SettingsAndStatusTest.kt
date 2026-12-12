package com.localpass.app.ui.viewmodel

import com.localpass.app.ListenerSettings
import com.localpass.app.autofill.BrowserAdapterRegistration
import com.localpass.app.autofill.BrowserAutofillSession
import com.localpass.app.autofill.BrowserPin
import com.localpass.app.autofill.BrowserSaveAdapter
import com.localpass.app.autofill.BrowserIdentity
import com.localpass.app.ui.AppPreferences
import com.localpass.app.vault.PairingStore
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder

class SettingsAndStatusTest {
    @get:Rule val temp = TemporaryFolder()

    private class FakeRuntime(var failWith: Throwable? = null) : SettingsRuntimeBridge {
        override val settings: StateFlow<ListenerSettings> = MutableStateFlow(ListenerSettings())
        override val savePolicy: StateFlow<PairingStore.SavePolicy> = MutableStateFlow(
            PairingStore.SavePolicy(pcEnabled = false, browserEnabled = false, peerKeys = emptySet())
        )
        var unlocked = true
        val browserCalls = mutableListOf<Boolean>()
        val pcCalls = mutableListOf<Boolean>()
        override fun isVaultUnlocked() = unlocked
        override fun setPcSaveEnabled(enabled: Boolean) { failWith?.let { throw it }; pcCalls += enabled }
        override fun setBrowserSaveEnabled(enabled: Boolean) { failWith?.let { throw it }; browserCalls += enabled }
        override fun setDevLocalhost(enabled: Boolean) = Unit
    }

    private fun viewModel(runtime: FakeRuntime, status: UiStatusHolder, supported: Boolean) =
        SettingsViewModel(runtime, AppPreferences(temp.newFile()), status) { supported }

    @Test
    fun statusHolderSharesLatestMessageAndClears() {
        val status = UiStatusHolder()
        assertNull(status.statusMessage.value)
        status.post("first")
        status.post("second")
        assertEquals("second", status.statusMessage.value)
        status.clear()
        assertNull(status.statusMessage.value)
    }

    @Test
    fun browserSaveCannotBeEnabledWhenBuildHasNoSupportedBrowser() {
        val runtime = FakeRuntime()
        val status = UiStatusHolder()
        val vm = viewModel(runtime, status, supported = false)
        assertFalse(vm.browserSaveSupportedInBuild)
        vm.setBrowserSaveEnabled(true)
        assertTrue(runtime.browserCalls.isEmpty())
        assertEquals(SettingsViewModel.BROWSER_SAVE_UNSUPPORTED, status.statusMessage.value)
        vm.setBrowserSaveEnabled(false)
        assertEquals(listOf(false), runtime.browserCalls)
    }

    @Test
    fun browserSaveCanBeEnabledWhenBuildSupportsABrowser() {
        val runtime = FakeRuntime()
        val vm = viewModel(runtime, UiStatusHolder(), supported = true)
        assertTrue(vm.browserSaveSupportedInBuild)
        vm.setBrowserSaveEnabled(true)
        assertEquals(listOf(true), runtime.browserCalls)
    }

    @Test
    fun capabilityIsDerivedFromRegisteredAdaptersNotTheSwitch() {
        assertFalse(BrowserAutofillSession.hasSupportedBrowsers(emptyList()))
        assertFalse(BrowserAutofillSession.isSupportedInBuild())
        val adapter = object : BrowserSaveAdapter<Unit, Int> {
            override val id = "test"
            override fun inspect(structure: Unit, identity: BrowserIdentity) = null
            override fun readValue(structure: Unit, field: Int, maxChars: Int) = CharArray(0)
        }
        val registration = BrowserAdapterRegistration(BrowserPin("org.example", setOf("sig"), 1L..2L), adapter)
        assertTrue(BrowserAutofillSession.hasSupportedBrowsers(listOf(registration)))
    }

    @Test
    fun savePolicyFailuresReachTheSharedStatusLine() {
        val runtime = FakeRuntime(IllegalStateException("Unlock the vault first")).also { it.unlocked = false }
        val status = UiStatusHolder()
        viewModel(runtime, status, supported = true).setPcSaveEnabled(true)
        assertEquals("Unlock the vault to enable password saving.", status.statusMessage.value)
    }

    @Test
    fun onboardingStateIsInitializedOnceAndSurvivesRepeatedCalls() {
        val vm = viewModel(FakeRuntime(), UiStatusHolder(), supported = true)
        vm.initializeUiState(saved = false, showOnboarding = false, activeTab = 0, startDevicesInScan = false, vaultInitialized = false)
        assertTrue(vm.showOnboarding.value)
        vm.completeOnboarding(openDeviceScan = true)
        vm.initializeUiState(saved = true, showOnboarding = true, activeTab = 2, startDevicesInScan = false, vaultInitialized = false)
        assertFalse(vm.showOnboarding.value)
        assertEquals(1, vm.activeTab.value)
        assertTrue(vm.startDevicesInScan.value)
        vm.selectTab(0)
        assertFalse(vm.startDevicesInScan.value)
    }
}
