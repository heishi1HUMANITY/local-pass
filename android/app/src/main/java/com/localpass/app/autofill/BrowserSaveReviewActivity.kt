package com.localpass.app.autofill

import android.app.Activity
import android.os.Bundle
import android.view.MotionEvent
import androidx.activity.compose.setContent
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.lifecycleScope
import com.localpass.app.LocalPassApplication
import com.localpass.app.protocol.OriginMatcher
import com.localpass.app.protocol.OriginValidationResult
import com.localpass.app.save.SaveCandidatePreview
import com.localpass.app.save.SaveRevealController
import com.localpass.app.save.SaveReviewMode
import com.localpass.app.save.SaveReviewScreen
import com.localpass.app.security.SensitiveSurfaceCoordinator
import com.localpass.app.security.SensitiveWindow
import com.localpass.app.ui.LocalPassButton
import com.localpass.app.ui.LocalPassTheme
import com.localpass.app.vault.VaultRepository
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

class BrowserSaveReviewActivity : FragmentActivity() {
    private val runtime get() = (application as LocalPassApplication).runtime
    private val revealController = SaveRevealController()
    private var surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease? = null
    private var biometricLease: SensitiveSurfaceCoordinator.BiometricLease? = null
    private var activePrompt: BiometricPrompt? = null
    private var token: String? = null
    private var challenge: VaultRepository.AutomaticWriteChallenge? = null
    private var completed = false
    private var finishing = false
    private var outcomeTitle by mutableStateOf<String?>(null)
    private var outcomeMessage by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        SensitiveWindow.protect(window)
        setResult(Activity.RESULT_CANCELED)

        val reviewToken = intent.getStringExtra(EXTRA_TOKEN)?.takeIf { it.isNotBlank() }
            ?: return finish()
        token = reviewToken

        val lease = runtime.surfaceCoordinator.tryAcquire(SensitiveSurfaceCoordinator.Kind.SAVE_REVIEW)
            ?: return finish()
        surfaceLease = lease

        val prepared = runCatching {
            runtime.browserSaveCoordinator.prepareReview(reviewToken) { wrap ->
                runtime.keystore.forVaultKey(wrap.keyId).createUnwrapCipher(wrap.bytes)
            }
        }.getOrNull() ?: return cancelAndFinish()
        challenge = prepared

        val review = runCatching { prepared.review() }.getOrNull() ?: return cancelAndFinish()
        val canonicalOrigin = (OriginMatcher.canonicalize(review.origin, allowDevLocalhost = false)
            as? OriginValidationResult.Valid)?.origin ?: return cancelAndFinish()
        val mode = if (review.mode == VaultRepository.AutomaticWriteMode.CREATE) {
            SaveReviewMode.CREATE
        } else {
            SaveReviewMode.REPLACE
        }

        lifecycleScope.launch {
            runtime.reviewClosed.collect { closedId ->
                if (closedId == reviewToken && !completed && !finishing) {
                    revealController.remask()
                    activePrompt?.cancelAuthentication()
                    completed = true
                    outcomeTitle = "Password not saved"
                    outcomeMessage = "LocalPass did not save this password because the save request expired or was cancelled."
                }
            }
        }

        val preview = SaveCandidatePreview { block ->
            prepared.reviewValue { bytes -> withDecodedChars(bytes, block) }
        }

        setContent {
            LocalPassTheme {
                val message = outcomeMessage
                if (message != null) {
                    Column(
                        modifier = Modifier.fillMaxSize().padding(20.dp),
                        verticalArrangement = Arrangement.spacedBy(16.dp)
                    ) {
                        Text(outcomeTitle ?: "Password save", style = MaterialTheme.typography.headlineMedium)
                        Text(message, style = MaterialTheme.typography.bodyLarge)
                        LocalPassButton(
                            onClick = { finish() },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Close")
                        }
                    }
                } else {
                    SaveReviewScreen(
                        origin = canonicalOrigin,
                        account = review.username,
                        source = review.source,
                        operation = mode,
                        preview = preview,
                        revealController = revealController,
                        onApproveWithBiometric = { approveSave(reviewToken, prepared, canonicalOrigin.canonicalString) },
                        onCancel = { cancelAndFinish() }
                    )
                }
            }
        }
    }

    private fun approveSave(
        reviewToken: String,
        prepared: VaultRepository.AutomaticWriteChallenge,
        originLabel: String,
    ) {
        revealController.remask()
        if (completed || finishing) return
        val bioLease = surfaceLease?.tryAcquireBiometric() ?: return
        biometricLease = bioLease

        val prompt = BiometricPrompt(
            this,
            ContextCompat.getMainExecutor(this),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    biometricLease?.close()
                    biometricLease = null
                    activePrompt = null
                    if (!completed && !finishing) cancelAndFinish()
                }

                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    biometricLease?.close()
                    biometricLease = null
                    activePrompt = null
                    if (isFinishing || isDestroyed || completed || finishing) return
                    val authedCipher = result.cryptoObject?.cipher ?: return cancelAndFinish()
                    finishing = true
                    lifecycleScope.launch {
                        val outcome = try {
                            withContext(Dispatchers.IO) {
                                runtime.browserSaveCoordinator.finishReview(
                                    token = reviewToken,
                                    challenge = prepared,
                                    authenticatedCipher = authedCipher,
                                    serviceConfirmed = true,
                                    valueConfirmed = true,
                                )
                            }
                        } finally {
                            finishing = false
                        }
                        completed = true
                        challenge = null
                        when (outcome) {
                            VaultRepository.AutomaticWriteResult.DONE -> {
                                setResult(Activity.RESULT_OK)
                                outcomeTitle = "Password saved"
                                outcomeMessage = "Password saved to your vault."
                            }
                            VaultRepository.AutomaticWriteResult.NOT_SAVED -> {
                                outcomeTitle = "Password not saved"
                                outcomeMessage = "LocalPass did not save this password."
                            }
                            VaultRepository.AutomaticWriteResult.UNKNOWN -> {
                                outcomeTitle = "Save outcome uncertain"
                                outcomeMessage = "Save outcome is uncertain. Open LocalPass, unlock your vault, and verify whether the password was saved before retrying."
                            }
                        }
                    }
                }
            }
        )
        activePrompt = prompt

        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Save Password")
            .setSubtitle(originLabel)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(prepared.cipher))
    }

    private fun cancelAndFinish() {
        revealController.remask()
        if (!completed) {
            completed = true
            token?.let { runtime.browserSaveCoordinator.cancel(it) }
            challenge?.close()
            challenge = null
        }
        finish()
    }

    override fun dispatchTouchEvent(event: MotionEvent): Boolean {
        if (SensitiveWindow.rejectTouch(event, revealController::remask)) return true
        return super.dispatchTouchEvent(event)
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (!hasFocus) revealController.remask()
    }

    override fun onStop() {
        revealController.remask()
        activePrompt?.cancelAuthentication()
        if (!completed && !finishing) {
            completed = true
            token?.let { runtime.browserSaveCoordinator.cancel(it) }
            challenge?.close()
            challenge = null
            finish()
        }
        super.onStop()
    }

    override fun onDestroy() {
        revealController.remask()
        activePrompt?.cancelAuthentication()
        activePrompt = null
        biometricLease?.close()
        biometricLease = null
        if (!completed && !finishing) {
            completed = true
            token?.let { runtime.browserSaveCoordinator.cancel(it) }
            challenge?.close()
            challenge = null
        }
        surfaceLease?.close()
        surfaceLease = null
        super.onDestroy()
    }

    private fun withDecodedChars(bytes: ByteArray, block: (CharArray) -> Unit) {
        val decoded = Charsets.UTF_8.newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
        val chars = CharArray(decoded.remaining())
        try {
            decoded.get(chars)
            block(chars)
        } finally {
            chars.fill('\u0000')
            if (decoded.hasArray()) decoded.array().fill('\u0000')
        }
    }

    companion object {
        const val EXTRA_TOKEN = "com.localpass.browser_save.review_token"
    }
}
