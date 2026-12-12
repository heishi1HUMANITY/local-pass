package com.localpass.app.security

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleOwner
import com.localpass.app.FillPromptHandle
import javax.crypto.Cipher
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/**
 * Context-free entry point for biometric confirmation, handed to feature ViewModels per action.
 * Implementations must bind the prompt to the supplied [Cipher] through a CryptoObject.
 */
internal interface BiometricAuthenticator {
    fun authenticate(
        title: String,
        subtitle: String,
        cipher: Cipher,
        biometricLease: AutoCloseable? = null,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit,
    ): FillPromptHandle

    suspend fun authenticateSuspend(
        surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease,
        title: String,
        subtitle: String,
        cipher: Cipher,
    ): Cipher
}

/**
 * Pure bookkeeping for in-flight prompts: whoever removes an attempt first owns its teardown,
 * so a lease is closed exactly once and a lifecycle stop can never strand a waiter.
 */
internal class BiometricAttemptRegistry {
    class Attempt(
        val cancelPrompt: () -> Unit,
        val lease: AutoCloseable?,
        val onLifecycleCancel: (String) -> Unit,
    )

    private val attempts = LinkedHashSet<Attempt>()

    fun register(attempt: Attempt) { attempts.add(attempt) }

    /** Removes a finished attempt; true when it was still active. */
    fun complete(attempt: Attempt): Boolean = attempts.remove(attempt)

    /** Caller-initiated cancel: tears the attempt down without notifying it. */
    fun cancel(attempt: Attempt) {
        if (!attempts.remove(attempt)) return
        teardown(attempt)
    }

    /** Lifecycle-driven cancel: tears down every attempt and notifies each waiter. */
    fun cancelAllAndNotify(reason: String) {
        val snapshot = attempts.toList()
        attempts.clear()
        snapshot.forEach { attempt ->
            teardown(attempt)
            runCatching { attempt.onLifecycleCancel(reason) }
        }
    }

    fun activeCount(): Int = attempts.size

    private fun teardown(attempt: Attempt) {
        runCatching { attempt.cancelPrompt() }
        runCatching { attempt.lease?.close() }
    }
}

/** Starts strong-biometric CryptoObject prompts for an activity and releases them when it stops. */
internal class BiometricAuthCoordinator(private val activity: FragmentActivity) : DefaultLifecycleObserver {
    private val registry = BiometricAttemptRegistry()

    init {
        activity.lifecycle.addObserver(this)
    }

    private fun canPrompt(): Boolean =
        activity.lifecycle.currentState.isAtLeast(Lifecycle.State.STARTED) && !activity.isFinishing && !activity.isDestroyed

    fun authenticate(
        title: String,
        subtitle: String,
        cryptoObject: BiometricPrompt.CryptoObject,
        biometricLease: AutoCloseable? = null,
        onAuthenticated: (Cipher) -> Unit,
        onError: (String) -> Unit,
    ): FillPromptHandle {
        if (!canPrompt()) {
            runCatching { biometricLease?.close() }
            onError("Activity not started")
            return FillPromptHandle { }
        }
        lateinit var attempt: BiometricAttemptRegistry.Attempt
        var prompt: BiometricPrompt? = null
        attempt = BiometricAttemptRegistry.Attempt(
            cancelPrompt = { prompt?.cancelAuthentication() },
            lease = biometricLease,
            onLifecycleCancel = onError,
        )
        registry.register(attempt)
        val created = BiometricPrompt(
            activity,
            ContextCompat.getMainExecutor(activity),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    if (!registry.complete(attempt)) return
                    runCatching { biometricLease?.close() }
                    val authenticated = result.cryptoObject?.cipher
                    if (authenticated == null) onError("Biometric CryptoObject cipher missing") else onAuthenticated(authenticated)
                }

                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                    if (!registry.complete(attempt)) return
                    runCatching { biometricLease?.close() }
                    onError(errString.toString())
                }
            }
        )
        prompt = created
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(title)
            .setSubtitle(subtitle)
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        created.authenticate(info, cryptoObject)
        return FillPromptHandle { registry.cancel(attempt) }
    }

    suspend fun authenticateSuspend(
        surfaceLease: SensitiveSurfaceCoordinator.SurfaceLease,
        title: String,
        subtitle: String,
        cryptoObject: BiometricPrompt.CryptoObject,
    ): Cipher = suspendCancellableCoroutine { continuation ->
        val bioLease = surfaceLease.tryAcquireBiometric()
        if (bioLease == null) {
            continuation.resumeWithException(IllegalStateException("Another biometric prompt is active"))
            return@suspendCancellableCoroutine
        }
        val handle = authenticate(
            title, subtitle, cryptoObject, bioLease,
            onAuthenticated = { if (continuation.isActive) continuation.resume(it) },
            onError = { if (continuation.isActive) continuation.resumeWithException(IllegalStateException(it)) },
        )
        continuation.invokeOnCancellation {
            ContextCompat.getMainExecutor(activity).execute {
                handle.cancelAuthentication()
                bioLease.close()
            }
        }
    }

    override fun onStop(owner: LifecycleOwner) {
        registry.cancelAllAndNotify("Cancelled")
    }

    override fun onDestroy(owner: LifecycleOwner) {
        registry.cancelAllAndNotify("Cancelled")
    }
}
