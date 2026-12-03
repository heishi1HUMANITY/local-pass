package com.localpass.app.ui

import android.Manifest
import android.content.pm.PackageManager
import android.util.Size
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.draw.clip
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.google.zxing.BinaryBitmap
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.common.HybridBinarizer
import com.localpass.app.vault.PairedPcRecord
import com.localpass.app.vault.PendingPairingHandshake
import java.util.Base64
import java.util.concurrent.Executors

/**
 * QR code pairing screen using CameraX + ZXing, displaying the 6-digit SAS
 * for out-of-band confirmation before trusting the PC static key.
 */
@Composable
fun QrPairingScreen(
    pairedPcs: List<PairedPcRecord>,
    pendingHandshake: PendingPairingHandshake?,
    pairingStatus: String?,
    onQrScanned: (String) -> Unit,
    onConfirmSas: (PendingPairingHandshake) -> Unit,
    onCancelSas: () -> Unit,
    onRemovePc: (String) -> Unit,
    savePeerKeys: Set<String> = emptySet(),
    onSetPeerSaveGrant: (pcId: String, enabled: Boolean) -> Unit = { _, _ -> },
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var scanningActive by remember { mutableStateOf(false) }
    var manualInputVisible by remember { mutableStateOf(false) }
    var manualJson by remember { mutableStateOf("") }
    val listState = rememberLazyListState()

    LaunchedEffect(pendingHandshake, pairingStatus) {
        if (pendingHandshake != null || pairingStatus != null) listState.scrollToItem(0)
    }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (granted) scanningActive = true
    }

    LazyColumn(
        modifier = modifier.fillMaxSize(),
        state = listState,
        contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        if (pairingStatus != null) item { StatusNote(pairingStatus) }
        if (pendingHandshake != null) {
            item {
                Panel {
                    Text("Verify the pairing code", style = MaterialTheme.typography.headlineSmall)
                    Text(
                        "Check that ‘${pendingHandshake.qrPayload.pcName}’ shows the same six digits.",
                        style = MaterialTheme.typography.bodyMedium
                    )
                    Text(
                        text = pendingHandshake.sas.chunked(3).joinToString(" "),
                        style = MaterialTheme.typography.displaySmall,
                        fontFamily = FontFamily.Monospace,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.primary
                    )
                    LocalPassButton(
                        onClick = { onConfirmSas(pendingHandshake) },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text("Confirm match") }
                    OutlinedButton(
                        shape = MaterialTheme.shapes.extraSmall,
                        onClick = onCancelSas,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Mismatch / Cancel")
                    }
                }
            }
        } else {
            item {
                FeaturePanel(
                    title = "Pair a PC",
                    description = "Open the LocalPass browser extension on your PC and display its pairing QR code.",
                    artwork = { FeatureSymbol(Icons.Outlined.QrCodeScanner) }
                ) {
                    if (scanningActive && hasCameraPermission) {
                        QrCameraPreview(
                            onCodeDetected = { raw ->
                                scanningActive = false
                                onQrScanned(raw)
                            },
                            modifier = Modifier.fillMaxWidth().height(218.dp).clip(MaterialTheme.shapes.medium)
                        )
                        OutlinedButton(
                            shape = MaterialTheme.shapes.extraSmall,
                            onClick = { scanningActive = false },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Stop camera")
                        }
                    } else {
                        LocalPassButton(
                            onClick = {
                                if (hasCameraPermission) scanningActive = true
                                else permissionLauncher.launch(Manifest.permission.CAMERA)
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text("Scan pairing QR code")
                        }
                    }
                }
            }
            item {
                Panel {
                    Text("Pair manually", style = MaterialTheme.typography.titleMedium)
                    if (manualInputVisible) {
                        OutlinedTextField(
                            value = manualJson,
                            onValueChange = { manualJson = it },
                            label = { Text("Pairing JSON") },
                            maxLines = 3,
                            modifier = Modifier.fillMaxWidth()
                        )
                        LocalPassButton(
                            onClick = { onQrScanned(manualJson.trim()) },
                            enabled = manualJson.isNotBlank(),
                            modifier = Modifier.fillMaxWidth()
                        ) { Text("Pair from JSON") }
                    } else {
                        Text(
                            "Use the pairing JSON from the extension.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                        OutlinedButton(
                            shape = MaterialTheme.shapes.extraSmall,
                            onClick = { manualInputVisible = true }
                        ) {
                            Text("Enter pairing JSON")
                        }
                    }
                }
            }
        }

        item { Text("Paired devices (${pairedPcs.size})", style = MaterialTheme.typography.titleLarge) }
        if (pairedPcs.isEmpty()) item {
            Panel { Text("No PCs paired yet.", style = MaterialTheme.typography.bodyMedium) }
        }
        items(pairedPcs, key = { it.pcId }) { pc ->
            val key = remember(pc.pcId, pc.pcPub) { Base64.getEncoder().encodeToString(pc.pcPub) }
            val saveAllowed = key in savePeerKeys
            Panel {
                Row(horizontalArrangement = Arrangement.spacedBy(10.dp), verticalAlignment = Alignment.CenterVertically) {
                    IconTile(Icons.Outlined.Laptop)
                    Column(Modifier.weight(1f)) {
                        Text(pc.pcName, style = MaterialTheme.typography.titleMedium)
                        Text(
                            pc.pcId,
                            style = MaterialTheme.typography.bodySmall,
                            fontFamily = FontFamily.Monospace,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    IconButton(onClick = { onRemovePc(pc.pcId) }) {
                        Icon(Icons.Outlined.DeleteOutline, contentDescription = "Unpair PC")
                    }
                }
                HorizontalDivider(color = MaterialTheme.colorScheme.outlineVariant)
                Row(
                    modifier = Modifier.fillMaxWidth()
                        .toggleable(value = saveAllowed, role = Role.Switch, onValueChange = { onSetPeerSaveGrant(pc.pcId, it) })
                        .padding(vertical = 4.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                        Text("Allow password saving", style = MaterialTheme.typography.titleSmall)
                        Text(
                            "Let this PC propose passwords for you to review.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.onSurfaceVariant
                        )
                    }
                    Switch(checked = saveAllowed, onCheckedChange = null)
                }
            }
        }
    }
}

@Composable
private fun QrCameraPreview(
    onCodeDetected: (String) -> Unit,
    modifier: Modifier = Modifier
) {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val previewView = remember { PreviewView(context) }
    val latestOnCodeDetected by rememberUpdatedState(onCodeDetected)

    DisposableEffect(lifecycleOwner, previewView) {
        val mainExecutor = ContextCompat.getMainExecutor(context)
        val analyzerExecutor = Executors.newSingleThreadExecutor()
        val cameraProviderFuture = ProcessCameraProvider.getInstance(context)
        val reader = MultiFormatReader()
        val preview = Preview.Builder().build().also {
            it.surfaceProvider = previewView.surfaceProvider
        }
        @Suppress("DEPRECATION")
        val analysis = ImageAnalysis.Builder()
            .setTargetResolution(Size(1280, 720))
            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
            .build()

        var provider: ProcessCameraProvider? = null
        var disposed = false
        var dispatched = false

        analysis.setAnalyzer(analyzerExecutor) { imageProxy ->
            try {
                if (!dispatched) {
                    decodeQrFromImageProxy(reader, imageProxy)?.let { qr ->
                        dispatched = true
                        mainExecutor.execute {
                            if (!disposed) latestOnCodeDetected(qr)
                        }
                    }
                }
            } finally {
                imageProxy.close()
            }
        }

        cameraProviderFuture.addListener({
            if (!disposed) {
                runCatching {
                    val cameraProvider = cameraProviderFuture.get()
                    provider = cameraProvider
                    cameraProvider.bindToLifecycle(
                        lifecycleOwner,
                        CameraSelector.DEFAULT_BACK_CAMERA,
                        preview,
                        analysis
                    )
                }
            }
        }, mainExecutor)

        onDispose {
            disposed = true
            analysis.clearAnalyzer()
            runCatching { provider?.unbind(preview, analysis) }
            analyzerExecutor.shutdown()
        }
    }

    AndroidView(
        factory = { previewView },
        modifier = modifier
    )
}

private fun decodeQrFromImageProxy(reader: MultiFormatReader, image: ImageProxy): String? {
    val plane = image.planes.firstOrNull() ?: return null
    val buffer = plane.buffer
    val data = ByteArray(buffer.remaining())
    buffer.get(data)
    val source = PlanarYUVLuminanceSource(
        data,
        plane.rowStride,
        image.height,
        0,
        0,
        image.width,
        image.height,
        false
    )
    val bitmap = BinaryBitmap(HybridBinarizer(source))
    return try {
        reader.decode(bitmap).text
    } catch (_: Exception) {
        null
    } finally {
        reader.reset()
    }
}
