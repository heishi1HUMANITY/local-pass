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
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.KeyboardArrowRight
import androidx.compose.material.icons.outlined.DeleteOutline
import androidx.compose.material.icons.outlined.Laptop
import androidx.compose.material.icons.outlined.QrCodeScanner
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberUpdatedState
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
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

internal enum class DevicesSubpage { HUB, SCAN_QR, DETAIL }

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
    startInScan: Boolean = false,
    modifier: Modifier = Modifier
) {
    val strings = LocalAppStrings.current
    val colors = MaterialTheme.colorScheme
    val context = LocalContext.current
    var hasCameraPermission by remember {
        mutableStateOf(
            ContextCompat.checkSelfPermission(context, Manifest.permission.CAMERA) ==
                PackageManager.PERMISSION_GRANTED
        )
    }
    var subpage by remember(startInScan) {
        mutableStateOf(if (startInScan) DevicesSubpage.SCAN_QR else DevicesSubpage.HUB)
    }
    var selectedPcId by remember { mutableStateOf<String?>(null) }
    var scanningActive by remember(startInScan) { mutableStateOf(startInScan && hasCameraPermission) }
    var manualInputVisible by remember { mutableStateOf(false) }
    var manualJson by remember { mutableStateOf("") }
    var pendingUnpairPc by remember { mutableStateOf<PairedPcRecord?>(null) }

    val permissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestPermission()
    ) { granted ->
        hasCameraPermission = granted
        if (granted) {
            scanningActive = true
            subpage = DevicesSubpage.SCAN_QR
        }
    }

    if (pendingHandshake != null) {
        Column(
            modifier = modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 16.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp)
        ) {
            if (pairingStatus != null) StatusNote(pairingStatus)
            Panel {
                Text(strings.verifySasTitle, style = MaterialTheme.typography.headlineSmall)
                Text(
                    strings.verifySasDesc(pendingHandshake.qrPayload.pcName),
                    style = MaterialTheme.typography.bodyMedium
                )
                Text(
                    text = pendingHandshake.sas.chunked(3).joinToString(" "),
                    style = MaterialTheme.typography.displaySmall,
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.SemiBold,
                    color = colors.primary
                )
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    LocalPassButton(
                        onClick = {
                            subpage = DevicesSubpage.HUB
                            onConfirmSas(pendingHandshake)
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) { Text(strings.confirmMatch) }
                    LocalPassOutlinedButton(
                        onClick = {
                            subpage = DevicesSubpage.HUB
                            onCancelSas()
                        },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(strings.mismatchCancel)
                    }
                }
            }
        }
        return
    }

    when (subpage) {
        DevicesSubpage.SCAN_QR -> {
            Column(
                modifier = modifier
                    .fillMaxSize()
                    .verticalScroll(rememberScrollState())
                    .padding(horizontal = 20.dp, vertical = 12.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                BackButtonRow(onBack = {
                    scanningActive = false
                    subpage = DevicesSubpage.HUB
                })
                if (pairingStatus != null) StatusNote(pairingStatus)
                Text(strings.scanPairingQr, style = MaterialTheme.typography.headlineMedium)
                Panel {
                    if (scanningActive && hasCameraPermission) {
                        QrCameraPreview(
                            onCodeDetected = { raw ->
                                scanningActive = false
                                onQrScanned(raw)
                            },
                            modifier = Modifier.fillMaxWidth().height(230.dp).clip(MaterialTheme.shapes.medium)
                        )
                        LocalPassOutlinedButton(
                            onClick = { scanningActive = false },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text(strings.stopCamera)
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
                            Text(strings.scanPairingQr)
                        }
                    }
                }
                if (manualInputVisible) {
                    Panel {
                        Text(strings.pairManually, style = MaterialTheme.typography.titleMedium)
                        OutlinedTextField(
                            value = manualJson,
                            onValueChange = { manualJson = it },
                            label = { Text(strings.pairingJsonLabel) },
                            maxLines = 3,
                            modifier = Modifier.fillMaxWidth()
                        )
                        LocalPassButton(
                            onClick = { onQrScanned(manualJson.trim()) },
                            enabled = manualJson.isNotBlank(),
                            modifier = Modifier.fillMaxWidth()
                        ) { Text(strings.pairFromJson) }
                    }
                } else {
                    TextButton(
                        onClick = { manualInputVisible = true },
                        modifier = Modifier.align(Alignment.CenterHorizontally)
                    ) {
                        Text(strings.enterPairingJson)
                    }
                }
            }
        }

        DevicesSubpage.DETAIL -> {
            val pc = pairedPcs.firstOrNull { it.pcId == selectedPcId }
            if (pc == null) {
                subpage = DevicesSubpage.HUB
            } else {
                val key = remember(pc.pcId, pc.pcPub) { Base64.getEncoder().encodeToString(pc.pcPub) }
                val saveAllowed = key in savePeerKeys
                Column(
                    modifier = modifier
                        .fillMaxSize()
                        .verticalScroll(rememberScrollState())
                        .padding(horizontal = 20.dp, vertical = 12.dp),
                    verticalArrangement = Arrangement.spacedBy(14.dp)
                ) {
                    BackButtonRow(onBack = { subpage = DevicesSubpage.HUB })
                    if (pairingStatus != null) StatusNote(pairingStatus)
                    Text(pc.pcName, style = MaterialTheme.typography.headlineMedium)
                    Panel {
                        Text("PC ID", style = MaterialTheme.typography.labelMedium, color = colors.onSurfaceVariant)
                        Text(pc.pcId, style = MaterialTheme.typography.bodyMedium, fontFamily = FontFamily.Monospace)
                        HorizontalDivider(color = colors.outlineVariant)
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .toggleable(
                                    value = saveAllowed,
                                    role = Role.Switch,
                                    onValueChange = { onSetPeerSaveGrant(pc.pcId, it) }
                                )
                                .padding(vertical = 4.dp),
                            horizontalArrangement = Arrangement.spacedBy(12.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(strings.allowPasswordSaving, style = MaterialTheme.typography.titleSmall)
                                Text(
                                    strings.allowPasswordSavingDesc,
                                    style = MaterialTheme.typography.bodySmall,
                                    color = colors.onSurfaceVariant
                                )
                            }
                            Switch(checked = saveAllowed, onCheckedChange = null)
                        }
                    }
                    LocalPassOutlinedButton(
                        onClick = { pendingUnpairPc = pc },
                        isDestructive = true,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Icon(Icons.Outlined.DeleteOutline, contentDescription = null)
                        Spacer(Modifier.width(8.dp))
                        Text(strings.unpairPc)
                    }
                }
            }
        }

        DevicesSubpage.HUB -> {
            LazyColumn(
                modifier = modifier.fillMaxSize(),
                contentPadding = PaddingValues(horizontal = 20.dp, vertical = 16.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp)
            ) {
                if (pairingStatus != null) item { StatusNote(pairingStatus) }
                item {
                    FeaturePanel(
                        title = strings.pairPcTitle,
                        description = strings.pairPcDesc,
                        artwork = { FeatureSymbol(Icons.Outlined.QrCodeScanner) }
                    ) {
                        LocalPassButton(
                            onClick = {
                                if (hasCameraPermission) scanningActive = true
                                subpage = DevicesSubpage.SCAN_QR
                            },
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Icon(Icons.Outlined.QrCodeScanner, contentDescription = null)
                            Spacer(Modifier.width(8.dp))
                            Text(strings.scanPairingQr)
                        }
                    }
                }
                item {
                    Text(strings.pairedDevicesCount(pairedPcs.size), style = MaterialTheme.typography.titleLarge)
                }
                if (pairedPcs.isEmpty()) {
                    item {
                        Panel { Text(strings.noPcsPaired, style = MaterialTheme.typography.bodyMedium) }
                    }
                }
                items(pairedPcs, key = { it.pcId }) { pc ->
                    val key = remember(pc.pcId, pc.pcPub) { Base64.getEncoder().encodeToString(pc.pcPub) }
                    val saveAllowed = key in savePeerKeys
                    Panel(onClick = {
                        selectedPcId = pc.pcId
                        subpage = DevicesSubpage.DETAIL
                    }) {
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            horizontalArrangement = Arrangement.spacedBy(10.dp),
                            verticalAlignment = Alignment.CenterVertically
                        ) {
                            IconTile(Icons.Outlined.Laptop)
                            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
                                Text(pc.pcName, style = MaterialTheme.typography.titleMedium)
                                Text(
                                    "${pc.pcId} · ${if (saveAllowed) strings.saveAllowed else strings.fillOnly}",
                                    style = MaterialTheme.typography.bodySmall,
                                    fontFamily = FontFamily.Monospace,
                                    color = colors.onSurfaceVariant
                                )
                            }
                            Icon(
                                Icons.AutoMirrored.Outlined.KeyboardArrowRight,
                                contentDescription = null,
                                modifier = Modifier.size(20.dp),
                                tint = colors.onSurfaceVariant
                            )
                        }
                    }
                }
            }
        }
    }

    pendingUnpairPc?.let { pc ->
        LocalPassConfirmDialog(
            title = strings.unpairPcTitle,
            description = strings.unpairPcDesc,
            targetDetail = "${pc.pcName} (${pc.pcId})",
            confirmLabel = strings.unpairPc,
            onConfirm = {
                pendingUnpairPc = null
                onRemovePc(pc.pcId)
                subpage = DevicesSubpage.HUB
            },
            onDismiss = { pendingUnpairPc = null }
        )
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
