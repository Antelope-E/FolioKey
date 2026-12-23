package com.antelopee.foliokey.ui.screens

import androidx.camera.core.Camera
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageAnalysis
import androidx.camera.core.Preview
import androidx.camera.core.TorchState
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.camera.view.PreviewView
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.outlined.ArrowBack
import androidx.compose.material.icons.outlined.CameraAlt
import androidx.compose.material.icons.outlined.FlashlightOff
import androidx.compose.material.icons.outlined.FlashlightOn
import androidx.compose.material.icons.outlined.PhotoLibrary
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.BlendMode
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.CompositingStrategy
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.clipRect
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.content.ContextCompat
import androidx.lifecycle.Observer
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.antelopee.foliokey.sync.QrImageDecoder
import com.antelopee.foliokey.ui.theme.LocalFolioKeyColors
import kotlinx.coroutines.delay
import java.util.concurrent.Executor
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import kotlin.math.PI
import kotlin.math.sin

enum class QrScanMode {
    ADD_ACCOUNT,
    PAIR_DESKTOP,
}

@Composable
fun QrScannerScreen(
    mode: QrScanMode,
    hasCameraPermission: Boolean,
    canRequestPermission: Boolean,
    resetNonce: Int,
    onBack: () -> Unit,
    onRequestCameraPermission: () -> Unit,
    onOpenAppSettings: () -> Unit,
    onPickImageFromGallery: () -> Unit,
    onQrDecoded: (String) -> Unit,
) {
    val fk = LocalFolioKeyColors.current
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val mainExecutor = remember(context) { ContextCompat.getMainExecutor(context) }
    val latestOnDecoded by rememberUpdatedState(onQrDecoded)

    val scanHandled = remember { AtomicBoolean(false) }
    var boundCamera by remember { mutableStateOf<Camera?>(null) }
    var hasFlashUnit by remember { mutableStateOf(false) }
    var torchEnabled by remember { mutableStateOf(false) }
    var cameraBindFailed by remember { mutableStateOf(false) }

    LaunchedEffect(resetNonce) {
        if (resetNonce > 0) {
            delay(1_200L)
            scanHandled.set(false)
        }
    }

    val previewView = remember(context) {
        PreviewView(context).apply {
            // COMPATIBLE forces TextureView so FLAG_SECURE covers camera preview properly.
            implementationMode = PreviewView.ImplementationMode.COMPATIBLE
            scaleType = PreviewView.ScaleType.FILL_CENTER
        }
    }

    if (hasCameraPermission) {
        DisposableEffect(lifecycleOwner, previewView) {
            val disposed = AtomicBoolean(false)
            val yBufferRef = AtomicReference<ByteArray?>(null)
            var activeProvider: ProcessCameraProvider? = null
            var activeAnalysis: ImageAnalysis? = null
            var observedCamera: Camera? = null
            val torchObserver = Observer<Int> { state ->
                if (!disposed.get()) {
                    torchEnabled = (state == TorchState.ON)
                }
            }
            val analyzerExecutor = ThreadPoolExecutor(
                1,
                1,
                0L,
                TimeUnit.MILLISECONDS,
                LinkedBlockingQueue(),
                ThreadPoolExecutor.DiscardPolicy(),
            )
            val safeAnalyzerExecutor = Executor { task ->
                if (!disposed.get()) {
                    runCatching { analyzerExecutor.execute(task) }
                }
            }
            val reader = QrImageDecoder.createQrReader()
            val cameraProviderFuture = runCatching {
                ProcessCameraProvider.getInstance(context)
            }.onFailure {
                cameraBindFailed = true
            }.getOrNull()

            cameraProviderFuture?.addListener(
                {
                    if (disposed.get()) return@addListener
                    runCatching {
                        val provider = cameraProviderFuture.get()
                        activeProvider = provider
                        val preview = Preview.Builder().build().also {
                            it.surfaceProvider = previewView.surfaceProvider
                        }
                        val analysis = ImageAnalysis.Builder()
                            .setBackpressureStrategy(ImageAnalysis.STRATEGY_KEEP_ONLY_LATEST)
                            .setOutputImageFormat(ImageAnalysis.OUTPUT_IMAGE_FORMAT_YUV_420_888)
                            .build()
                            .apply {
                                setAnalyzer(safeAnalyzerExecutor) { imageProxy ->
                                    try {
                                        if (!disposed.get() && !scanHandled.get()) {
                                            val yPlane = imageProxy.planes.firstOrNull()
                                            if (yPlane != null) {
                                                val text = QrImageDecoder.decodeYPlane(
                                                    yBuffer = yPlane.buffer,
                                                    rowStride = yPlane.rowStride,
                                                    width = imageProxy.width,
                                                    height = imageProxy.height,
                                                    reader = reader,
                                                    reusableBuffer = yBufferRef,
                                                )
                                                if (!text.isNullOrBlank() &&
                                                    scanHandled.compareAndSet(false, true)
                                                ) {
                                                    mainExecutor.execute {
                                                        if (!disposed.get()) {
                                                            latestOnDecoded(text)
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    } catch (_: Throwable) {
                                        // Ignore single-frame decoding or OEM buffer glitches.
                                    } finally {
                                        runCatching { imageProxy.close() }
                                    }
                                }
                            }
                        activeAnalysis = analysis

                        provider.unbindAll()
                        val camera = provider.bindToLifecycle(
                            lifecycleOwner,
                            CameraSelector.DEFAULT_BACK_CAMERA,
                            preview,
                            analysis,
                        )
                        observedCamera?.cameraInfo?.torchState?.removeObserver(torchObserver)
                        observedCamera = camera
                        camera.cameraInfo.torchState.observe(lifecycleOwner, torchObserver)
                        boundCamera = camera
                        hasFlashUnit = camera.cameraInfo.hasFlashUnit()
                        cameraBindFailed = false
                    }.onFailure {
                        cameraBindFailed = true
                    }
                },
                mainExecutor,
            )

            onDispose {
                disposed.set(true)
                runCatching { observedCamera?.cameraInfo?.torchState?.removeObserver(torchObserver) }
                observedCamera = null
                yBufferRef.set(null)
                boundCamera = null
                hasFlashUnit = false
                torchEnabled = false
                runCatching { activeAnalysis?.clearAnalyzer() }
                activeAnalysis = null
                runCatching { activeProvider?.unbindAll() }
                activeProvider = null
                runCatching { analyzerExecutor.shutdown() }
            }
        }
    }

    val titleText = when (mode) {
        QrScanMode.ADD_ACCOUNT -> "扫码添加账号"
        QrScanMode.PAIR_DESKTOP -> "扫码配对电脑"
    }
    val hintText = when (mode) {
        QrScanMode.ADD_ACCOUNT -> "将 2FA 二维码或电脑端配对码放入取景框"
        QrScanMode.PAIR_DESKTOP -> "扫描 FolioKey 桌面端显示的配对二维码"
    }

    Scaffold(
        containerColor = if (hasCameraPermission && !cameraBindFailed) Color.Black else fk.canvas,
    ) { innerPadding ->
        Box(modifier = Modifier.fillMaxSize()) {
            if (hasCameraPermission && !cameraBindFailed) {
                AndroidView(
                    factory = { previewView },
                    modifier = Modifier.fillMaxSize(),
                )

                ScannerViewfinderOverlay(
                    accentColor = fk.accent,
                    modifier = Modifier.fillMaxSize(),
                )
            } else {
                CameraPermissionFallbackView(
                    cameraBindFailed = cameraBindFailed,
                    canRequestPermission = canRequestPermission,
                    onRequestCameraPermission = onRequestCameraPermission,
                    onOpenAppSettings = onOpenAppSettings,
                    modifier = Modifier
                        .fillMaxSize()
                        .padding(innerPadding),
                )
            }

            // Top transparent overlay bar
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier
                    .fillMaxWidth()
                    .statusBarsPadding()
                    .padding(horizontal = 12.dp, vertical = 10.dp),
            ) {
                val barFg = if (hasCameraPermission && !cameraBindFailed) Color.White else fk.textPrimary
                val barBg = if (hasCameraPermission && !cameraBindFailed) {
                    Color.Black.copy(alpha = 0.42f)
                } else {
                    fk.card
                }
                Surface(
                    color = barBg,
                    shape = CircleShape,
                ) {
                    IconButton(onClick = onBack) {
                        Icon(
                            imageVector = Icons.AutoMirrored.Outlined.ArrowBack,
                            contentDescription = "返回",
                            tint = barFg,
                        )
                    }
                }
                Spacer(modifier = Modifier.width(12.dp))
                Text(
                    text = titleText,
                    color = barFg,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f),
                )
                if (hasCameraPermission && !cameraBindFailed && hasFlashUnit) {
                    Surface(
                        color = barBg,
                        shape = CircleShape,
                    ) {
                        IconButton(
                            onClick = {
                                val next = !torchEnabled
                                boundCamera?.cameraControl?.enableTorch(next)
                            },
                        ) {
                            Icon(
                                imageVector = if (torchEnabled) {
                                    Icons.Outlined.FlashlightOn
                                } else {
                                    Icons.Outlined.FlashlightOff
                                },
                                contentDescription = if (torchEnabled) "关闭手电筒" else "打开手电筒",
                                tint = if (torchEnabled) fk.warning else Color.White,
                            )
                        }
                    }
                }
            }

            // Bottom hint & always-available gallery QR button
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier
                    .align(Alignment.BottomCenter)
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(horizontal = 24.dp, vertical = 28.dp),
            ) {
                if (hasCameraPermission && !cameraBindFailed) {
                    Text(
                        text = hintText,
                        color = Color.White.copy(alpha = 0.90f),
                        fontSize = 13.sp,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(16.dp))
                }
                Surface(
                    onClick = onPickImageFromGallery,
                    color = if (hasCameraPermission && !cameraBindFailed) {
                        Color.Black.copy(alpha = 0.56f)
                    } else {
                        fk.card
                    },
                    shape = RoundedCornerShape(999.dp),
                    modifier = Modifier.border(
                        width = 1.dp,
                        color = if (hasCameraPermission && !cameraBindFailed) {
                            Color.White.copy(alpha = 0.25f)
                        } else {
                            fk.border
                        },
                        shape = RoundedCornerShape(999.dp),
                    ),
                ) {
                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.Center,
                        modifier = Modifier.padding(horizontal = 18.dp, vertical = 11.dp),
                    ) {
                        val fg = if (hasCameraPermission && !cameraBindFailed) Color.White else fk.textPrimary
                        Icon(
                            imageVector = Icons.Outlined.PhotoLibrary,
                            contentDescription = null,
                            tint = fg,
                            modifier = Modifier.size(18.dp),
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "从相册选择图片",
                            color = fg,
                            fontSize = 13.5.sp,
                            fontWeight = FontWeight.Medium,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun ScannerViewfinderOverlay(
    accentColor: Color,
    modifier: Modifier = Modifier,
) {
    val infiniteTransition = rememberInfiniteTransition(label = "scannerBeam")
    val beamProgress by infiniteTransition.animateFloat(
        initialValue = 0f,
        targetValue = 1f,
        animationSpec = infiniteRepeatable(
            animation = tween(durationMillis = 2_000, easing = FastOutSlowInEasing),
            repeatMode = RepeatMode.Reverse,
        ),
        label = "beamY",
    )

    Canvas(
        modifier = modifier.graphicsLayer {
            compositingStrategy = CompositingStrategy.Offscreen
        },
    ) {
        val boxSide = (minOf(size.width, size.height) * 0.66f).coerceIn(200.dp.toPx(), 290.dp.toPx())
        val left = (size.width - boxSide) / 2f
        val top = (size.height - boxSide) / 2f - 28.dp.toPx()
        val cornerRad = 20.dp.toPx()

        drawRect(color = Color.Black.copy(alpha = 0.56f))
        drawRoundRect(
            color = Color.Transparent,
            topLeft = Offset(left, top),
            size = Size(boxSide, boxSide),
            cornerRadius = CornerRadius(cornerRad, cornerRad),
            blendMode = BlendMode.Clear,
        )

        val strokePx = 3.2.dp.toPx()
        val cInset = strokePx / 2f
        val l = left + cInset
        val t = top + cInset
        val r = left + boxSide - cInset
        val b = top + boxSide - cInset
        val arcR = (cornerRad - cInset).coerceAtLeast(4.dp.toPx())
        val arm = 16.dp.toPx()

        // Seamless rounded L-shaped corners with continuous arc paths
        val cornerStroke = Stroke(
            width = strokePx,
            cap = StrokeCap.Round,
            join = StrokeJoin.Round,
        )
        val cornersPath = Path().apply {
            // Top-left
            moveTo(l, t + arcR + arm)
            lineTo(l, t + arcR)
            arcTo(
                rect = Rect(l, t, l + 2f * arcR, t + 2f * arcR),
                startAngleDegrees = 180f,
                sweepAngleDegrees = 90f,
                forceMoveTo = false,
            )
            lineTo(l + arcR + arm, t)

            // Top-right
            moveTo(r - arcR - arm, t)
            lineTo(r - arcR, t)
            arcTo(
                rect = Rect(r - 2f * arcR, t, r, t + 2f * arcR),
                startAngleDegrees = 270f,
                sweepAngleDegrees = 90f,
                forceMoveTo = false,
            )
            lineTo(r, t + arcR + arm)

            // Bottom-right
            moveTo(r, b - arcR - arm)
            lineTo(r, b - arcR)
            arcTo(
                rect = Rect(r - 2f * arcR, b - 2f * arcR, r, b),
                startAngleDegrees = 0f,
                sweepAngleDegrees = 90f,
                forceMoveTo = false,
            )
            lineTo(r - arcR - arm, b)

            // Bottom-left
            moveTo(l + arcR + arm, b)
            lineTo(l + arcR, b)
            arcTo(
                rect = Rect(l, b - 2f * arcR, l + 2f * arcR, b),
                startAngleDegrees = 90f,
                sweepAngleDegrees = 90f,
                forceMoveTo = false,
            )
            lineTo(l, b - arcR - arm)
        }
        drawPath(
            path = cornersPath,
            color = accentColor,
            style = cornerStroke,
        )

        // Smooth reverse light band with soft trailing gradient
        val beamInset = 18.dp.toPx()
        val beamY = top + beamInset + (boxSide - beamInset * 2f) * beamProgress
        val edgeAlpha = sin(beamProgress * PI).toFloat().coerceIn(0.28f, 1f)
        val bandHalfHeight = 18.dp.toPx()

        clipRect(
            left = left + 8.dp.toPx(),
            top = top + 8.dp.toPx(),
            right = left + boxSide - 8.dp.toPx(),
            bottom = top + boxSide - 8.dp.toPx(),
        ) {
            drawRect(
                brush = Brush.verticalGradient(
                    colors = listOf(
                        Color.Transparent,
                        accentColor.copy(alpha = 0.22f * edgeAlpha),
                        Color.Transparent,
                    ),
                    startY = beamY - bandHalfHeight,
                    endY = beamY + bandHalfHeight,
                ),
                topLeft = Offset(left + 12.dp.toPx(), beamY - bandHalfHeight),
                size = Size(boxSide - 24.dp.toPx(), bandHalfHeight * 2f),
            )
            drawLine(
                brush = Brush.horizontalGradient(
                    colors = listOf(
                        Color.Transparent,
                        accentColor.copy(alpha = 0.92f * edgeAlpha),
                        Color.Transparent,
                    ),
                    startX = left + beamInset,
                    endX = left + boxSide - beamInset,
                ),
                start = Offset(left + beamInset, beamY),
                end = Offset(left + boxSide - beamInset, beamY),
                strokeWidth = 2.dp.toPx(),
                cap = StrokeCap.Round,
            )
        }
    }
}

@Composable
private fun CameraPermissionFallbackView(
    cameraBindFailed: Boolean,
    canRequestPermission: Boolean,
    onRequestCameraPermission: () -> Unit,
    onOpenAppSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val fk = LocalFolioKeyColors.current
    Box(
        contentAlignment = Alignment.Center,
        modifier = modifier.padding(28.dp),
    ) {
        Surface(
            color = fk.card,
            shape = RoundedCornerShape(18.dp),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, fk.border, RoundedCornerShape(18.dp)),
        ) {
            Column(
                horizontalAlignment = Alignment.CenterHorizontally,
                modifier = Modifier.padding(24.dp),
            ) {
                Icon(
                    imageVector = Icons.Outlined.CameraAlt,
                    contentDescription = null,
                    tint = fk.accent,
                    modifier = Modifier.size(44.dp),
                )
                Spacer(modifier = Modifier.height(14.dp))
                Text(
                    text = if (cameraBindFailed) "相机初始化失败" else "需要相机权限",
                    color = fk.textPrimary,
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.SemiBold,
                )
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = if (cameraBindFailed) {
                        "无法打开设备摄像头，您仍可通过下方按钮从相册选取二维码截图。"
                    } else {
                        "FolioKey 仅在本地离线识别二维码图像，不上传任何画面。您也可以直接从相册选图。"
                    },
                    color = fk.textSecondary,
                    style = MaterialTheme.typography.bodySmall,
                    textAlign = TextAlign.Center,
                )
                if (!cameraBindFailed) {
                    Spacer(modifier = Modifier.height(18.dp))
                    if (canRequestPermission) {
                        Button(
                            onClick = onRequestCameraPermission,
                            colors = ButtonDefaults.buttonColors(
                                containerColor = fk.accent,
                                contentColor = Color.White,
                            ),
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("授予相机权限")
                        }
                    } else {
                        OutlinedButton(
                            onClick = onOpenAppSettings,
                            shape = RoundedCornerShape(10.dp),
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text("前往系统设置开启权限")
                        }
                    }
                }
            }
        }
    }
}
