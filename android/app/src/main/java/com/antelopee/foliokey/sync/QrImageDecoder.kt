package com.antelopee.foliokey.sync

import android.content.ContentResolver
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.net.Uri
import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.MultiFormatReader
import com.google.zxing.PlanarYUVLuminanceSource
import com.google.zxing.RGBLuminanceSource
import com.google.zxing.common.GlobalHistogramBinarizer
import com.google.zxing.common.HybridBinarizer
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicReference

object QrImageDecoder {

    private const val MAX_GALLERY_DECODE_DIM = 1600

    private val qrHints: Map<DecodeHintType, Any> = mapOf(
        DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        DecodeHintType.TRY_HARDER to true,
        DecodeHintType.ALSO_INVERTED to true,
    )

    fun createQrReader(): MultiFormatReader = MultiFormatReader().apply {
        setHints(qrHints)
    }

    /**
     * Decodes a QR code directly from a CameraX YUV_420_888 `planes[0]` (Y luminance) buffer.
     * Copies row-by-row when `rowStride > width` to handle OEM alignment padding safely.
     */
    fun decodeYPlane(
        yBuffer: ByteBuffer,
        rowStride: Int,
        width: Int,
        height: Int,
        reader: MultiFormatReader,
        reusableBuffer: AtomicReference<ByteArray?>? = null,
    ): String? {
        if (width <= 0 || height <= 0 || rowStride < width) return null
        val totalPixelsLong = width.toLong() * height.toLong()
        if (totalPixelsLong <= 0L || totalPixelsLong > Int.MAX_VALUE.toLong()) return null

        val needed = totalPixelsLong.toInt()
        val cached = reusableBuffer?.get()
        val packed = if (cached != null && cached.size == needed) {
            cached
        } else {
            ByteArray(needed).also { reusableBuffer?.set(it) }
        }
        val src = yBuffer.duplicate()
        src.rewind()
        val limit = src.limit()
        if (limit <= 0) return null

        if (rowStride == width) {
            val toRead = minOf(src.remaining(), packed.size)
            if (toRead < width) return null
            src.get(packed, 0, toRead)
        } else {
            val limitLong = limit.toLong()
            val widthLong = width.toLong()
            val rowStrideLong = rowStride.toLong()
            for (row in 0 until height) {
                val rowOffsetLong = row.toLong() * rowStrideLong
                if (rowOffsetLong + widthLong > limitLong) break
                src.position(rowOffsetLong.toInt())
                src.get(packed, row * width, width)
            }
        }

        val source = PlanarYUVLuminanceSource(
            packed,
            width,
            height,
            0,
            0,
            width,
            height,
            false,
        )
        return try {
            runCatching { reader.decodeWithState(BinaryBitmap(HybridBinarizer(source))).text }.getOrNull()
                ?: runCatching {
                    reader.decodeWithState(BinaryBitmap(GlobalHistogramBinarizer(source))).text
                }.getOrNull()
        } finally {
            reader.reset()
        }
    }

    /**
     * Decodes a QR code from a gallery image URI on a background dispatcher,
     * downsampling longest edge to `<= 1600px` to guard against OOM and recycling bitmaps.
     */
    fun decodeFromUri(resolver: ContentResolver, uri: Uri): String? {
        val boundsOpts = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        resolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, boundsOpts)
        } ?: return null

        val srcW = boundsOpts.outWidth
        val srcH = boundsOpts.outHeight
        if (srcW <= 0 || srcH <= 0) return null

        var sampleSize = 1
        val longest = maxOf(srcW, srcH)
        while (longest / sampleSize > MAX_GALLERY_DECODE_DIM) {
            sampleSize *= 2
        }

        val decodeOpts = BitmapFactory.Options().apply {
            inSampleSize = sampleSize
            inPreferredConfig = Bitmap.Config.ARGB_8888
        }
        val bitmap = resolver.openInputStream(uri)?.use { stream ->
            BitmapFactory.decodeStream(stream, null, decodeOpts)
        } ?: return null

        try {
            val w = bitmap.width
            val h = bitmap.height
            if (w <= 0 || h <= 0) return null
            val pixels = IntArray(w * h)
            bitmap.getPixels(pixels, 0, w, 0, 0, w, h)
            val source = RGBLuminanceSource(w, h, pixels)
            val reader = createQrReader()
            return try {
                runCatching {
                    reader.decode(BinaryBitmap(HybridBinarizer(source)), qrHints).text
                }.getOrNull() ?: runCatching {
                    reader.decode(BinaryBitmap(GlobalHistogramBinarizer(source)), qrHints).text
                }.getOrNull()
            } finally {
                reader.reset()
            }
        } finally {
            bitmap.recycle()
        }
    }
}
