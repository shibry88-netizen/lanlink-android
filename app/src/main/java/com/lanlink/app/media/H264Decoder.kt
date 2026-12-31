package com.lanlink.app.media

import android.media.MediaCodec
import android.media.MediaFormat
import android.os.Handler
import android.os.HandlerThread
import android.view.Surface
import com.lanlink.app.media.DtlsSrtpChannel.Companion.splitAnnexB
import java.util.ArrayDeque

/**
 * Android MediaCodec H.264 硬解器，输出直接渲染到 SurfaceView 的 Surface（零拷贝呈现）。
 * 采用官方 Callback 模式驱动输入/输出缓冲，处理 SPS/PPS 参数集注入与分辨率动态变化。
 */
class H264Decoder(
    surface: Surface,
    private val onSizeChanged: (Int, Int) -> Unit = { _, _ -> },
    private val onError: (String) -> Unit = {},
) {
    private data class FrameItem(val bytes: ByteArray, val codecConfig: Boolean)

    private val thread = HandlerThread("lanlink-h264-decoder").apply { start() }
    private val handler = Handler(thread.looper)
    private val lock = Any()
    private val availableInputs = ArrayDeque<Int>()
    private val pending = ArrayDeque<FrameItem>()
    private var codec: MediaCodec? = null
    private var csdSent = false
    private var frameCount = 0L
    @Volatile private var released = false

    init {
        val c = MediaCodec.createDecoderByType("video/avc")
        val fmt = MediaFormat.createVideoFormat("video/avc", 1920, 1080).apply {
            setInteger(MediaFormat.KEY_MAX_INPUT_SIZE, 4 * 1024 * 1024)
        }
        c.configure(fmt, surface, null, 0)
        c.setCallback(object : MediaCodec.Callback() {
            override fun onInputBufferAvailable(c: MediaCodec, index: Int) {
                synchronized(lock) {
                    availableInputs.addLast(index)
                    drainLocked(c)
                }
            }

            override fun onOutputBufferAvailable(c: MediaCodec, index: Int, info: MediaCodec.BufferInfo) {
                try {
                    c.releaseOutputBuffer(index, true)
                } catch (e: Exception) {
                    onError("释放输出缓冲失败: ${e.message}")
                }
            }

            override fun onOutputFormatChanged(c: MediaCodec, format: MediaFormat) {
                onSizeChanged(
                    format.getInteger(MediaFormat.KEY_WIDTH),
                    format.getInteger(MediaFormat.KEY_HEIGHT),
                )
            }

            override fun onError(c: MediaCodec, e: MediaCodec.CodecException) {
                onError("MediaCodec 错误: ${e.message}")
            }
        }, handler)
        c.start()
        codec = c
    }

    /** 输入 Annex-B 帧，自动提取 SPS/PPS 作为 CODEC_CONFIG 注入，随后送入视频帧。 */
    fun feedAnnexB(frame: ByteArray) {
        if (released) return
        val nalus = splitAnnexB(frame)
        if (nalus.isEmpty()) return
        val c = codec ?: return
        synchronized(lock) {
            if (!csdSent) {
                for (n in nalus) {
                    when (n[0].toInt() and 0x1F) {
                        7 -> pending.addLast(FrameItem(n.copyOf(), true))
                        8 -> pending.addLast(FrameItem(n.copyOf(), true))
                    }
                }
                if (pending.any { it.codecConfig }) csdSent = true
            }
            val isKeyframe = nalus.any { (it[0].toInt() and 0x1F) == 5 }
            if (isKeyframe || csdSent) {
                for (n in nalus) {
                    val type = n[0].toInt() and 0x1F
                    if (type == 7 || type == 8) continue
                    pending.addLast(FrameItem(n.copyOf(), false))
                }
            }
            drainLocked(c)
        }
    }

    private fun drainLocked(c: MediaCodec) {
        while (pending.isNotEmpty() && availableInputs.isNotEmpty()) {
            val index = availableInputs.removeFirst()
            val item = pending.removeFirst()
            try {
                val buffer = c.getInputBuffer(index) ?: return
                buffer.clear()
                buffer.put(item.bytes)
                val flags = if (item.codecConfig) MediaCodec.BUFFER_FLAG_CODEC_CONFIG else 0
                val ptsUs = if (item.codecConfig) 0L else (frameCount++ * 33_333L)
                c.queueInputBuffer(index, 0, item.bytes.size, ptsUs, flags)
            } catch (e: Exception) {
                onError("写入输入缓冲失败: ${e.message}")
                return
            }
        }
    }

    fun release() {
        if (released) return
        released = true
        synchronized(lock) {
            availableInputs.clear()
            pending.clear()
            try {
                codec?.stop()
                codec?.release()
            } catch (_: Exception) {
            }
            codec = null
        }
        thread.quitSafely()
    }

    /** 查询设备是否支持硬件 AVC 解码（用于首启提示与统计）。 */
    fun isHardwareDecoder(): Boolean {
        val count = MediaCodec.getCodecCount()
        for (i in 0 until count) {
            val info = try { MediaCodec.getCodecInfoAt(i) } catch (_: Exception) { continue }
            if (!info.isHardwareAccelerated) continue
            for (type in info.supportedTypes) {
                if (type.equals("video/avc", ignoreCase = true)) return true
            }
        }
        return false
    }
}
