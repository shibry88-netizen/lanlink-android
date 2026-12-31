package com.lanlink.app.media

import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioTrack
import android.media.MediaCodec
import android.media.MediaCodecList
import android.media.MediaFormat
import java.nio.ByteBuffer

/**
 * Opus 音频帧接收与播放：优先设备 MediaCodec("audio/opus") 硬/软解为 PCM，
 * 再由 AudioTrack 播放；不支持 Opus 解码的设备安全降级为静音并回调提示，不阻塞视频。
 */
class AudioSink(private val onStatus: (String) -> Unit = {}) {
    private var codec: MediaCodec? = null
    private var track: AudioTrack? = null
    private var thread: Thread? = null
    private var running = false
    private var channels = 1
    private val sampleRate = 48000

    val supported: Boolean
        get() = try {
            MediaCodecList(MediaCodecList.ALL_CODECS).codecInfos.any { info ->
                info.supportedTypes.any { it.equals("audio/opus", ignoreCase = true) }
            }
        } catch (_: Exception) { false }

    fun start() {
        if (running) return
        if (!supported) {
            onStatus("当前设备不支持 Opus 解码，音频已静音，视频继续")
            return
        }
        try {
            val c = MediaCodec.createDecoderByType("audio/opus")
            val fmt = MediaFormat.createAudioFormat("audio/opus", sampleRate, channels)
            c.configure(fmt, null, null, 0)
            c.start()
            codec = c
            buildTrack()
            running = true
            thread = Thread({
                val info = MediaCodec.BufferInfo()
                while (running) {
                    try {
                        val outIndex = c.dequeueOutputBuffer(info, 20_000)
                        if (outIndex == MediaCodec.INFO_OUTPUT_FORMAT_CHANGED) {
                            val newFmt = c.outputFormat
                            channels = newFmt.getInteger(MediaFormat.KEY_CHANNEL_COUNT)
                            buildTrack()
                        } else if (outIndex >= 0) {
                            val buf = c.getOutputBuffer(outIndex)
                            if (buf != null && info.size > 0) {
                                buf.position(info.offset)
                                buf.limit(info.offset + info.size)
                                val pcm = ByteArray(info.size)
                                buf.get(pcm)
                                track?.write(pcm, 0, pcm.size)
                            }
                            c.releaseOutputBuffer(outIndex, false)
                        }
                    } catch (_: Exception) {
                        break
                    }
                }
            }, "lanlink-audio-out").apply { isDaemon = true; start() }
            onStatus("音频通道就绪：Opus 48kHz / $channels ch")
        } catch (e: Exception) {
            onStatus("音频初始化失败：${e.message}（视频不受影响）")
        }
    }

    private fun buildTrack() {
        val channelMask = if (channels >= 2) AudioFormat.CHANNEL_OUT_STEREO else AudioFormat.CHANNEL_OUT_MONO
        val minBuf = AudioTrack.getMinBufferSize(sampleRate, channelMask, AudioFormat.ENCODING_PCM_16BIT)
        track?.release()
        track = AudioTrack.Builder()
            .setAudioAttributes(AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_MUSIC)
                .build())
            .setAudioFormat(AudioFormat.Builder()
                .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                .setSampleRate(sampleRate)
                .setChannelMask(channelMask)
                .build())
            .setBufferSizeInBytes(minOf(minBuf * 4, 65536).coerceAtLeast(4096))
            .setTransferMode(AudioTrack.MODE_STREAM)
            .build()
            .apply { play() }
    }

    fun feedOpus(opus: ByteArray, timestampUs: Long) {
        val c = codec ?: return
        try {
            val idx = c.dequeueInputBuffer(0)
            if (idx < 0) return
            val buf: ByteBuffer = c.getInputBuffer(idx) ?: return
            buf.clear()
            buf.put(opus)
            c.queueInputBuffer(idx, 0, opus.size, timestampUs, 0)
        } catch (_: Exception) {
            // 单帧异常不中断音轨
        }
    }

    fun release() {
        running = false
        thread?.interrupt()
        thread = null
        try { codec?.stop(); codec?.release() } catch (_: Exception) {}
        try { track?.stop(); track?.release() } catch (_: Exception) {}
        codec = null
        track = null
    }
}
