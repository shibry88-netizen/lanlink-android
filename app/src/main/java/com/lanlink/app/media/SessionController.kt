package com.lanlink.app.media

import com.lanlink.app.protocol.Envelope
import com.lanlink.app.protocol.FrameCodec
import com.lanlink.app.protocol.WireCodec
import org.json.JSONObject
import java.net.InetAddress
import java.net.Socket
import java.util.Collections
import java.util.TreeMap

/**
 * Android 会话控制器：主备双 DTLS/SRTP 通道 + RTX/NACK + 弱网判定 + 恢复确认门控。
 * 用户原设置（preferredLevel）仅由用户设置，降级绝不覆盖；恢复必须经用户确认。
 */
class SessionController(
    private val host: String,
    private val agentMediaPort: Int,
    private val controlSocket: Socket,
    shared: ByteArray,
    salt: ByteArray,
    private val onStatus: (String) -> Unit,
    private val onVideo: (ByteArray) -> Unit,
    private val onAudio: (ByteArray) -> Unit,
    private val onRecoveryPrompt: (RecoveryPromptData) -> Unit,
    private val onTierChanged: (Int, Int) -> Unit, // (activeLevel, preferredLevel)
) {
    private val primary = DtlsSrtpChannel(shared, salt, true, PRIMARY_PORT, channelId = 1)
    private val standby = DtlsSrtpChannel(shared, salt, true, STANDBY_PORT, channelId = 2)
    private val switcher = ChannelSwitcher().apply { markStandbyReady() }
    private val health = NetworkHealthMonitor(DEFAULT_PREFERRED_LEVEL)
    private val audioSink = AudioSink { onStatus(it) }
    private val tcpLock = Any()
    private var socket: Socket? = null
    private var ctrlSeq = 100L
    @Volatile private var running = false

    private var rttMs = 6
    private var jitterMs = 3
    private var bweBps = 20_000_000L
    private var lossRatio = 0.0
    private var freezeCount = 0
    private var renderedFps = 60
    private var decodeMs = 6

    fun start() {
        if (running) return
        running = true
        primary.connect(host, agentMediaPort)
        standby.connect(host, agentMediaPort + 1)
        // 备用通道预热探测帧
        standby.sendAudioFrame(byteArrayOf(0xF8.toByte(), 0xFF.toByte(), 0xFE.toByte()), 0)
        audioSink.start()
        primary.startReceiving(
            onFrame = { frame -> onVideo(frame) },
            onAudio = { opus -> audioSink.feedOpus(opus, System.currentTimeMillis() * 1000) },
            onError = { err -> onStatus(err) },
            onFeedback = { fb -> mergeFeedback(fb) },
        )
        standby.startReceiving(
            onFrame = { _ -> /* 双发窗口由去重器丢弃重复帧 */ },
            onAudio = { _ -> },
            onError = { },
            onFeedback = { fb -> mergeFeedback(fb) },
        )
        val sock = controlSocket
        sock.soTimeout = 100
        socket = sock
        onStatus("DTLS/SRTP 主备通道已建立 · 用户原设置 L${health.preferredLevel}")
        Thread({ controlLoop(sock) }, "lanlink-control").apply { isDaemon = true; start() }
    }

    private fun mergeFeedback(fb: MediaFeedback) {
        rttMs = fb.rttMs
        jitterMs = fb.jitterMs
        lossRatio = fb.lossRatio
        bweBps = fb.bweBps
        freezeCount = fb.freezeCount
        renderedFps = fb.renderedFps
        decodeMs = fb.decodeMs
        if (fb.nackSeqs.isNotEmpty()) {
            val ch = if (fb.channelId == standby.channelId) standby else primary
            ch.handleFeedback(fb)
        }
    }

    private fun sendControl(sock: Socket, kind: String, payload: JSONObject) {
        synchronized(tcpLock) {
            ctrlSeq++
            val env = Envelope(kind = kind, seq = ctrlSeq,
                tsUs = System.currentTimeMillis() * 1000L,
                payload = TreeMap<String, Any?>().apply {
                    for (k in payload.keys()) put(k, payload.get(k))
                })
            sock.getOutputStream().write(FrameCodec.encode(env))
            sock.getOutputStream().flush()
        }
    }

    private fun controlLoop(sock: Socket) {
        val buf = ByteArray(8192)
        var lastFbMs = 0L
        var lastHealthMs = 0L
        while (running) {
            val now = System.currentTimeMillis()
            try {
                val n = sock.getInputStream().read(buf)
                if (n <= 0) break
                var offset = 0
                while (offset < n) {
                    val decoded = FrameCodec.decodeOne(buf.copyOfRange(offset, n))
                        ?: break
                    offset += decoded.consumed
                    val env = decoded.envelope
                    when (env.kind) {
                        "media_feedback" -> {
                            val fb = MediaFeedback.fromJson(env.payload)
                            val ch = if (fb.channelId == standby.channelId) standby else primary
                            ch.handleFeedback(fb)
                        }
                        "video_config" -> {
                            val w = (env.payload["width"] as? Number)?.toInt() ?: 0
                            val h = (env.payload["height"] as? Number)?.toInt() ?: 0
                            val fps = (env.payload["fps"] as? Number)?.toInt() ?: 0
                            onStatus("被控端视频配置：${w}×${h} @ ${fps}fps")
                        }
                        "recovery_prompt" -> {
                            val prompt = RecoveryPromptData(
                                promptId = (env.payload["prompt_id"] as? Number)?.toInt() ?: 0,
                                preferredLevel = (env.payload["preferred_level"] as? Number)?.toInt() ?: 3,
                                activeLevel = (env.payload["active_level"] as? Number)?.toInt() ?: 2,
                                stableSeconds = (env.payload["stable_seconds"] as? Number)?.toInt() ?: 0,
                                bweBps = (env.payload["bwe_bps"] as? Number)?.toLong() ?: 0,
                                lossRatio = (env.payload["loss_ratio"] as? Number)?.toDouble() ?: 0.0,
                                rttMs = (env.payload["rtt_ms"] as? Number)?.toInt() ?: 0,
                            )
                            onRecoveryPrompt(prompt)
                        }
                        "channel_switch_req" -> switcher.startSwitch(now, 200)
                    }
                }
            } catch (_: java.net.SocketTimeoutException) {
                // 周期任务继续
            } catch (e: Exception) {
                if (running) onStatus("控制信道中断：${e.message}")
                break
            }

            switcher.tick(now)
            if (now - lastFbMs >= 100L) {
                lastFbMs = now
                val fb = primary.pollVideoFeedback(rttMs, jitterMs, renderedFps, decodeMs).copy(
                    lossRatio = lossRatio, bweBps = bweBps, freezeCount = freezeCount,
                )
                val obj = JSONObject().apply {
                    put("kind", "video")
                    put("nack_seqs", org.json.JSONArray(fb.nackSeqs))
                    put("rtt_ms", fb.rttMs)
                    put("jitter_ms", fb.jitterMs)
                    put("loss_ratio", fb.lossRatio)
                    put("freeze_count", fb.freezeCount)
                    put("rendered_fps", fb.renderedFps)
                    put("bwe_bps", fb.bweBps)
                    put("decode_ms", fb.decodeMs)
                    put("channel_id", fb.channelId)
                }
                try { sendControl(sock, "media_feedback", obj) } catch (_: Exception) { break }
            }
            if (now - lastHealthMs >= 1000L) {
                lastHealthMs = now
                val metrics = HealthMetrics(bweBps, lossRatio, rttMs, jitterMs,
                    encodeMs = 8.0, freezeCount = freezeCount,
                    renderedFps = renderedFps, decodeMs = decodeMs)
                when (val action = health.update(metrics, now)) {
                    is HealthAction.Downgrade -> {
                        onStatus("弱网自动降级 L${action.from} -> L${action.to}（${action.reason}），原设置 L${health.preferredLevel} 未变")
                        primary.requestKeyframe()
                        standby.requestKeyframe()
                        onTierChanged(health.activeLevel, health.preferredLevel)
                    }
                    is HealthAction.EmitRecoveryPrompt -> {
                        onStatus("网络已稳定 ${action.prompt.stableSeconds}s，等待用户确认是否恢复原设置")
                        onRecoveryPrompt(action.prompt)
                    }
                    HealthAction.SuggestChannelSwitch -> {
                        if (switcher.startSwitch(now, 200)) onStatus("启动主备通道热切换（双发 200ms）")
                    }
                    else -> {}
                }
            }
        }
    }

    /** 用户点击恢复弹窗后调用；仅 accept=true 且 prompt_id 匹配才恢复原档位。 */
    fun sendRecoveryDecision(prompt: RecoveryPromptData, accept: Boolean) {
        val action = health.onUserDecision(prompt.promptId, accept)
        val sock = socket ?: return
        val obj = JSONObject().apply {
            put("prompt_id", prompt.promptId)
            put("accept", accept)
            put("requested_level", health.activeLevel)
            put("decline_mode", if (accept) 0 else 0)
        }
        try {
            sendControl(sock, "recovery_decision", obj)
            if (action is HealthAction.Restore) {
                health.completeRestore()
                onStatus("用户已确认：恢复到原设置 L${health.preferredLevel}")
                onTierChanged(health.activeLevel, health.preferredLevel)
            } else {
                onStatus("用户选择保持当前档位 L${health.activeLevel}，本周期不再提示")
            }
        } catch (e: Exception) {
            onStatus("发送恢复决策失败：${e.message}")
        }
    }

    fun setPreferredLevel(level: Int): Boolean {
        if (!health.setPreferredLevel(level)) {
            onStatus("降级或待确认期间不可修改原设置")
            return false
        }
        onTierChanged(health.activeLevel, health.preferredLevel)
        return true
    }

    fun activeLevel(): Int = health.activeLevel
    fun preferredLevel(): Int = health.preferredLevel

    fun stop() {
        running = false
        try { socket?.close() } catch (_: Exception) {}
        primary.close()
        standby.close()
        audioSink.release()
    }

    companion object {
        const val PRIMARY_PORT = 47831
        const val STANDBY_PORT = 47832
        const val DEFAULT_PREFERRED_LEVEL = 3
    }
}
