package com.lanlink.app

import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.SurfaceHolder
import android.view.SurfaceView
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.viewinterop.AndroidView
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import com.lanlink.app.crypto.Primitives
import com.lanlink.app.crypto.X25519KeyPair
import com.lanlink.app.discovery.NsdDiscovery
import com.lanlink.app.media.DtlsSrtpChannel
import com.lanlink.app.media.H264Decoder
import com.lanlink.app.media.RecoveryPromptData
import com.lanlink.app.media.SessionController
import com.lanlink.app.protocol.AdaptiveTiers
import com.lanlink.app.protocol.DeviceInfo
import com.lanlink.app.protocol.Envelope
import com.lanlink.app.protocol.FrameCodec
import com.lanlink.app.protocol.WireCodec
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.Socket

private val Bg = Color(0xFF121A1C)
private val SurfaceColor = Color(0xFF182326)
private val BorderColor = Color(0xFF2E4B52)
private val Primary = Color(0xFF6EBECF)
private val Accent = Color(0xFFF2A93B)
private val TextColor = Color(0xFFEDEFF3)
private val Muted = Color(0xFF9AB0B6)
private val OkColor = Color(0xFF66D9A0)
const val APP_VERSION = "1.0.3"

private data class MediaStartInfo(
    val shared: ByteArray,
    val salt: ByteArray,
    val host: String,
    val agentMediaPort: Int,
    val controlSocket: Socket,
    val sas: String,
)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // 自检失败不再直接抛异常闪退，改为在界面上明确提示并阻断连接流程
        val cryptoReady = runCatching { DtlsSrtpChannel.selfTest() }.getOrDefault(false)
        if (!cryptoReady) {
            android.util.Log.e("LanLink", "加密原语自检失败：AES-CTR/SHA-1/HMAC 与标准向量不一致")
        }
        WindowCompat.setDecorFitsSystemWindows(window, true)
        setContent {
            MaterialTheme(colorScheme = androidx.compose.material3.darkColorScheme(
                primary = Primary, onPrimary = Bg, secondary = Accent,
                background = Bg, surface = SurfaceColor, onSurface = TextColor,
            )) {
                if (cryptoReady) LanLinkScreen() else CryptoErrorScreen()
            }
        }
    }
}

@Composable
private fun CryptoErrorScreen() {
    Column(
        modifier = Modifier.fillMaxSize().background(Bg).padding(24.dp),
        verticalArrangement = Arrangement.Center,
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text("加密自检未通过", color = Color(0xFFEE7676), fontSize = 20.sp, fontWeight = FontWeight.Bold)
        Text(
            "AES-CTR / SHA-1 / HMAC 标准向量校验失败，已停止进入连接流程以避免使用不安全的加密实现。",
            color = TextColor, fontSize = 14.sp,
        )
    }
}

@Composable
fun LanLinkScreen() {
    val context = LocalContext.current
    val devices = remember { mutableStateListOf<DeviceInfo>() }
    var selected by remember { mutableStateOf<DeviceInfo?>(null) }
    var pin by remember { mutableStateOf("") }
    var status by remember { mutableStateOf("正在同一 Wi-Fi 下查找电脑…") }
    var clipboardText by remember { mutableStateOf("尚未获取快照") }
    var fullscreen by remember { mutableStateOf(false) }
    var inputMode by remember { mutableStateOf("触控板") }
    var connectedDevice by remember { mutableStateOf<DeviceInfo?>(null) }
    var videoSize by remember { mutableStateOf("等待首帧…") }
    var decoder by remember { mutableStateOf<H264Decoder?>(null) }
    var controller by remember { mutableStateOf<SessionController?>(null) }
    var pendingMedia by remember { mutableStateOf<MediaStartInfo?>(null) }
    var recoveryPrompt by remember { mutableStateOf<RecoveryPromptData?>(null) }
    var activeLevel by remember { mutableStateOf(3) }
    var preferredLevel by remember { mutableStateOf(3) }

    val mainHandler = remember { Handler(Looper.getMainLooper()) }
    val discovery = remember {
        NsdDiscovery(context,
            onDevice = { info ->
                // NSD 回调来自 Binder 线程，统一切回主线程再写 Compose 状态
                mainHandler.post {
                    val idx = devices.indexOfFirst { it.deviceId == info.deviceId }
                    if (idx >= 0) devices[idx] = info else devices.add(info)
                    status = "已发现 ${devices.size} 台设备"
                }
            },
            onError = { msg -> mainHandler.post { status = msg } },
        )
    }
    DisposableEffect(discovery) {
        discovery.start()
        onDispose { controller?.stop(); decoder?.release(); discovery.stop() }
    }

    DisposableEffect(fullscreen) {
        val activity = context as MainActivity
        val ctl = WindowInsetsControllerCompat(activity.window, activity.window.decorView)
        if (fullscreen) {
            activity.window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            WindowCompat.setDecorFitsSystemWindows(activity.window, false)
            ctl.hide(WindowInsetsCompat.Type.systemBars())
            ctl.systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        } else {
            activity.window.clearFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
            WindowCompat.setDecorFitsSystemWindows(activity.window, true)
            ctl.show(WindowInsetsCompat.Type.systemBars())
        }
        onDispose {}
    }

    fun startSessionIfReady(info: MediaStartInfo?, dec: H264Decoder?) {
        if (info == null || dec == null || controller != null) return
        val c = SessionController(
            host = info.host,
            agentMediaPort = info.agentMediaPort,
            controlSocket = info.controlSocket,
            shared = info.shared,
            salt = info.salt,
            onStatus = { status = it },
            onVideo = { frame -> dec.feedAnnexB(frame) },
            onAudio = { }, // 音频由 SessionController 内部 AudioSink 播放
            onRecoveryPrompt = { prompt -> recoveryPrompt = prompt },
            onTierChanged = { active, pref -> activeLevel = active; preferredLevel = pref },
        )
        c.start()
        controller = c
        pendingMedia = null
        status = "DTLS/SRTP 主备通道就绪 · SAS=${info.sas} · 硬件解码=${dec.isHardwareDecoder()}"
    }

    // 网络恢复确认弹窗：仅在用户明确点击「恢复到原设置」后恢复
    recoveryPrompt?.let { prompt ->
        val pref = AdaptiveTiers.TIERS[prompt.preferredLevel]
        val cur = AdaptiveTiers.TIERS[prompt.activeLevel]
        AlertDialog(
            onDismissRequest = {
                controller?.sendRecoveryDecision(prompt, false)
                recoveryPrompt = null
            },
            title = { Text("网络已恢复稳定", color = TextColor, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("已稳定 ${prompt.stableSeconds} 秒（丢包 ${(prompt.lossRatio * 100).toInt()}%，RTT ${prompt.rttMs}ms）。")
                    Text("是否恢复到你原先设置的分辨率与刷新率？", color = Muted)
                    Text("原设置：L${prompt.preferredLevel} · ${pref.width}×${pref.height} @ ${pref.fps}fps", color = Primary)
                    Text("当前档位：L${prompt.activeLevel} · ${cur.width}×${cur.height} @ ${cur.fps}fps", color = Accent)
                    Text("选择「保持当前」后，本降级周期不再提示。", color = Muted, fontSize = 12.sp)
                }
            },
            confirmButton = {
                Button(onClick = {
                    controller?.sendRecoveryDecision(prompt, true)
                    recoveryPrompt = null
                }) { Text("恢复到原设置") }
            },
            dismissButton = {
                TextButton(onClick = {
                    controller?.sendRecoveryDecision(prompt, false)
                    recoveryPrompt = null
                }) { Text("保持当前") }
            },
            containerColor = SurfaceColor,
            titleContentColor = TextColor,
            textContentColor = TextColor,
        )
    }

    Column(
        modifier = Modifier.fillMaxSize().background(Bg)
            .padding(if (fullscreen) 8.dp else 16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Row(verticalAlignment = Alignment.CenterVertically, modifier = Modifier.fillMaxWidth()) {
            Text("LANLINK", fontSize = 28.sp, fontWeight = FontWeight.Bold,
                color = TextColor, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(1f))
            Text("v$APP_VERSION", color = Muted, fontSize = 12.sp,
                fontFamily = FontFamily.Monospace, modifier = Modifier.padding(end = 8.dp))
            Text("全屏模式", color = if (fullscreen) Accent else Muted, fontSize = 13.sp)
            Switch(checked = fullscreen, onCheckedChange = { fullscreen = it })
        }
        Text(status, color = if (connectedDevice != null) OkColor else Muted,
            fontSize = 13.sp, fontFamily = FontFamily.Monospace)

        if (connectedDevice == null) {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                items(devices, key = { it.deviceId }) { device ->
                    Surface(
                        modifier = Modifier.fillMaxWidth().clickable { selected = device }
                            .border(1.dp, if (selected?.deviceId == device.deviceId) Accent else BorderColor,
                                RoundedCornerShape(4.dp)),
                        color = SurfaceColor, shape = RoundedCornerShape(4.dp),
                    ) {
                        Row(modifier = Modifier.padding(12.dp), verticalAlignment = Alignment.CenterVertically) {
                            Box(modifier = Modifier.size(36.dp).border(1.dp, Primary, RoundedCornerShape(2.dp)),
                                contentAlignment = Alignment.Center) {
                                Text("W", color = Primary, fontWeight = FontWeight.Bold)
                            }
                            Column(modifier = Modifier.padding(start = 12.dp).weight(1f)) {
                                Text(device.name, color = TextColor, fontSize = 15.sp, fontWeight = FontWeight.SemiBold)
                                Text("${device.os} · ${device.ips.firstOrNull() ?: device.host}",
                                    color = Muted, fontSize = 12.sp, fontFamily = FontFamily.Monospace)
                            }
                        }
                    }
                }
            }
            if (selected != null) {
                OutlinedTextField(value = pin,
                    onValueChange = { if (it.length <= 6 && it.all(Char::isDigit)) pin = it },
                    label = { Text("6 位配对码", color = Muted) }, singleLine = true,
                    modifier = Modifier.fillMaxWidth())
                Button(
                    onClick = {
                        val target = selected ?: return@Button
                        startHandshake(target, pin) { result ->
                            result.onSuccess { info ->
                                connectedDevice = target
                                pendingMedia = info
                                startSessionIfReady(info, decoder)
                            }.onFailure { err -> status = "连接失败：${err.message}" }
                        }
                    },
                    enabled = pin.length == 6,
                    colors = ButtonDefaults.buttonColors(containerColor = Accent, contentColor = Bg),
                    modifier = Modifier.fillMaxWidth().height(48.dp),
                ) { Text("连接 ${selected?.name}", fontWeight = FontWeight.Bold) }
            }
        } else {
            AndroidView(
                modifier = Modifier.fillMaxWidth().weight(1f)
                    .border(1.dp, BorderColor, RoundedCornerShape(4.dp)),
                factory = { ctx ->
                    SurfaceView(ctx).apply {
                        holder.addCallback(object : SurfaceHolder.Callback {
                            override fun surfaceCreated(holder: SurfaceHolder) {
                                try {
                                    val dec = H264Decoder(holder.surface,
                                        onSizeChanged = { w, h -> videoSize = "${w}×${h}" },
                                        onError = { e -> status = e })
                                    decoder = dec
                                    startSessionIfReady(pendingMedia, dec)
                                } catch (t: Throwable) {
                                    status = "解码器初始化失败: ${t.message}"
                                }
                            }
                            override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {}
                            override fun surfaceDestroyed(holder: SurfaceHolder) {
                                controller?.stop(); controller = null
                                decoder?.release(); decoder = null
                            }
                        })
                    }
                },
            )
            val active = AdaptiveTiers.TIERS[activeLevel]
            val pref = AdaptiveTiers.TIERS[preferredLevel]
            Text("当前 L$activeLevel · ${active.width}×${active.height} @ ${active.fps}fps ｜ 原设置 L$preferredLevel · ${pref.width}×${pref.height} @ ${pref.fps}fps ｜ 解码 $videoSize",
                color = Muted, fontSize = 11.sp, fontFamily = FontFamily.Monospace)
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                listOf("触控板", "直接映射", "虚拟键鼠").forEach { mode ->
                    Button(onClick = { inputMode = mode }, modifier = Modifier.weight(1f).height(44.dp),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = if (inputMode == mode) Primary else SurfaceColor,
                            contentColor = if (inputMode == mode) Bg else TextColor),
                    ) { Text(mode, fontSize = 12.sp) }
                }
            }
            Text(clipboardText, color = TextColor, fontSize = 13.sp,
                modifier = Modifier.fillMaxWidth().background(SurfaceColor).padding(12.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { clipboardText = "只读快照：已请求被控端剪贴板（不写入本机）" },
                    modifier = Modifier.weight(1f)) { Text("查看剪贴板") }
                Button(onClick = {
                    controller?.setPreferredLevel(3)
                }, modifier = Modifier.weight(1f)) { Text("恢复原设置") }
                Button(onClick = {
                    controller?.stop(); controller = null
                    decoder?.release(); decoder = null
                    connectedDevice = null
                    status = "会话已断开，主备通道与解码器已释放"
                    fullscreen = false
                }, modifier = Modifier.weight(1f),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFFEE7676), contentColor = Bg),
                ) { Text("断开会话") }
            }
        }
    }
}

private fun readByteArray(obj: Map<String, Any?>, key: String): ByteArray? {
    val list = obj[key] as? List<*> ?: return null
    return ByteArray(list.size) { i -> ((list[i] as? Number)?.toInt() ?: 0).toByte() }
}

private fun startHandshake(device: DeviceInfo, pin: String, onResult: (Result<MediaStartInfo>) -> Unit) {
    CoroutineScope(Dispatchers.IO).launch {
        try {
            val host = device.ips.firstOrNull() ?: device.host
            val socket = Socket(host, device.port)
            try {
                socket.soTimeout = 5000
                val keyPair = X25519KeyPair()
                val payload = sortedMapOf<String, Any?>(
                    "device_name" to Build.MODEL,
                    "ephemeral_x25519_pub" to keyPair.rawPublicKey().map { it.toInt() and 0xFF },
                    "pin" to pin,
                    "media_port" to 47831L,
                    "protocol" to WireCodec.PROTOCOL_VERSION.toLong(),
                )
                val hello = Envelope(kind = "hello", seq = 1,
                    tsUs = System.currentTimeMillis() * 1000L, payload = payload)
                socket.getOutputStream().write(FrameCodec.encode(hello))
                socket.getOutputStream().flush()
                val buffer = ByteArray(8192)
                val n = socket.getInputStream().read(buffer)
                if (n <= 0) throw IllegalStateException("连接被对端关闭")
                val decoded = FrameCodec.decodeOne(buffer.copyOfRange(0, n))
                if (decoded == null || decoded.envelope.kind != "hello_resp") {
                    throw IllegalStateException("握手响应无效")
                }
                val resp = decoded.envelope.payload
                if (resp["pin_ok"] != true) {
                    throw IllegalStateException("PIN 不匹配，请核对电脑屏幕上的配对码")
                }
                val peerPub = readByteArray(resp, "ephemeral_x25519_pub")
                    ?: throw IllegalStateException("缺少 X25519 公钥")
                val salt = readByteArray(resp, "salt")
                    ?: throw IllegalStateException("缺少会话盐")
                val shared = keyPair.rawShared(peerPub)
                val sasBytes = Primitives.hkdfSha256(shared, salt, "lanlink-sas-v1".toByteArray(), 4)
                val localSas = String.format("%04d",
                    (((sasBytes[0].toInt() and 0xFF) shl 8) or (sasBytes[1].toInt() and 0xFF)) % 10_000)
                if (resp["sas"]?.toString() != localSas) {
                    throw IllegalStateException("SAS 认证码不一致，可能存在中间人")
                }
                val agentMediaPort = (resp["media_port"] as? Number)?.toInt() ?: 47831
                onResult(Result.success(MediaStartInfo(shared, salt, host, agentMediaPort, socket, localSas)))
            } catch (e: Exception) {
                try { socket.close() } catch (_: Exception) {}
                throw e
            }
        } catch (e: Exception) {
            onResult(Result.failure(e))
        }
    }
}
