package com.lanlink.app.protocol

import org.json.JSONArray
import org.json.JSONObject
import java.nio.charset.StandardCharsets
import java.util.SortedMap
import java.util.TreeMap

/**
 * 与 Rust `lanlink_core::FrameCodec` 字节级一致的控制帧编解码。
 * 帧格式：4 字节大端长度前缀 + UTF-8 JSON 信封（对象键按字典序输出）。
 */
object WireCodec {
    const val PROTOCOL_VERSION = 1
    const val MAX_FRAME_BYTES = 1024 * 1024
    const val OWNER_FORMAT = "dyn.com.lanlink.owner"
    const val CLIPBOARD_POLL_INTERVAL_MS = 333L
    const val DEFAULT_PORT = 47830

    const val TXT_VERSION = "v"
    const val TXT_DEVICE_ID = "id"
    const val TXT_NAME = "nm"
    const val TXT_OS = "os"
    const val TXT_CAPS = "cap"
    const val TXT_FINGERPRINT = "fp"
    const val TXT_TTL = "ttl"
}

data class Envelope(
    val v: Int = WireCodec.PROTOCOL_VERSION,
    val kind: String,
    val seq: Long,
    val tsUs: Long,
    val payload: SortedMap<String, Any?> = sortedMapOf(),
)

data class DeviceInfo(
    val deviceId: String,
    val name: String,
    val os: String,
    val caps: List<String>,
    val fingerprint: String,
    val host: String,
    val port: Int = WireCodec.DEFAULT_PORT,
    val ips: List<String> = emptyList(),
    val ttl: Long = 60,
) {
    fun txtMap(): Map<String, String> = sortedMapOf(
        WireCodec.TXT_VERSION to WireCodec.PROTOCOL_VERSION.toString(),
        WireCodec.TXT_DEVICE_ID to deviceId,
        WireCodec.TXT_NAME to name,
        WireCodec.TXT_OS to os,
        WireCodec.TXT_CAPS to caps.joinToString(","),
        WireCodec.TXT_FINGERPRINT to fingerprint,
        WireCodec.TXT_TTL to ttl.toString(),
    )

    companion object {
        fun fromTxt(txt: Map<String, String>, host: String, port: Int): DeviceInfo? {
            val id = txt[WireCodec.TXT_DEVICE_ID] ?: return null
            return DeviceInfo(
                deviceId = id,
                name = txt[WireCodec.TXT_NAME] ?: "未知设备",
                os = txt[WireCodec.TXT_OS] ?: "unknown",
                caps = (txt[WireCodec.TXT_CAPS] ?: "").split(',').filter { it.isNotEmpty() },
                fingerprint = txt[WireCodec.TXT_FINGERPRINT] ?: "",
                host = host,
                port = port,
                ttl = txt[WireCodec.TXT_TTL]?.toLongOrNull() ?: 60L,
            )
        }
    }
}

data class VideoTier(
    val level: Int,
    val width: Int,
    val height: Int,
    val fps: Int,
    val minBps: Long,
    val maxBps: Long,
)

/** 与 Rust `lanlink_core::TIERS` 完全一致。 */
object AdaptiveTiers {
    val TIERS = listOf(
        VideoTier(0, 960, 540, 18, 1_000_000L, 2_000_000L),
        VideoTier(1, 1280, 720, 30, 3_000_000L, 5_000_000L),
        VideoTier(2, 1920, 1080, 30, 6_000_000L, 10_000_000L),
        VideoTier(3, 1920, 1080, 60, 12_000_000L, 20_000_000L),
        VideoTier(4, 2560, 1440, 60, 25_000_000L, 40_000_000L),
    )
}

data class ClipboardOwner(
    val sessionId: String,
    val deviceId: String,
    val contentHash: String,
) {
    fun isOwn(sessionId: String, deviceId: String): Boolean =
        this.sessionId == sessionId && this.deviceId == deviceId

    fun toMap(): SortedMap<String, Any?> = sortedMapOf(
        "session_id" to sessionId,
        "device_id" to deviceId,
        "content_hash" to contentHash,
    )
}

class WireException(message: String) : Exception(message)

data class DecodedFrame(val envelope: Envelope, val consumed: Int)

object FrameCodec {
    /** 编码为 4 字节大端长度 + UTF-8 JSON；与 Rust 侧输出完全一致。 */
    fun encode(envelope: Envelope): ByteArray {
        val root: SortedMap<String, Any?> = sortedMapOf(
            "v" to envelope.v.toLong(),
            "kind" to envelope.kind,
            "seq" to envelope.seq,
            "ts_us" to envelope.tsUs,
            "payload" to envelope.payload.toSortedMap(),
        )
        val body = serialize(root).toByteArray(StandardCharsets.UTF_8)
        if (body.size > WireCodec.MAX_FRAME_BYTES) {
            throw WireException("帧体 ${body.size} 超过上限 ${WireCodec.MAX_FRAME_BYTES}")
        }
        val out = ByteArray(4 + body.size)
        out[0] = (body.size ushr 24).toByte()
        out[1] = (body.size ushr 16).toByte()
        out[2] = (body.size ushr 8).toByte()
        out[3] = body.size.toByte()
        System.arraycopy(body, 0, out, 4, body.size)
        return out
    }

    /** 缓冲不足返回 null；非法帧抛 WireException。 */
    fun decodeOne(buffer: ByteArray): DecodedFrame? {
        if (buffer.size < 4) return null
        val len = ((buffer[0].toInt() and 0xFF) shl 24) or
            ((buffer[1].toInt() and 0xFF) shl 16) or
            ((buffer[2].toInt() and 0xFF) shl 8) or
            (buffer[3].toInt() and 0xFF)
        if (len <= 0 || len > WireCodec.MAX_FRAME_BYTES) {
            throw WireException("非法帧长度 $len")
        }
        if (buffer.size < 4 + len) return null
        val text = String(buffer, 4, len, StandardCharsets.UTF_8)
        val json = JSONObject(text)
        val v = json.optLong("v", -1).toInt()
        if (v != WireCodec.PROTOCOL_VERSION) {
            throw WireException("不支持的协议版本 $v")
        }
        val env = Envelope(
            v = v,
            kind = json.optString("kind"),
            seq = json.optLong("seq", 0),
            tsUs = json.optLong("ts_us", 0),
            payload = json.optJSONObject("payload")?.let { toSortedMap(it) } ?: sortedMapOf(),
        )
        return DecodedFrame(env, 4 + len)
    }

    private fun serialize(value: Any?): String = when (value) {
        null, JSONObject.NULL -> "null"
        is Boolean -> if (value) "true" else "false"
        is Number -> serializeNumber(value)
        is String -> serializeString(value)
        is Map<*, *> -> {
            val sorted = TreeMap<String, Any?>()
            value.forEach { (k, v) -> sorted[k.toString()] = v }
            sorted.entries.joinToString(",", "{", "}") { (k, v) ->
                "${serializeString(k)}:${serialize(v)}"
            }
        }
        is Iterable<*> -> value.joinToString(",", "[", "]") { serialize(it) }
        is JSONObject -> {
            val map = TreeMap<String, Any?>()
            val keys = value.keys()
            while (keys.hasNext()) {
                val k = keys.next()
                map[k] = convertJsonValue(value.opt(k))
            }
            serialize(map)
        }
        is JSONArray -> (0 until value.length()).map { convertJsonValue(value.opt(it)) }.let { serialize(it) }
        else -> serializeString(value.toString())
    }

    private fun serializeNumber(n: Number): String {
        val d = n.toDouble()
        if (!d.isFinite()) return "null"
        return if (d % 1.0 == 0.0 && kotlin.math.abs(d) < 1e15) {
            d.toLong().toString()
        } else {
            d.toString()
        }
    }

    private fun serializeString(s: String): String {
        val sb = StringBuilder(s.length + 2)
        sb.append('"')
        for (ch in s) {
            when (ch) {
                '"' -> sb.append("\\\"")
                '\\' -> sb.append("\\\\")
                '\n' -> sb.append("\\n")
                '\r' -> sb.append("\\r")
                '\t' -> sb.append("\\t")
                '\u0008' -> sb.append("\\b")
                '\u000C' -> sb.append("\\f")
                else -> {
                    if (ch.code < 0x20) {
                        sb.append(String.format("\\u%04x", ch.code))
                    } else {
                        sb.append(ch)
                    }
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun toSortedMap(obj: JSONObject): SortedMap<String, Any?> {
        val map = TreeMap<String, Any?>()
        val keys = obj.keys()
        while (keys.hasNext()) {
            val key = keys.next()
            map[key] = when (val value = obj.opt(key)) {
                JSONObject.NULL -> null
                is JSONObject -> toSortedMap(value)
                is JSONArray -> (0 until value.length()).map { convertJsonValue(value.opt(it)) }
                else -> value
            }
        }
        return map
    }

    private fun convertJsonValue(value: Any?): Any? = when (value) {
        JSONObject.NULL -> null
        is JSONObject -> toSortedMap(value)
        is JSONArray -> (0 until value.length()).map { convertJsonValue(value.opt(it)) }
        else -> value
    }
}
