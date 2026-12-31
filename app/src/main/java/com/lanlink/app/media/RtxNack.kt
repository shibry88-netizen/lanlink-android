package com.lanlink.app.media

import org.json.JSONArray
import org.json.JSONObject

/** 与 Rust `crates/media/src/rtx.rs` 字节级/语义一致的 RTX/NACK 与媒体反馈。 */
object RtxSpec {
    const val NACK_MAX_SEQS = 64
    const val NACK_WAIT_MS = 30L
    const val NACK_INTERVAL_MS = 25L
    const val RTX_DEADLINE_MS = 180L
    const val RTX_MAX_RETRIES = 3
    const val RTX_MAX_CACHE = 128
    const val RTX_MAX_AGE_MS = 1500L
}

data class MediaFeedback(
    val isAudio: Boolean = false,
    val nackSeqs: List<Int> = emptyList(),
    val rttMs: Int = 0,
    val jitterMs: Int = 0,
    val lossRatio: Double = 0.0,
    val freezeCount: Int = 0,
    val renderedFps: Int = 0,
    val bweBps: Long = 0,
    val decodeMs: Int = 0,
    val channelId: Int = 0,
) {
    fun toJsonObject(): JSONObject = JSONObject().apply {
        put("kind", if (isAudio) "audio" else "video")
        put("nack_seqs", JSONArray(nackSeqs))
        put("rtt_ms", rttMs)
        put("jitter_ms", jitterMs)
        put("loss_ratio", lossRatio)
        put("freeze_count", freezeCount)
        put("rendered_fps", renderedFps)
        put("bwe_bps", bweBps)
        put("decode_ms", decodeMs)
        put("channel_id", channelId)
    }

    companion object {
        /** 解析来自 WireCodec 信封（SortedMap 形式）的反馈负载，与 Rust `MediaFeedback::from_json` 对应。 */
        fun fromMap(map: Map<String, Any?>): MediaFeedback = MediaFeedback(
            isAudio = map["kind"]?.toString() == "audio",
            nackSeqs = (map["nack_seqs"] as? List<*>)?.mapNotNull { (it as? Number)?.toInt() } ?: emptyList(),
            rttMs = (map["rtt_ms"] as? Number)?.toInt() ?: 0,
            jitterMs = (map["jitter_ms"] as? Number)?.toInt() ?: 0,
            lossRatio = (map["loss_ratio"] as? Number)?.toDouble() ?: 0.0,
            freezeCount = (map["freeze_count"] as? Number)?.toInt() ?: 0,
            renderedFps = (map["rendered_fps"] as? Number)?.toInt() ?: 0,
            bweBps = (map["bwe_bps"] as? Number)?.toLong() ?: 0,
            decodeMs = (map["decode_ms"] as? Number)?.toInt() ?: 0,
            channelId = (map["channel_id"] as? Number)?.toInt() ?: 0,
        )

        fun fromJson(obj: JSONObject): MediaFeedback = MediaFeedback(
            isAudio = obj.optString("kind") == "audio",
            nackSeqs = obj.optJSONArray("nack_seqs")?.let { arr ->
                (0 until arr.length()).map { arr.optInt(it) }
            } ?: emptyList(),
            rttMs = obj.optInt("rtt_ms"),
            jitterMs = obj.optInt("jitter_ms"),
            lossRatio = obj.optDouble("loss_ratio", 0.0),
            freezeCount = obj.optInt("freeze_count"),
            renderedFps = obj.optInt("rendered_fps"),
            bweBps = obj.optLong("bwe_bps"),
            decodeMs = obj.optInt("decode_ms"),
            channelId = obj.optInt("channel_id"),
        )
    }
}

class RtxCache(private val maxKeep: Int = RtxSpec.RTX_MAX_CACHE) {
    private data class Entry(val rtp: ByteArray, val timestamp: Long, val sentMs: Long, var retransmits: Int)
    private val entries = LinkedHashMap<Int, Entry>()

    @Synchronized
    fun store(seq: Int, rtp: ByteArray, timestamp: Long, nowMs: Long) {
        entries[seq] = Entry(rtp.copyOf(), timestamp, nowMs, 0)
        prune(nowMs, RtxSpec.RTX_MAX_AGE_MS)
        while (entries.size > maxKeep) {
            val oldest = entries.keys.first()
            entries.remove(oldest)
        }
    }

    @Synchronized
    fun retrieve(seq: Int, nowMs: Long): ByteArray? {
        val e = entries[seq] ?: return null
        if (nowMs - e.sentMs > RtxSpec.RTX_MAX_AGE_MS) return null
        e.retransmits++
        return e.rtp.copyOf()
    }

    @Synchronized
    private fun prune(nowMs: Long, maxAgeMs: Long) {
        val expired = entries.filter { nowMs - it.value.sentMs > maxAgeMs }.map { it.key }
        expired.forEach { entries.remove(it) }
    }
}

class NackTracker(
    private var expected: Int,
    private val waitMs: Long = RtxSpec.NACK_WAIT_MS,
    private val intervalMs: Long = RtxSpec.NACK_INTERVAL_MS,
) {
    private val pending = HashMap<Int, Pair<Long, Int>>() // seq -> (firstSeenMs, retries)
    private var lastNackMs = 0L
    private var recovered = 0L
    private var lost = 0L
    private var received = 0L

    @Synchronized
    fun onPacket(seq: Int, nowMs: Long): List<Int> {
        received++
        if (pending.remove(seq) != null) recovered++
        val diff = (seq - expected) and 0xFFFF
        if (diff == 0) {
            expected = (expected + 1) and 0xFFFF
            advanceContiguous()
        } else if (diff > 0 && diff <= RtxSpec.NACK_MAX_SEQS) {
            for (i in 0 until diff) {
                val missing = (expected + i) and 0xFFFF
                pending.putIfAbsent(missing, Pair(nowMs, 0))
            }
        }
        return maybeNack(nowMs)
    }

    private fun advanceContiguous() {
        while (pending.remove(expected) != null) {
            recovered++
            expected = (expected + 1) and 0xFFFF
        }
    }

    @Synchronized
    fun onTick(nowMs: Long): Pair<List<Int>, List<Int>> {
        val expired = pending.filter { entry ->
            nowMs - entry.value.first >= RtxSpec.RTX_DEADLINE_MS ||
                entry.value.second >= RtxSpec.RTX_MAX_RETRIES
        }.map { it.key }
        expired.forEach { pending.remove(it); lost++ }
        for (i in 0 until RtxSpec.NACK_MAX_SEQS) {
            if (pending.containsKey(expected)) break
            if (expired.contains(expected)) expected = (expected + 1) and 0xFFFF else break
        }
        return Pair(maybeNack(nowMs), expired)
    }

    private fun maybeNack(nowMs: Long): List<Int> {
        if (pending.isEmpty() || nowMs - lastNackMs < intervalMs) return emptyList()
        val candidates = pending.filter { (_, pair) ->
            nowMs - pair.first >= waitMs && pair.second < RtxSpec.RTX_MAX_RETRIES
        }.toList().sortedBy { it.second.first }
        if (candidates.isEmpty()) return emptyList()
        lastNackMs = nowMs
        val out = candidates.take(RtxSpec.NACK_MAX_SEQS).map { it.first }
        for (seq in out) {
            val p = pending[seq] ?: continue
            pending[seq] = Pair(p.first, p.second + 1)
        }
        return out
    }

    @Synchronized
    fun lossRatio(): Double {
        val total = received + lost
        return if (total == 0L) 0.0 else lost.toDouble() / total.toDouble()
    }

    @Synchronized fun recovered(): Long = recovered
    @Synchronized fun lost(): Long = lost
}
